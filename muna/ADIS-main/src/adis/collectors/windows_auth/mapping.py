"""Convert Windows Security logon/logoff events into ADIS payloads.

Only fields that the event actually records are sent; Windows placeholders such as "-" are
treated as "not recorded". Each supported event becomes one ``auth_events`` payload. Logon
(4624) and logoff (4634) events of interactive sessions also produce a ``user_behavior``
payload: activity metadata describing a session start or end. Activity records are plain
bookkeeping derived from the logon/logoff events; they are not a threat assessment.

Credentials never appear in these events. One safeguard is still needed: when a failed logon
(4625) is for a name that is not an account, the "name" may be a password typed into the
user name box, so it is withheld by default.
"""

import ipaddress
import logging
import socket
from collections import OrderedDict
from datetime import datetime
from fnmatch import fnmatchcase
from typing import Any
from uuid import uuid5

from adis.collectors.windows_auth.config import AuthCollectorConfig
from adis.collectors.windows_eventlog.mapping import (
    EVENT_UID_NAMESPACE,
    SEVERITY_FOR_LEVEL,
    event_uid_for,
    level_name,
    utc_timestamp,
    windows_metadata,
)
from adis.collectors.windows_eventlog.parser import WindowsEvent
from adis.common.schema import EventCategory

logger = logging.getLogger(__name__)

SOURCE = "windows_security_log"
SECURITY_PROVIDER = "Microsoft-Windows-Security-Auditing"

EVENT_TYPES = {
    4624: "logon_success",
    4625: "logon_failure",
    4634: "logoff",
    4647: "logoff_requested",
    4648: "explicit_credential_logon",
    4740: "account_locked_out",
}
# Only these events state whether authentication succeeded. A 4648 records an attempt to use
# explicit credentials, not its result, so no outcome is set for it.
AUTH_OUTCOMES = {4624: "success", 4625: "failure"}

LOGON_TYPE_NAMES = {
    0: "system",
    2: "interactive",
    3: "network",
    4: "batch",
    5: "service",
    7: "unlock",
    8: "network_cleartext",
    9: "new_credentials",
    10: "remote_interactive",
    11: "cached_interactive",
    12: "cached_remote_interactive",
    13: "cached_unlock",
}
# NTSTATUS codes recorded in 4625 Status/SubStatus.
FAILURE_REASONS = {
    "0xc0000064": "user_name_does_not_exist",
    "0xc000006a": "wrong_password",
    "0xc000006d": "bad_user_name_or_password",
    "0xc000006e": "account_restriction",
    "0xc000006f": "outside_logon_hours",
    "0xc0000070": "workstation_restriction",
    "0xc0000071": "password_expired",
    "0xc0000072": "account_disabled",
    "0xc000015b": "logon_type_not_granted",
    "0xc0000193": "account_expired",
    "0xc0000224": "password_must_change",
    "0xc0000234": "account_locked_out",
}
UNKNOWN_ACCOUNT_STATUS = "0xc0000064"
ELEVATED_TOKEN = {"%%1842": True, "%%1843": False}
ACTIVITY_DESCRIPTION = (
    "Activity metadata derived from a Windows logon/logoff event. It records that a session "
    "started or ended; it is not a threat assessment."
)

_NOT_RECORDED = {"", "-", "0x0", "S-1-0-0", "NULL SID"}


def recorded(value: str | None) -> str | None:
    """The value, or None when Windows wrote a placeholder meaning "not recorded"."""
    if value is None:
        return None
    value = value.strip()
    return None if value in _NOT_RECORDED else value


def account(user: str | None, domain: str | None) -> str | None:
    user, domain = recorded(user), recorded(domain)
    if user is None:
        return None
    return f"{domain}\\{user}" if domain else user


def _int(value: str | None) -> int | None:
    value = recorded(value)
    if value is None:
        return None
    try:
        return int(value, 0) if value.lower().startswith("0x") else int(value)
    except ValueError:
        return None


def _ip(value: str | None) -> str | None:
    value = recorded(value)
    if value is None:
        return None
    try:
        return str(ipaddress.ip_address(value))
    except ValueError:
        return None


def _status(value: str | None) -> str | None:
    value = recorded(value)
    return value.lower() if value else None


def account_matches(name: str | None, patterns: list[str]) -> bool:
    """True if the account ("DOMAIN\\user" or "user") matches one of the wildcard patterns."""
    if not name or not patterns:
        return False
    candidates = {name.lower(), name.rsplit("\\", 1)[-1].lower()}
    return any(fnmatchcase(c, p.lower()) for c in candidates for p in patterns)


def same_computer(event_computer: str, local_computer: str) -> bool:
    return event_computer.split(".")[0].lower() == local_computer.split(".")[0].lower()


class SessionTracker:
    """Remembers when interactive sessions started, to report their duration at logoff.

    Only sessions whose logon was collected while this process runs are known, so a logoff
    whose logon is unknown is reported without a duration.
    """

    def __init__(self, max_open: int) -> None:
        self._max_open = max_open
        self._open: OrderedDict[tuple[str, str], datetime] = OrderedDict()

    def started(self, key: tuple[str, str], at: datetime) -> None:
        self._open[key] = at
        self._open.move_to_end(key)
        while len(self._open) > self._max_open:
            self._open.popitem(last=False)

    def ended(self, key: tuple[str, str]) -> datetime | None:
        return self._open.pop(key, None)


class AuthEventMapper:
    """Selection and conversion rules of the authentication collector (an ``EventMapper``)."""

    def __init__(self, config: AuthCollectorConfig, *, local_computer: str | None = None) -> None:
        self._config = config
        self._local_computer = local_computer if local_computer is not None else _local_name()
        self._sessions = SessionTracker(config.activity.max_open_sessions)
        self._warned_computers: set[str] = set()

    @property
    def channels(self) -> list[str]:
        return [self._config.channel]

    def event_ids(self, channel: str) -> list[int]:
        return sorted(set(self._config.filters.event_ids))

    def select(self, channel: str, event: WindowsEvent) -> bool:
        filters = self._config.filters
        if event.provider != SECURITY_PROVIDER or event.event_id not in filters.event_ids:
            return False
        if self._local_computer and not same_computer(event.computer, self._local_computer):
            if event.computer not in self._warned_computers:
                self._warned_computers.add(event.computer)
                logger.warning(
                    "Skipping events recorded on another computer (%s); only this computer's "
                    "(%s) events are collected.",
                    event.computer,
                    self._local_computer,
                )
            return False
        fields = _fields(event)
        if _int(fields.get("LogonType")) in filters.exclude_logon_types:
            return False
        primary = _primary_account(event.event_id, fields)
        return not account_matches(primary, filters.exclude_accounts)

    def to_payloads(self, event: WindowsEvent, message: str | None) -> list[dict[str, Any]]:
        fields = _fields(event)
        auth = self._auth_payload(event, fields)
        payloads = [auth]
        if self._config.activity.enabled:
            activity = self._activity_payload(event, fields, auth)
            if activity is not None:
                payloads.append(activity)
        return payloads

    def _auth_payload(self, event: WindowsEvent, fields: dict[str, str]) -> dict[str, Any]:
        privacy = self._config.privacy
        event_id = event.event_id
        metadata = windows_metadata(event)
        username = _primary_account(event_id, fields)
        source_ip = _ip(fields.get("IpAddress"))
        details: dict[str, Any] = {}

        if event_id in AUTH_OUTCOMES:
            details["auth_outcome"] = AUTH_OUTCOMES[event_id]
        logon_type = _int(fields.get("LogonType"))
        if logon_type is not None:
            details["logon_type"] = logon_type
            details["logon_type_name"] = LOGON_TYPE_NAMES.get(logon_type, "other")

        if event_id in (4624, 4634, 4647):
            details["logon_id"] = recorded(fields.get("TargetLogonId"))
        if event_id == 4624:
            details["linked_logon_id"] = recorded(fields.get("TargetLinkedLogonId"))
            details["elevated_token"] = ELEVATED_TOKEN.get(fields.get("ElevatedToken", ""))
        if event_id in (4624, 4625):
            details["logon_process"] = recorded(fields.get("LogonProcessName"))
            details["authentication_package"] = recorded(fields.get("AuthenticationPackageName"))
            details["workstation_name"] = recorded(fields.get("WorkstationName"))
        if event_id == 4625:
            status = _status(fields.get("Status"))
            sub_status = _status(fields.get("SubStatus"))
            details["failure_status"] = status
            details["failure_sub_status"] = sub_status
            reason_code = sub_status if sub_status in FAILURE_REASONS else status
            details["failure_reason"] = FAILURE_REASONS.get(reason_code or "")
            if privacy.redact_unknown_account_names and UNKNOWN_ACCOUNT_STATUS in (
                status,
                sub_status,
            ):
                username = None
                details["account_name_withheld"] = (
                    "not an existing account; the typed name may be a mistyped password"
                )
        if event_id == 4648:
            details["logon_id"] = recorded(fields.get("SubjectLogonId"))
            details["target_account"] = account(
                fields.get("TargetUserName"), fields.get("TargetDomainName")
            )
            details["target_server"] = recorded(fields.get("TargetServerName"))
            details["target_info"] = recorded(fields.get("TargetInfo"))
        if event_id == 4740:
            details["caller_computer"] = recorded(fields.get("TargetDomainName"))
            details["subject_account"] = account(
                fields.get("SubjectUserName"), fields.get("SubjectDomainName")
            )
        if event_id in (4624, 4625, 4648):
            port = _int(fields.get("IpPort"))
            details["source_port"] = port if port else None
            if privacy.include_process_name:
                details["process_name"] = recorded(fields.get("ProcessName"))
        if privacy.include_user_sid:
            details["target_user_sid"] = recorded(fields.get("TargetUserSid")) or recorded(
                fields.get("TargetSid")
            )
            details["subject_user_sid"] = recorded(fields.get("SubjectUserSid"))

        metadata.update({key: value for key, value in details.items() if value is not None})
        payload: dict[str, Any] = {
            "event_uid": str(event_uid_for(event)),
            "timestamp": utc_timestamp(event),
            "source": SOURCE,
            "hostname": event.computer,
            "event_type": EVENT_TYPES[event_id],
            "category": EventCategory.AUTH_EVENTS.value,
            "severity": SEVERITY_FOR_LEVEL[level_name(event.level)],
            "metadata": metadata,
        }
        if username:
            payload["username"] = username
        if source_ip:
            payload["source_ip"] = source_ip
        return payload

    def _activity_payload(
        self, event: WindowsEvent, fields: dict[str, str], auth: dict[str, Any]
    ) -> dict[str, Any] | None:
        if event.event_id not in (4624, 4634):
            return None
        rules = self._config.activity
        logon_type = _int(fields.get("LogonType"))
        user = account(fields.get("TargetUserName"), fields.get("TargetDomainName"))
        logon_id = recorded(fields.get("TargetLogonId"))
        if logon_type not in rules.logon_types or user is None or logon_id is None:
            return None
        if account_matches(user, rules.exclude_accounts):
            return None

        key = (logon_id, user.lower())
        metadata: dict[str, Any] = {
            "record_kind": "activity_metadata",
            "description": ACTIVITY_DESCRIPTION,
            "derived_from_event_uid": auth["event_uid"],
            "derived_from_windows_event_id": event.event_id,
            "derived_from_windows_record_id": event.record_id,
            "logon_type": logon_type,
            "logon_type_name": LOGON_TYPE_NAMES.get(logon_type, "other"),
            "logon_id": logon_id,
        }
        if event.event_id == 4624:
            self._sessions.started(key, event.time_created)
            event_type = "user_session_started"
            elevated = auth["metadata"].get("elevated_token")
            if elevated is not None:
                metadata["elevated_token"] = elevated
        else:
            event_type = "user_session_ended"
            started_at = self._sessions.ended(key)
            if started_at is not None and started_at <= event.time_created:
                metadata["session_started_at"] = started_at.isoformat().replace("+00:00", "Z")
                duration = (event.time_created - started_at).total_seconds()
                metadata["session_duration_seconds"] = round(duration, 3)

        return {
            "event_uid": str(uuid5(EVENT_UID_NAMESPACE, f"activity|{auth['event_uid']}")),
            "timestamp": auth["timestamp"],
            "source": SOURCE,
            "hostname": event.computer,
            "event_type": event_type,
            "category": EventCategory.USER_BEHAVIOR.value,
            "severity": "informational",
            "username": user,
            "metadata": metadata,
        }


def _fields(event: WindowsEvent) -> dict[str, str]:
    return {name: value for name, value in event.data if name}


def _primary_account(event_id: int, fields: dict[str, str]) -> str | None:
    """The account an event is about: the one logged on/off, tried, locked, or acting (4648)."""
    if event_id == 4648:
        return account(fields.get("SubjectUserName"), fields.get("SubjectDomainName"))
    if event_id == 4740:
        return recorded(fields.get("TargetUserName"))
    return account(fields.get("TargetUserName"), fields.get("TargetDomainName"))


def _local_name() -> str:
    return socket.gethostname()
