"""Turn a parsed Windows event into an ADIS SecurityEvent payload, keeping only safe content.

What is sent:
* the event's identity and classification (Event ID, record ID, channel, provider, level...);
* its EventData/UserData fields, unless disabled: secret-looking fields are dropped,
  secret-looking text is replaced with "[REDACTED]", and values are truncated;
* the rendered message text only if ``include_message`` is enabled (off by default);
* the account SID only if ``include_user_sid`` is enabled, except well-known service
  accounts (SYSTEM, LOCAL SERVICE, NETWORK SERVICE), which are sent as ``username``.
"""

import re
from typing import Any
from uuid import UUID, uuid5

from adis.collectors.windows_eventlog.config import CollectorConfig, PrivacyConfig
from adis.collectors.windows_eventlog.parser import WindowsEvent
from adis.common.schema import EventCategory
from adis.common.schema.metadata import compact_key, is_secret_key

SOURCE = "windows_eventlog"

# Fixed namespace: the same Windows event always gets the same event_uid, so an event that
# is sent twice (after a retry or a restart) can be recognised as a duplicate downstream.
EVENT_UID_NAMESPACE = UUID("8c3f6d1e-5b2a-4f47-9d0e-2a6b7c1d4e90")

LEVEL_NAMES = {0: "information", 1: "critical", 2: "error", 3: "warning", 4: "information"}
SEVERITY_FOR_LEVEL = {
    "critical": "critical",
    "error": "high",
    "warning": "medium",
    "information": "informational",
    "verbose": "informational",
}
WELL_KNOWN_ACCOUNTS = {
    "S-1-5-18": "NT AUTHORITY\\SYSTEM",
    "S-1-5-19": "NT AUTHORITY\\LOCAL SERVICE",
    "S-1-5-20": "NT AUTHORITY\\NETWORK SERVICE",
}
EVENT_TYPES = {
    ("Microsoft-Windows-Kernel-General", 1): "system_time_changed",
    ("Microsoft-Windows-Kernel-General", 12): "os_started",
    ("Microsoft-Windows-Kernel-General", 13): "os_shutdown",
    ("Microsoft-Windows-Kernel-Power", 41): "unexpected_reboot",
    ("Microsoft-Windows-Power-Troubleshooter", 1): "resumed_from_sleep",
    ("Microsoft-Windows-Eventlog", 104): "event_log_cleared",
    ("EventLog", 6005): "eventlog_service_started",
    ("EventLog", 6006): "eventlog_service_stopped",
    ("EventLog", 6008): "unexpected_shutdown",
    ("User32", 1074): "shutdown_initiated",
    ("Service Control Manager", 7000): "service_start_failed",
    ("Service Control Manager", 7009): "service_start_timeout",
    ("Service Control Manager", 7031): "service_crashed",
    ("Service Control Manager", 7034): "service_crashed",
    ("Service Control Manager", 7036): "service_state_changed",
    ("Service Control Manager", 7040): "service_start_type_changed",
    ("Service Control Manager", 7045): "service_installed",
    ("Microsoft-Windows-WindowsUpdateClient", 19): "update_installed",
    ("Microsoft-Windows-WindowsUpdateClient", 20): "update_install_failed",
    ("Application Error", 1000): "application_crash",
    ("Application Hang", 1002): "application_hang",
    ("Windows Error Reporting", 1001): "error_report",
    (".NET Runtime", 1026): "dotnet_unhandled_exception",
    ("MsiInstaller", 1033): "software_installed",
    ("MsiInstaller", 1034): "software_removed",
    ("MsiInstaller", 11707): "software_installed",
    ("MsiInstaller", 11724): "software_removed",
}

REDACTED = "[REDACTED]"
_SECRET_ASSIGNMENT = re.compile(
    r"(?i)\b(password|passwd|pwd|passphrase|secret|token|api[_-]?key|access[_-]?key)"
    r"(\s*[=:]\s*)(\"[^\"]*\"|'[^']*'|\S+)"
)
_AUTH_SCHEME = re.compile(r"(?i)\b(bearer|basic)\s+[A-Za-z0-9._~+/=-]{8,}")
_JWT = re.compile(r"\beyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}")
_MAX_KEY_LENGTH = 64


def level_name(level: int) -> str:
    """Windows level number to name. 0 (LogAlways) and custom levels count as information."""
    return "verbose" if level == 5 else LEVEL_NAMES.get(level, "information")


def event_uid_for(event: WindowsEvent) -> UUID:
    identity = (
        f"{event.computer.lower()}|{event.channel}|{event.record_id}|"
        f"{event.time_created.isoformat()}"
    )
    return uuid5(EVENT_UID_NAMESPACE, identity)


def event_type_for(event: WindowsEvent) -> str:
    return EVENT_TYPES.get((event.provider, event.event_id), f"windows_event_{event.event_id}")


def redact(text: str) -> str:
    """Replace secret-looking fragments (password=..., Bearer ..., JWTs) with [REDACTED]."""
    text = _SECRET_ASSIGNMENT.sub(lambda m: f"{m.group(1)}{m.group(2)}{REDACTED}", text)
    text = _AUTH_SCHEME.sub(lambda m: f"{m.group(1)} {REDACTED}", text)
    return _JWT.sub(REDACTED, text)


def _truncate(text: str, limit: int) -> str:
    return text if len(text) <= limit else text[: limit - 3] + "..."


def safe_event_fields(
    data: tuple[tuple[str | None, str], ...], privacy: PrivacyConfig
) -> tuple[dict[str, str], list[str]]:
    """Return ``(fields to send, names of fields left out)``."""
    dropped = {compact_key(name) for name in privacy.drop_event_data_fields}
    fields: dict[str, str] = {}
    omitted: list[str] = []
    unnamed = 0
    for name, raw_value in data:
        if name is None or not name.strip():
            unnamed += 1
            key = f"data_{unnamed}"
        else:
            key = name.strip()[:_MAX_KEY_LENGTH]
        if is_secret_key(key) or compact_key(key) in dropped:
            omitted.append(key)
            continue
        value = raw_value.strip()
        if not value:
            continue
        if len(fields) >= privacy.max_fields:
            omitted.append(key)
            continue
        while key in fields:
            key += "_"
        fields[key] = _truncate(redact(value), privacy.max_field_length)
    return fields, omitted


def windows_metadata(event: WindowsEvent) -> dict[str, Any]:
    """Identity and classification fields every Windows-sourced event carries."""
    metadata: dict[str, Any] = {
        "windows_event_id": event.event_id,
        "windows_record_id": event.record_id,
        "windows_channel": event.channel,
        "windows_provider": event.provider,
        "windows_level": event.level,
        "windows_level_name": level_name(event.level),
    }
    optional = {
        "windows_event_qualifiers": event.qualifiers,
        "windows_event_version": event.version,
        "windows_task": event.task,
        "windows_opcode": event.opcode,
        "windows_keywords": event.keywords,
        "windows_process_id": event.process_id,
    }
    metadata.update({key: value for key, value in optional.items() if value is not None})
    return metadata


def utc_timestamp(event: WindowsEvent) -> str:
    return event.time_created.isoformat().replace("+00:00", "Z")


def to_security_event(
    event: WindowsEvent, privacy: PrivacyConfig, message: str | None = None
) -> dict[str, Any]:
    """Build the JSON body for POST /api/security-event."""
    level = level_name(event.level)
    metadata = windows_metadata(event)
    if privacy.include_user_sid and event.user_sid:
        metadata["windows_user_sid"] = event.user_sid
    if privacy.include_event_data:
        fields, omitted = safe_event_fields(event.data, privacy)
        if fields:
            metadata["event_data"] = fields
        if omitted:
            metadata["event_data_omitted"] = sorted(set(omitted))
    if privacy.include_message and message and message.strip():
        metadata["message"] = _truncate(redact(message.strip()), privacy.max_message_length)

    payload: dict[str, Any] = {
        "event_uid": str(event_uid_for(event)),
        "timestamp": utc_timestamp(event),
        "source": SOURCE,
        "hostname": event.computer,
        "event_type": event_type_for(event),
        "category": EventCategory.SYSTEM_LOGS.value,
        "severity": SEVERITY_FOR_LEVEL[level],
        "metadata": metadata,
    }
    account = WELL_KNOWN_ACCOUNTS.get(event.user_sid or "")
    if account:
        payload["username"] = account
    return payload


class SystemLogMapper:
    """Selection and conversion rules of the System/Application collector."""

    def __init__(self, config: CollectorConfig) -> None:
        self._config = config
        self._channels = {channel.name: channel for channel in config.channels}

    @property
    def channels(self) -> list[str]:
        return [channel.name for channel in self._config.channels if channel.enabled]

    def event_ids(self, channel: str) -> list[int] | None:
        return None  # selection depends on levels too, so it happens after reading

    def select(self, channel: str, event: WindowsEvent) -> bool:
        rules = self._channels[channel]
        if event.event_id in rules.exclude_event_ids:
            return False
        if event.provider.lower() in {provider.lower() for provider in rules.exclude_providers}:
            return False
        return level_name(event.level) in rules.levels or event.event_id in rules.extra_event_ids

    def to_payloads(self, event: WindowsEvent, message: str | None) -> list[dict[str, Any]]:
        return [to_security_event(event, self._config.privacy, message)]
