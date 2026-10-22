"""Security event schema for ADIS Phase 1.

``SecurityEvent`` is the body a collector sends to ``POST /api/security-event``.
``NormalizedSecurityEvent`` is the gateway's output: the same fields in canonical form
(UTC timestamp, lower-case names, compact IP addresses) with ``event_uid`` always set.

Two identifiers are kept apart on purpose:

* ``event_uid`` is a UUID that identifies one specific event.
* ``metadata.windows_event_id`` is the Windows Event ID (e.g. 4625). It names a *kind* of
  event and repeats constantly, so it is never used as an identifier.
"""

import ipaddress
import re
from datetime import UTC, datetime
from enum import StrEnum
from typing import Any
from uuid import UUID

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    IPvAnyAddress,
    JsonValue,
    ValidationInfo,
    field_validator,
)
from pydantic_core import PydanticCustomError

from adis.common.schema.metadata import (
    WINDOWS_CHANNEL_KEY,
    WINDOWS_EVENT_ID_KEY,
    WINDOWS_RECORD_ID_KEY,
    is_secret_key,
    iter_keys,
)


class EventCategory(StrEnum):
    """Event categories accepted in Phase 1."""

    SYSTEM_LOGS = "system_logs"
    AUTH_EVENTS = "auth_events"
    NETWORK_FLOWS = "network_flows"
    USER_BEHAVIOR = "user_behavior"


class Severity(StrEnum):
    """Severity as reported by the source. This is not an ADIS risk score."""

    INFORMATIONAL = "informational"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


MAX_METADATA_KEY_LENGTH = 128
MAX_WINDOWS_EVENT_ID = 65535  # Windows Event IDs are 16-bit values.
MAX_WINDOWS_RECORD_ID = 2**64 - 1

_ISO_8601_START = re.compile(r"\d{4}-\d{2}-\d{2}[Tt ]\d{2}:\d{2}")
_SOURCE = re.compile(r"[a-z0-9][a-z0-9_.-]*")
_EVENT_TYPE = re.compile(r"[a-z][a-z0-9_]*")
_EVENT_TYPE_SEPARATORS = re.compile(r"[\s-]+")
_HOST_LABEL = r"[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?"
_HOSTNAME = re.compile(rf"{_HOST_LABEL}(?:\.{_HOST_LABEL})*")
_CONTROL_CHARS = re.compile(r"[\x00-\x1f\x7f]")


def _json_type(value: Any) -> str:
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "boolean"
    if isinstance(value, int | float):
        return "number"
    if isinstance(value, list):
        return "array"
    if isinstance(value, dict):
        return "object"
    return type(value).__name__


def _parse_choice(value: Any, choices: type[StrEnum], error_type: str, field: str) -> Any:
    if isinstance(value, choices):
        return value
    if isinstance(value, str):
        candidate = value.strip().lower()
        for choice in choices:
            if choice.value == candidate:
                return choice
    raise PydanticCustomError(
        error_type,
        "Unsupported {field}. Supported values: {allowed}.",
        {"field": field, "allowed": ", ".join(choice.value for choice in choices)},
    )


def _is_int_between(value: Any, low: int, high: int) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and low <= value <= high


def _display_path(path: str) -> str:
    escaped = path.encode("unicode_escape").decode("ascii")
    return escaped if len(escaped) <= 100 else escaped[:97] + "..."


def _check_windows_fields(metadata: dict[str, Any]) -> None:
    if WINDOWS_EVENT_ID_KEY in metadata and not _is_int_between(
        metadata[WINDOWS_EVENT_ID_KEY], 0, MAX_WINDOWS_EVENT_ID
    ):
        raise PydanticCustomError(
            "windows_event_id",
            "metadata.windows_event_id must be an integer from 0 to 65535, e.g. 4625. It names "
            "the kind of Windows event, not this event; event_uid is the unique identifier.",
        )
    if WINDOWS_RECORD_ID_KEY in metadata and not _is_int_between(
        metadata[WINDOWS_RECORD_ID_KEY], 0, MAX_WINDOWS_RECORD_ID
    ):
        raise PydanticCustomError(
            "windows_record_id",
            "metadata.windows_record_id must be a non-negative integer "
            "(the EventRecordID from the Windows log).",
        )
    if WINDOWS_CHANNEL_KEY in metadata:
        channel = metadata[WINDOWS_CHANNEL_KEY]
        if not isinstance(channel, str) or not channel.strip() or len(channel) > 256:
            raise PydanticCustomError(
                "windows_channel",
                "metadata.windows_channel must be a non-empty string of at most 256 "
                "characters, e.g. 'Security'.",
            )


class SecurityEventBase(BaseModel):
    """Fields and validation rules shared by the request and normalized event models."""

    model_config = ConfigDict(extra="forbid")

    event_uid: UUID | None = Field(
        default=None,
        description=(
            "Unique ADIS identifier for this event (UUID). Optional on input: the gateway "
            "generates one if it is missing. This is NOT the Windows Event ID; send that as "
            "metadata.windows_event_id."
        ),
    )
    timestamp: datetime = Field(
        description=(
            "When the event happened, as an ISO 8601 date-time with a UTC offset, e.g. "
            "'2026-10-09T21:14:03Z' or '2026-10-10T00:14:03+03:00'. Converted to UTC."
        ),
    )
    source: str = Field(
        min_length=1,
        max_length=64,
        description=(
            "Telemetry source or collector that produced the event, e.g. 'windows_eventlog', "
            "'pcap', 'netflow', 'syslog'. Lower-cased."
        ),
    )
    hostname: str = Field(
        min_length=1,
        max_length=253,
        description=(
            "Host the event came from (the sensor, for network flows). Lower-cased; a "
            "trailing dot is removed."
        ),
    )
    event_type: str = Field(
        min_length=1,
        max_length=64,
        description=(
            "Short snake_case event name, e.g. 'logon_failure', 'process_created', "
            "'flow_closed'. Spaces and hyphens become underscores."
        ),
    )
    category: EventCategory = Field(
        description=(
            "One of: system_logs, auth_events, network_flows, user_behavior (case-insensitive)."
        ),
    )
    source_ip: IPvAnyAddress | None = Field(
        default=None, description="Optional source IPv4 or IPv6 address."
    )
    destination_ip: IPvAnyAddress | None = Field(
        default=None, description="Optional destination IPv4 or IPv6 address."
    )
    username: str | None = Field(
        default=None,
        min_length=1,
        max_length=256,
        description="Optional account name as reported by the source, e.g. 'LAB\\\\alice'.",
    )
    severity: Severity | None = Field(
        default=None,
        description=(
            "Optional severity reported by the source: informational, low, medium, high, "
            "critical (case-insensitive). Not an ADIS risk score."
        ),
    )
    metadata: dict[str, JsonValue] = Field(
        default_factory=dict,
        description=(
            "Source-specific details as a JSON object. Reserved keys: windows_event_id "
            "(integer 0-65535), windows_record_id (integer >= 0), windows_channel (string). "
            "Keys that look like secrets (password, token, api_key, secret, ...) are rejected."
        ),
    )

    @field_validator("event_uid", mode="before")
    @classmethod
    def _parse_event_uid(cls, value: Any) -> Any:
        if value is None or isinstance(value, UUID):
            parsed = value
        elif isinstance(value, str):
            try:
                parsed = UUID(value.strip())
            except ValueError:
                raise PydanticCustomError(
                    "event_uid_format",
                    "event_uid must be a UUID, e.g. '6f1c2a52-9a8e-4c1b-8a4e-2f0d8b7e5c31'. "
                    "Windows Event IDs such as 4625 are not unique; send them as "
                    "metadata.windows_event_id.",
                ) from None
        else:
            raise PydanticCustomError(
                "event_uid_type",
                "event_uid must be a UUID string, not a {json_type}. Windows Event IDs "
                "belong in metadata.windows_event_id.",
                {"json_type": _json_type(value)},
            )
        if parsed is not None and parsed.int == 0:
            raise PydanticCustomError(
                "event_uid_nil", "event_uid must not be the all-zero (nil) UUID."
            )
        return parsed

    @field_validator("timestamp", mode="before")
    @classmethod
    def _require_iso_8601(cls, value: Any) -> Any:
        if isinstance(value, datetime):
            return value
        if isinstance(value, str) and _ISO_8601_START.match(value.strip()):
            return value.strip()
        raise PydanticCustomError(
            "timestamp_format",
            "timestamp must be an ISO 8601 date-time string with a UTC offset, e.g. "
            "'2026-10-09T21:14:03Z' or '2026-10-10T00:14:03+03:00'.",
        )

    @field_validator("timestamp")
    @classmethod
    def _convert_to_utc(cls, value: datetime) -> datetime:
        if value.tzinfo is None or value.utcoffset() is None:
            raise PydanticCustomError(
                "timestamp_timezone",
                "timestamp must include a UTC offset ('Z' or '+HH:MM'); a local time without "
                "one is ambiguous.",
            )
        return value.astimezone(UTC)

    @field_validator("source", mode="before")
    @classmethod
    def _normalize_source(cls, value: Any) -> Any:
        return value.strip().lower() if isinstance(value, str) else value

    @field_validator("source")
    @classmethod
    def _check_source(cls, value: str) -> str:
        if not _SOURCE.fullmatch(value):
            raise PydanticCustomError(
                "source_format",
                "source must start with a letter or digit and contain only letters, digits, "
                "'_', '.' or '-', e.g. 'windows_eventlog'.",
            )
        return value

    @field_validator("hostname", mode="before")
    @classmethod
    def _normalize_hostname(cls, value: Any) -> Any:
        return value.strip().lower().rstrip(".") if isinstance(value, str) else value

    @field_validator("hostname")
    @classmethod
    def _check_hostname(cls, value: str) -> str:
        if not _HOSTNAME.fullmatch(value):
            raise PydanticCustomError(
                "hostname_format",
                "hostname must be a host name or FQDN using letters, digits, '-', '_' and '.', "
                "e.g. 'win-lab-01' or 'win-lab-01.lab.local'.",
            )
        return value

    @field_validator("event_type", mode="before")
    @classmethod
    def _normalize_event_type(cls, value: Any) -> Any:
        if isinstance(value, str):
            return _EVENT_TYPE_SEPARATORS.sub("_", value.strip().lower())
        return value

    @field_validator("event_type")
    @classmethod
    def _check_event_type(cls, value: str) -> str:
        if not _EVENT_TYPE.fullmatch(value):
            raise PydanticCustomError(
                "event_type_format",
                "event_type must be snake_case and start with a letter, e.g. 'logon_failure'.",
            )
        return value

    @field_validator("category", mode="before")
    @classmethod
    def _parse_category(cls, value: Any) -> Any:
        return _parse_choice(value, EventCategory, "unsupported_category", "category")

    @field_validator("severity", mode="before")
    @classmethod
    def _parse_severity(cls, value: Any) -> Any:
        if value is None:
            return None
        return _parse_choice(value, Severity, "unsupported_severity", "severity")

    @field_validator("source_ip", "destination_ip", mode="before")
    @classmethod
    def _parse_ip(cls, value: Any, info: ValidationInfo) -> Any:
        if value is None or isinstance(value, ipaddress.IPv4Address | ipaddress.IPv6Address):
            return value
        if isinstance(value, str):
            try:
                return ipaddress.ip_address(value.strip())
            except ValueError:
                pass
        raise PydanticCustomError(
            "ip_address",
            "{field} must be an IPv4 or IPv6 address string, e.g. '192.0.2.10' or "
            "'2001:db8::10'.",
            {"field": info.field_name},
        )

    @field_validator("username", mode="before")
    @classmethod
    def _strip_username(cls, value: Any) -> Any:
        return value.strip() if isinstance(value, str) else value

    @field_validator("username")
    @classmethod
    def _check_username(cls, value: str | None) -> str | None:
        if value is not None and _CONTROL_CHARS.search(value):
            raise PydanticCustomError(
                "username_format", "username must not contain control characters."
            )
        return value

    @field_validator("metadata")
    @classmethod
    def _check_metadata(cls, value: dict[str, Any]) -> dict[str, Any]:
        secret_paths: list[str] = []
        bad_key_paths: list[str] = []
        for path, key in iter_keys(value):
            if not key or len(key) > MAX_METADATA_KEY_LENGTH or _CONTROL_CHARS.search(key):
                bad_key_paths.append(_display_path(path))
            elif is_secret_key(key):
                secret_paths.append(_display_path(path))
        if secret_paths:
            raise PydanticCustomError(
                "sensitive_metadata",
                "metadata must not carry passwords, tokens or other authentication secrets. "
                "Remove these keys at the collector: {keys}.",
                {"keys": ", ".join(sorted(secret_paths))},
            )
        if bad_key_paths:
            raise PydanticCustomError(
                "metadata_key",
                "metadata keys must be 1 to {max_length} characters with no control "
                "characters. Invalid: {keys}.",
                {"max_length": MAX_METADATA_KEY_LENGTH, "keys": ", ".join(sorted(bad_key_paths))},
            )
        _check_windows_fields(value)
        return value


class SecurityEvent(SecurityEventBase):
    """A security event as sent by a collector to ``POST /api/security-event``.

    Unknown top-level fields are rejected; put source-specific details in ``metadata``.
    """


class NormalizedSecurityEvent(SecurityEventBase):
    """A validated event in canonical form, ready for the next pipeline stage."""

    event_uid: UUID = Field(
        description="Unique ADIS identifier (UUID). Always present after normalization."
    )
