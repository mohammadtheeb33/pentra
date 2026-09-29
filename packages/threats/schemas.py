"""Threat contracts: lifecycle vocabulary, request bodies and response shapes.

These are the API schemas of the threat abstraction and the values its repository
accepts and returns. A threat groups one or more stored security events; its first
event, host and event-derived aggregates (``first_seen``, ``last_seen``,
``event_count``) are never supplied by a caller, they come from the stored events.
"""

import json
from datetime import datetime
from enum import StrEnum
from typing import Annotated, Final, Self
from uuid import UUID

from pydantic import (
    AfterValidator,
    BaseModel,
    ConfigDict,
    Field,
    JsonValue,
    StrictBool,
    StrictInt,
    model_validator,
)

THREAT_TYPE_PATTERN: Final = r"^[a-z][a-z0-9_.-]{0,63}$"
"""Lower-case identifier such as ``anomaly``, ``brute_force`` or ``lateral.movement``."""

MAX_METADATA_KEYS: Final = 64
MAX_METADATA_KEY_LENGTH: Final = 64
MAX_METADATA_BYTES: Final = 16_384
MAX_EVENTS_PER_REQUEST: Final = 1_000


class ThreatStatus(StrEnum):
    """Where a threat is in its handling.

    Any status may follow any other; the transition policy belongs to the future
    investigation workflow (docs/THREATS.md).
    """

    OPEN = "open"
    INVESTIGATING = "investigating"
    CONTAINED = "contained"
    RESOLVED = "resolved"
    FALSE_POSITIVE = "false_positive"


class ThreatSeverity(StrEnum):
    """ADIS's severity of a threat, on the same scale as the canonical ``severity_hint``."""

    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


def _bounded_metadata(value: dict[str, JsonValue]) -> dict[str, JsonValue]:
    if len(value) > MAX_METADATA_KEYS:
        raise ValueError(f"metadata may hold at most {MAX_METADATA_KEYS} keys")
    if any(not 1 <= len(key) <= MAX_METADATA_KEY_LENGTH for key in value):
        raise ValueError(f"metadata keys must be 1 to {MAX_METADATA_KEY_LENGTH} characters")
    try:
        encoded = json.dumps(value, allow_nan=False, separators=(",", ":")).encode()
    except ValueError:
        raise ValueError("metadata must be finite JSON (no NaN or infinity)") from None
    if len(encoded) > MAX_METADATA_BYTES:
        raise ValueError(f"metadata may be at most {MAX_METADATA_BYTES} bytes of JSON")
    return value


ThreatType = Annotated[str, Field(pattern=THREAT_TYPE_PATTERN, max_length=64)]
Probability = Annotated[float, Field(strict=True, ge=0, le=1, allow_inf_nan=False)]
ThreatMetadata = Annotated[dict[str, JsonValue], AfterValidator(_bounded_metadata)]
"""A JSON object: at most 64 keys and 16 KiB, finite numbers only."""

_REQUEST: Final = ConfigDict(frozen=True, extra="forbid", hide_input_in_errors=True)


class ThreatCreate(BaseModel):
    """Open a threat from its first stored security event.

    The threat's host, ``first_seen``/``last_seen`` and ``event_count`` are derived from
    that event; the status is always ``open``.
    """

    model_config = _REQUEST
    first_event_id: UUID
    threat_type: ThreatType
    severity: ThreatSeverity
    anomaly_score: Probability
    confidence: Probability
    known_threat: StrictBool = False
    cluster_id: UUID | None = None
    metadata: ThreatMetadata = Field(default_factory=dict)


_NULLABLE_UPDATES: Final = frozenset({"cluster_id"})


class ThreatUpdate(BaseModel):
    """Change a threat's assessment; only the fields sent are changed.

    ``cluster_id`` may be set to ``null`` explicitly; the other fields may not.
    ``metadata`` replaces the stored object. The status has its own request
    (:class:`ThreatStatusUpdate`); identity and event aggregates cannot be changed.
    """

    model_config = _REQUEST
    threat_type: ThreatType | None = None
    severity: ThreatSeverity | None = None
    anomaly_score: Probability | None = None
    confidence: Probability | None = None
    known_threat: StrictBool | None = None
    cluster_id: UUID | None = None
    metadata: ThreatMetadata | None = None

    @model_validator(mode="after")
    def _meaningful(self) -> Self:
        if not self.model_fields_set:
            raise ValueError("an update must change at least one field")
        nulls = sorted(
            name
            for name in self.model_fields_set - _NULLABLE_UPDATES
            if getattr(self, name) is None
        )
        if nulls:
            raise ValueError(f"these fields cannot be null: {', '.join(nulls)}")
        return self

    def changes(self) -> dict[str, object]:
        """The fields that were sent, with their new values."""
        return {name: getattr(self, name) for name in sorted(self.model_fields_set)}


class ThreatStatusUpdate(BaseModel):
    """Move a threat to another status."""

    model_config = _REQUEST
    status: ThreatStatus


class ThreatEventsAdd(BaseModel):
    """Link more stored security events to a threat (already linked ones are ignored)."""

    model_config = _REQUEST
    event_ids: Annotated[tuple[UUID, ...], Field(min_length=1, max_length=MAX_EVENTS_PER_REQUEST)]

    @model_validator(mode="after")
    def _distinct(self) -> Self:
        if len(set(self.event_ids)) != len(self.event_ids):
            raise ValueError("event_ids must not repeat")
        return self


class Threat(BaseModel):
    """A stored threat, as the repository returns it and the API presents it."""

    model_config = ConfigDict(frozen=True, extra="forbid")
    id: UUID
    first_event_id: UUID
    host_id: str
    threat_type: str
    status: ThreatStatus
    severity: ThreatSeverity
    anomaly_score: float
    confidence: float
    first_seen: datetime
    last_seen: datetime
    event_count: Annotated[StrictInt, Field(ge=1)]
    cluster_id: UUID | None
    known_threat: bool
    metadata: dict[str, JsonValue]
    created_at: datetime
    updated_at: datetime


class ThreatPage(BaseModel):
    """One page of threats, most recently seen first."""

    model_config = ConfigDict(frozen=True, extra="forbid")
    items: tuple[Threat, ...]
    next_cursor: str | None = Field(
        description="Pass as `cursor` to read the next page; null on the last page."
    )


class ThreatEventsPage(BaseModel):
    """One page of a threat's security events, oldest first."""

    model_config = ConfigDict(frozen=True, extra="forbid")
    threat_id: UUID
    event_ids: tuple[UUID, ...]
    next_cursor: str | None = Field(
        description="Pass as `cursor` to read the next page; null on the last page."
    )
