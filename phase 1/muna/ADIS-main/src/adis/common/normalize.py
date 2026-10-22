"""Normalization of validated security events.

The Pydantic models enforce types, formats and the no-secrets rule. This module adds the
checks that depend on configuration or on the current time, then produces the canonical
``NormalizedSecurityEvent``.
"""

import json
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from uuid import uuid4

from adis.common.config import Settings
from adis.common.schema import NormalizedSecurityEvent, SecurityEvent
from adis.common.schema.metadata import nesting_depth


@dataclass(frozen=True)
class PolicyViolation:
    field: str
    type: str
    message: str


class EventPolicyError(Exception):
    """Raised when a schema-valid event breaks one of the configured limits."""

    def __init__(self, violations: list[PolicyViolation]) -> None:
        super().__init__("; ".join(violation.message for violation in violations))
        self.violations = violations


def normalize_event(
    event: SecurityEvent, settings: Settings, *, now: datetime | None = None
) -> NormalizedSecurityEvent:
    """Apply the configured limits and return the canonical form of ``event``.

    A sender-supplied ``event_uid`` is kept, so a retried event keeps its identity;
    otherwise a random UUID is generated.
    """
    now = now or datetime.now(UTC)
    violations: list[PolicyViolation] = []

    if event.timestamp > now + timedelta(seconds=settings.max_future_skew_seconds):
        violations.append(
            PolicyViolation(
                "timestamp",
                "timestamp_in_future",
                f"timestamp is more than {settings.max_future_skew_seconds} seconds ahead of "
                "the gateway clock; check the sender's clock.",
            )
        )

    depth = nesting_depth(event.metadata)
    if depth > settings.max_metadata_depth:
        violations.append(
            PolicyViolation(
                "metadata",
                "metadata_too_deep",
                f"metadata is nested {depth} levels deep; the limit is "
                f"{settings.max_metadata_depth} (ADIS_MAX_METADATA_DEPTH).",
            )
        )

    size = len(json.dumps(event.metadata, ensure_ascii=False, separators=(",", ":")).encode())
    if size > settings.max_metadata_bytes:
        violations.append(
            PolicyViolation(
                "metadata",
                "metadata_too_large",
                f"metadata is {size} bytes as JSON; the limit is {settings.max_metadata_bytes} "
                "(ADIS_MAX_METADATA_BYTES).",
            )
        )

    if violations:
        raise EventPolicyError(violations)

    fields = event.model_dump()
    fields["event_uid"] = event.event_uid or uuid4()
    return NormalizedSecurityEvent.model_validate(fields)
