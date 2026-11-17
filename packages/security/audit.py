"""The audit trail's contract: event vocabulary, entries and safe metadata (no I/O).

Audit records are the persistent accountability history of the response system and of
immune memory: who did what to which response or memory, from which state to which,
under which configuration. They are
not application logs (operational, ephemeral) and not defensive events (the per-host
security journal). Persistence is ``adis.audit_log`` through
``packages.database.repositories.AuditRepository``, which can only append and read.

Every free-form part of an entry (states and metadata) passes through the shared
redaction (``packages.observability.redact``) and is bounded, so no token, password, key
or authorization header can be stored, whatever a caller passes.
"""

import json
from collections.abc import Mapping
from typing import Annotated, Any, Final, Literal, Self
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, JsonValue, field_validator, model_validator

from packages.observability import redact
from packages.security.authorization import ACTOR_PATTERN, SYSTEM_ACTOR_PREFIX, ActorType

AuditEventType = Literal[
    "response.requested",
    "response.validated",
    "response.invalid",
    "approval.requested",
    "approval.automatic",
    "approval.approved",
    "approval.rejected",
    "approval.expired",
    "response.cancelled",
    "safety_gate.denied",
    "execution.started",
    "execution.simulated",
    "execution.succeeded",
    "execution.failed",
    "verification.succeeded",
    "verification.failed",
    "rollback.requested",
    "rollback.started",
    "rollback.succeeded",
    "rollback.failed",
    "authorization.denied",
    "alert.acknowledged",
    "config.loaded",
    "config.changed",
    "memory.created",
    "memory.encounter_appended",
    "memory.encounter_retracted",
    "memory.false_positive_learned",
    "memory.aggregate_updated",
    "memory.best_action_changed",
    "memory.rebuilt",
    "control.requested",
    "control.cancel_requested",
    "control.started",
    "control.succeeded",
    "control.failed",
    "control.cancelled",
    "network.registered",
    "network.archived",
    "network.activated",
    "network.incident_labelled",
    "workspace.created",
    "workspace.member_added",
]
"""Every event the response system and immune memory audit."""

AUDIT_EVENT_TYPES: Final[tuple[AuditEventType, ...]] = (
    "response.requested",
    "response.validated",
    "response.invalid",
    "approval.requested",
    "approval.automatic",
    "approval.approved",
    "approval.rejected",
    "approval.expired",
    "response.cancelled",
    "safety_gate.denied",
    "execution.started",
    "execution.simulated",
    "execution.succeeded",
    "execution.failed",
    "verification.succeeded",
    "verification.failed",
    "rollback.requested",
    "rollback.started",
    "rollback.succeeded",
    "rollback.failed",
    "authorization.denied",
    "alert.acknowledged",
    "config.loaded",
    "config.changed",
    "memory.created",
    "memory.encounter_appended",
    "memory.encounter_retracted",
    "memory.false_positive_learned",
    "memory.aggregate_updated",
    "memory.best_action_changed",
    "memory.rebuilt",
    "control.requested",
    "control.cancel_requested",
    "control.started",
    "control.succeeded",
    "control.failed",
    "control.cancelled",
    "network.registered",
    "network.archived",
    "network.activated",
    "network.incident_labelled",
    "workspace.created",
    "workspace.member_added",
)

AuditResourceType = Literal[
    "response",
    "approval",
    "alert",
    "configuration",
    "immune_memory",
    "control_job",
    "network",
    "workspace",
]

MAX_AUDIT_JSON_BYTES: Final = 8_192
"""Upper bound of each JSON part (states, metadata) of one entry."""


def safe_json(value: Mapping[str, Any] | None) -> dict[str, JsonValue] | None:
    """A redacted, bounded JSON copy of ``value`` (``None`` stays ``None``).

    Keys that name secrets are replaced, recognizable secrets in strings are scrubbed
    (``packages.observability.redact``), and anything larger than
    :data:`MAX_AUDIT_JSON_BYTES` is reduced to a summary of its keys.
    """
    if value is None:
        return None
    cleaned = redact(dict(value))
    if not isinstance(cleaned, dict):  # pragma: no cover - redact keeps mappings
        raise TypeError("audit JSON must be an object")
    document: dict[str, JsonValue] = json.loads(json.dumps(cleaned, default=str))
    size = len(json.dumps(document, sort_keys=True).encode())
    if size <= MAX_AUDIT_JSON_BYTES:
        return document
    keys: list[JsonValue] = [str(key) for key in sorted(document)[:32]]
    return {"truncated": True, "bytes": size, "keys": keys}


class AuditEntry(BaseModel):
    """One audit record, ready to append.

    ``actor_id`` is ``system:<name>`` for a system principal, else an operator id.
    ``resource_id`` identifies the changed resource (a response, approval, alert or memory
    id, or a configuration fingerprint). The other ids make the entry findable from any point of
    the lineage (trace, threat, decision, response).
    """

    model_config = ConfigDict(frozen=True, extra="forbid", hide_input_in_errors=True)
    event_type: AuditEventType
    actor_type: ActorType
    actor_id: Annotated[str, Field(min_length=1, max_length=255)]
    resource_type: AuditResourceType
    resource_id: Annotated[str, Field(min_length=1, max_length=128)]
    request_id: Annotated[str, Field(max_length=128)] | None = None
    trace_id: Annotated[str, Field(pattern=r"^[0-9a-f]{32}$")] | None = None
    threat_id: UUID | None = None
    decision_id: UUID | None = None
    response_id: UUID | None = None
    host_id: Annotated[str, Field(max_length=255)] | None = None
    before_state: dict[str, JsonValue] | None = None
    after_state: dict[str, JsonValue] | None = None
    metadata: dict[str, JsonValue] = Field(default_factory=dict)
    config_version: Annotated[str, Field(max_length=64)] | None = None

    @field_validator("before_state", "after_state", "metadata", mode="before")
    @classmethod
    def _redacted(cls, value: object) -> object:
        if value is None or not isinstance(value, Mapping):
            return value
        return safe_json(value)

    @model_validator(mode="after")
    def _actor_consistent(self) -> Self:
        system = self.actor_id.startswith(SYSTEM_ACTOR_PREFIX)
        if system != (self.actor_type == "system"):
            raise ValueError("system actors are named system:<name>, operators never are")
        if not system and ACTOR_PATTERN.fullmatch(self.actor_id) is None:
            raise ValueError("invalid operator id")
        return self
