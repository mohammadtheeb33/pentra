"""Response contracts: actions, states, approval modes, targets, context and results.

The action domain is Phase 3's (``packages.response.Decision``). Phase 4 adds no action:
:data:`ActionType` is the typed subset of decisions that have something to do (every
decision except ``no_action``), and a test binds it to ``packages.response.DECISIONS``.
Effects (:data:`EffectName`) are the fixed steps a plan is made of; the high-impact
effects carry the names of their actions, so there is no alias.
"""

import json
from collections.abc import Mapping
from datetime import datetime
from typing import Annotated, Final, Literal, Self
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, JsonValue, StrictBool, model_validator

from packages.events.canonical.v1 import IDENTIFIER_PATTERN

ActionType = Literal["monitor", "alert", "rate_limit", "deploy_honeypot", "block", "isolate"]
"""Phase 3 decisions a response can be made of: every decision except ``no_action``."""

ACTION_TYPES: Final[tuple[ActionType, ...]] = (
    "monitor",
    "alert",
    "rate_limit",
    "deploy_honeypot",
    "block",
    "isolate",
)
"""Least to most disruptive, in Phase 3's order."""

ResponseStatus = Literal[
    "recommended",
    "pending_approval",
    "approved",
    "executing",
    "successful",
    "failed",
    "rollback_pending",
    "rolling_back",
    "rolled_back",
    "rollback_failed",
    "cancelled",
]
"""Where a response is in its lifecycle (transitions: ``packages.execution.states``)."""

RESPONSE_STATUSES: Final[tuple[ResponseStatus, ...]] = (
    "recommended",
    "pending_approval",
    "approved",
    "executing",
    "successful",
    "failed",
    "rollback_pending",
    "rolling_back",
    "rolled_back",
    "rollback_failed",
    "cancelled",
)

FINAL_STATUSES: Final[frozenset[ResponseStatus]] = frozenset({"cancelled", "rolled_back"})
"""Nothing can follow these."""

WORK_STATUSES: Final[frozenset[ResponseStatus]] = frozenset(
    {"recommended", "pending_approval", "approved", "executing", "rollback_pending", "rolling_back"}
)
"""Statuses the engine still has to act on (or wait in)."""

ApprovalMode = Literal["automatic", "human_required", "disabled"]
"""Whether an action runs without a human, needs one, or never runs."""

APPROVAL_MODES: Final[tuple[ApprovalMode, ...]] = ("automatic", "human_required", "disabled")

Impact = Literal["safe", "high"]
"""``safe`` changes only ADIS's own records; ``high`` may change a (lab) target."""

Reversibility = Literal["not_applicable", "reversible", "partially_reversible", "irreversible"]

EffectName = Literal[
    "log_event",
    "create_alert",
    "notify_operator",
    "increase_monitoring",
    "rate_limit",
    "deploy_honeypot",
    "block",
    "isolate",
]
"""The steps of a plan: four safe (internal) effects, then at most one gated effect."""

SAFE_EFFECTS: Final[tuple[EffectName, ...]] = (
    "log_event",
    "create_alert",
    "notify_operator",
    "increase_monitoring",
)

MutationScope = Literal["internal", "external"]
"""``internal``: ADIS's own database; ``external``: anything else (only through the gate)."""

StatusReason = Literal[
    "invalid_request",
    "integrity_failure",
    "action_disabled",
    "not_eligible",
    "stale_recommendation",
    "threat_closed",
    "conflicting_response",
    "unknown_target",
    "safety_gate_denied",
    "approval_required",
    "approval_rejected",
    "approval_expired",
    "operator_cancelled",
    "execution_failed",
    "verification_failed",
    "partial_effect",
    "attempts_exhausted",
    "rollback_requested",
    "rollback_verification_failed",
    "rollback_execution_failed",
]
"""The bounded vocabulary of why a response was cancelled, failed or rolled back."""

TargetType = Literal["host"]
HoneypotTemplate = Literal["ssh-decoy", "http-decoy"]
HONEYPOT_TEMPLATES: Final[tuple[HoneypotTemplate, ...]] = ("ssh-decoy", "http-decoy")
"""The only decoys the lab may deploy (predefined, reviewed templates)."""

Severity = Literal["low", "medium", "high", "critical"]
TraceId = Annotated[str, Field(pattern=r"^[0-9a-f]{32}$")]
TargetId = Annotated[str, Field(pattern=IDENTIFIER_PATTERN)]

MAX_DETAIL_BYTES: Final = 8_192
"""Upper bound of every JSON detail stored with a response (results, evidence)."""


def bounded_json(
    value: Mapping[str, JsonValue], *, limit: int = MAX_DETAIL_BYTES
) -> dict[str, JsonValue]:
    """``value`` when its JSON form fits ``limit`` bytes, else a summary of its keys."""
    document = dict(value)
    size = len(json.dumps(document, sort_keys=True, default=str).encode())
    if size <= limit:
        return document
    keys: list[JsonValue] = [str(key) for key in sorted(document)[:32]]
    return {"truncated": True, "bytes": size, "keys": keys}


class ResponseTarget(BaseModel):
    """What a response acts on: a canonical host id (the decision's host)."""

    model_config = ConfigDict(frozen=True, extra="forbid", hide_input_in_errors=True)
    target_type: TargetType = "host"
    target_id: TargetId

    @property
    def key(self) -> str:
        """``type:id``, the canonical form used in identities."""
        return f"{self.target_type}:{self.target_id}"


class ActionParameters(BaseModel):
    """Bounded parameters of an action, always taken from configuration.

    Attributes:
        limit_per_minute: ``rate_limit``: new inbound connections allowed per minute.
        duration_seconds: ``block``: how long the temporary block lasts.
        scope: ``block``: which traffic is denied (new inbound connections).
        mode: ``isolate``: the lab quarantine (only lab management traffic passes).
        template: ``deploy_honeypot``: the predefined decoy.
        monitoring_seconds: ``increase_monitoring``: how long the host is watched closely.
    """

    model_config = ConfigDict(frozen=True, extra="forbid")
    limit_per_minute: Annotated[int, Field(ge=1, le=1_000_000)] | None = None
    duration_seconds: Annotated[int, Field(ge=60, le=86_400)] | None = None
    scope: Literal["inbound"] | None = None
    mode: Literal["network_quarantine"] | None = None
    template: HoneypotTemplate | None = None
    monitoring_seconds: Annotated[int, Field(ge=60, le=30 * 86_400)] | None = None


class ResponseContext(BaseModel):
    """What an action needs to know about its response, and nothing more.

    No raw telemetry is copied here: the anomaly, threat and decision are referenced by
    id, and only the decision's reason codes and the recorded score travel with it.
    """

    model_config = ConfigDict(frozen=True, extra="forbid", hide_input_in_errors=True)
    response_id: UUID
    decision_id: UUID
    anomaly_result_id: UUID
    threat_id: UUID | None
    trace_id: TraceId
    action_type: ActionType
    target: ResponseTarget
    parameters: ActionParameters
    requested_by: str
    approved_by: str | None
    approval_mode: ApprovalMode
    dry_run: StrictBool
    lab_mode: StrictBool
    policy_version: str
    config_version: str
    reason_codes: Annotated[tuple[str, ...], Field(max_length=16)]
    anomaly_score: Annotated[float, Field(ge=0, le=1, allow_inf_nan=False)]
    observed_at: datetime
    severity: Severity


EffectOutcome = Literal["applied", "already_applied", "simulated", "skipped"]


class EffectResult(BaseModel):
    """What one effect did.

    ``dry_run`` records the mode the response ran in. Internal effects (ADIS's own
    records) are ``applied`` in both modes; a gated effect in dry-run is ``simulated``:
    nothing outside ADIS was touched.
    """

    model_config = ConfigDict(frozen=True, extra="forbid")
    effect: EffectName
    outcome: EffectOutcome
    dry_run: StrictBool
    reference: Annotated[str, Field(max_length=255)] | None = None
    detail: dict[str, JsonValue] = Field(default_factory=dict)

    @model_validator(mode="after")
    def _consistent(self) -> Self:
        if len(json.dumps(self.detail, default=str).encode()) > MAX_DETAIL_BYTES:
            raise ValueError("effect detail is too large")
        if self.outcome == "simulated" and not self.dry_run:
            raise ValueError("only a dry-run effect can be simulated")
        return self


VerificationOutcome = Literal["verified", "not_verified", "not_applicable"]


class VerificationResult(BaseModel):
    """Whether an effect's intended state was observed (never the adapter's word alone)."""

    model_config = ConfigDict(frozen=True, extra="forbid")
    effect: EffectName
    outcome: VerificationOutcome
    reason: Annotated[str, Field(max_length=255)] | None = None
    observed: dict[str, JsonValue] = Field(default_factory=dict)

    @property
    def verified(self) -> bool:
        """Whether the effect may count as done (verified, or nothing to verify)."""
        return self.outcome != "not_verified"
