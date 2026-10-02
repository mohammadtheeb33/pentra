"""The central safety gate: the only place that lets anything change outside ADIS.

:func:`evaluate` turns the facts about one response (configuration, eligibility verdict,
approval, authorization, preconditions) into a :class:`GateReport`: which gates passed,
which failed, and one outcome:

- ``deny``: an applicable gate failed (or the approval was rejected or has expired);
- ``await_approval``: everything passes except a human approval that has not been given;
- ``simulate``: everything passes, but dry-run applies: record the effect, touch nothing;
- ``execute``: every gate passed.

Only :func:`issue_permit` can create a :class:`MutationPermit`, and only from an
``execute`` report. Lab controllers refuse to mutate without a permit that names the same
response, action, target, execution id and purpose. ``DRY_RUN`` is therefore enforced
here, once, and not by each action remembering to check it.

The approval mode the gate applies is :func:`governing_approval_mode`: the stricter of
the mode a response was created under and the one configured now.
"""

from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Final, Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, JsonValue

from packages.execution.contracts import ActionType, ApprovalMode, Impact, ResponseTarget
from packages.execution.errors import DryRunViolationError, IntegrityError, SafetyGateDeniedError

Gate = Literal[
    "action_enabled",
    "target_valid",
    "eligibility",
    "fresh_recommendation",
    "preconditions",
    "lab_mode",
    "target_allowlisted",
    "authorized",
    "approval",
    "idempotency",
    "dry_run",
]
"""Every gate, in evaluation order (``dry_run`` is always the last switch)."""

GATES: Final[tuple[Gate, ...]] = (
    "action_enabled",
    "target_valid",
    "eligibility",
    "fresh_recommendation",
    "preconditions",
    "lab_mode",
    "target_allowlisted",
    "authorized",
    "approval",
    "idempotency",
    "dry_run",
)

GateOutcome = Literal["execute", "simulate", "await_approval", "deny"]
Purpose = Literal["admission", "execution", "rollback"]
"""When the gate runs: when a response is first processed, before its gated effect runs,
or before its rollback runs."""

ApprovalState = Literal["not_required", "missing", "approved", "rejected", "expired"]
Precondition = Literal["threat_closed", "conflicting_response", "unknown_target"]

_APPLICABLE: Final[dict[tuple[Purpose, Impact], tuple[Gate, ...]]] = {
    # Safe actions only write ADIS's own records: no lab, approval or dry-run gate.
    ("admission", "safe"): ("action_enabled", "target_valid", "authorized"),
    ("execution", "safe"): ("action_enabled", "target_valid", "authorized"),
    (
        "admission",
        "high",
    ): (
        "action_enabled",
        "target_valid",
        "eligibility",
        "fresh_recommendation",
        "preconditions",
        "lab_mode",
        "target_allowlisted",
        "authorized",
        "approval",
        "dry_run",
    ),
    (
        "execution",
        "high",
    ): (
        "action_enabled",
        "target_valid",
        "eligibility",
        "preconditions",
        "lab_mode",
        "target_allowlisted",
        "authorized",
        "approval",
        "idempotency",
        "dry_run",
    ),
    # Undoing ADIS's own change still mutates the lab: same lab, target and mode gates.
    ("rollback", "high"): (
        "target_valid",
        "lab_mode",
        "target_allowlisted",
        "authorized",
        "idempotency",
        "dry_run",
    ),
}


@dataclass(frozen=True, slots=True)
class GateFacts:
    """Everything the gate decides on, gathered by the caller.

    Attributes:
        purpose: Admission, execution or rollback.
        impact: The action's impact (safe actions skip the lab gates).
        approval_mode: The action's configured approval mode.
        target_valid: The target is a canonical host id.
        eligible: The decision's eligibility verdict (high impact only).
        fresh: The recommendation is not older than the configured maximum.
        precondition_failures: Preconditions that do not hold.
        lab_mode: ``RESPONSE_LAB_MODE``.
        target_allowlisted: The target is in ``RESPONSE_LAB_TARGETS``.
        authorized: The acting principal holds the needed permission.
        approval: The state of the human approval.
        claimed: This worker won the compare-and-set claim on the response.
        dry_run: ``DRY_RUN`` or the response's own dry-run flag.
    """

    purpose: Purpose
    impact: Impact
    approval_mode: ApprovalMode
    target_valid: bool
    eligible: bool
    fresh: bool
    precondition_failures: tuple[Precondition, ...]
    lab_mode: bool
    target_allowlisted: bool
    authorized: bool
    approval: ApprovalState
    claimed: bool
    dry_run: bool


class GateReport(BaseModel):
    """The gate's verdict, stored with the response and audited."""

    model_config = ConfigDict(frozen=True, extra="forbid")
    purpose: Purpose
    outcome: GateOutcome
    passed: tuple[Gate, ...]
    failed: tuple[Gate, ...]
    preconditions: tuple[Precondition, ...]
    approval: ApprovalState
    approval_mode: ApprovalMode
    dry_run: bool

    def to_json(self) -> dict[str, JsonValue]:
        """The report as stored JSON."""
        return self.model_dump(mode="json")


def _holds(gate: Gate, facts: GateFacts) -> bool:
    checks: dict[Gate, bool] = {
        "action_enabled": facts.approval_mode != "disabled",
        "target_valid": facts.target_valid,
        "eligibility": facts.eligible,
        "fresh_recommendation": facts.fresh,
        "preconditions": not facts.precondition_failures,
        "lab_mode": facts.lab_mode,
        "target_allowlisted": facts.target_allowlisted,
        "authorized": facts.authorized,
        "approval": facts.approval in {"not_required", "approved"},
        "idempotency": facts.claimed,
        "dry_run": not facts.dry_run,
    }
    return checks[gate]


def evaluate(facts: GateFacts) -> GateReport:
    """Apply every gate that applies to ``facts`` and decide the outcome (see module docs).

    A hard failure always wins over a missing approval, so nobody is asked to approve
    something that could not run anyway.
    """
    applicable = _APPLICABLE.get((facts.purpose, facts.impact))
    if applicable is None:
        raise IntegrityError("a safe action has nothing to roll back")
    passed = tuple(gate for gate in applicable if _holds(gate, facts))
    failed = tuple(gate for gate in applicable if gate not in passed)
    hard = [gate for gate in failed if gate not in {"approval", "dry_run"}]
    if hard or facts.approval in {"rejected", "expired"}:
        outcome: GateOutcome = "deny"
    elif "approval" in failed:
        outcome = "await_approval"
    elif "dry_run" in failed:
        outcome = "simulate"
    else:
        outcome = "execute"
    return GateReport(
        purpose=facts.purpose,
        outcome=outcome,
        passed=passed,
        failed=failed,
        preconditions=facts.precondition_failures,
        approval=facts.approval,
        approval_mode=facts.approval_mode,
        dry_run=facts.dry_run,
    )


def governing_approval_mode(
    recorded: ApprovalMode, configured: ApprovalMode, *, impact: Impact
) -> ApprovalMode:
    """The approval mode that governs a response now (ADIS-P4-002).

    A response records the mode configured when it was created; the engine may since have
    been restarted with another configuration. The stricter one governs, so a tightened
    configuration applies at once to responses already admitted or approved (an action
    disabled is the operator's kill switch; an action no longer automatic needs a human),
    while a loosened one never removes a requirement a response was created under.

    - ``disabled`` in either: ``disabled``;
    - a safe action otherwise: ``automatic`` (it only writes ADIS's own records and never
      waits for a human; the configuration refuses anything else);
    - ``human_required`` in either: ``human_required``;
    - else ``automatic``.
    """
    if "disabled" in (recorded, configured):
        return "disabled"
    if impact == "safe":
        return "automatic"
    if "human_required" in (recorded, configured):
        return "human_required"
    return "automatic"


PermitPurpose = Literal["apply", "rollback"]
_PERMIT_FOR: Final[dict[Purpose, PermitPurpose]] = {"execution": "apply", "rollback": "rollback"}
_GATE_TOKEN: Final = object()
"""Module-private: only :func:`issue_permit` can construct a permit (a static test checks
that nothing else in the repository refers to this name)."""


class MutationPermit:
    """Proof that the safety gate allowed one mutation of one lab target.

    Immutable. Lab controllers call :meth:`require` with what they are about to do and
    refuse on any mismatch.
    """

    __slots__ = ("action", "execution_id", "issued_at", "purpose", "response_id", "target_id")

    action: ActionType
    execution_id: str
    issued_at: datetime
    purpose: PermitPurpose
    response_id: UUID
    target_id: str

    def __init__(
        self,
        token: object,
        *,
        response_id: UUID,
        action: ActionType,
        target_id: str,
        execution_id: str,
        purpose: PermitPurpose,
    ) -> None:
        if token is not _GATE_TOKEN:
            raise IntegrityError("mutation permits are issued by the safety gate only")
        for name, value in (
            ("response_id", response_id),
            ("action", action),
            ("target_id", target_id),
            ("execution_id", execution_id),
            ("purpose", purpose),
            ("issued_at", datetime.now(UTC)),
        ):
            object.__setattr__(self, name, value)

    def __setattr__(self, name: str, value: object) -> None:
        raise AttributeError("mutation permits are immutable")

    def require(
        self, *, action: str, target_id: str, execution_id: str, purpose: PermitPurpose
    ) -> None:
        """Refuse a mutation this permit was not issued for.

        Raises:
            IntegrityError: Any of the four differs from the permit.
        """
        if (self.action, self.target_id, self.execution_id, self.purpose) != (
            action,
            target_id,
            execution_id,
            purpose,
        ):
            raise IntegrityError("the mutation does not match its permit")


def issue_permit(
    report: GateReport,
    *,
    response_id: UUID,
    action: ActionType,
    target: ResponseTarget,
    execution_id: str,
) -> MutationPermit:
    """A permit for the mutation ``report`` allowed.

    Raises:
        DryRunViolationError: The report's outcome is ``simulate``.
        SafetyGateDeniedError: The outcome is ``deny`` or ``await_approval``.
        IntegrityError: The report was made for admission (admission never mutates).
    """
    if report.outcome == "simulate":
        raise DryRunViolationError("dry-run applies: nothing outside ADIS may change")
    if report.outcome != "execute":
        raise SafetyGateDeniedError(report.failed)
    purpose = _PERMIT_FOR.get(report.purpose)
    if purpose is None:
        raise IntegrityError("admission never mutates; evaluate for execution or rollback")
    return MutationPermit(
        _GATE_TOKEN,
        response_id=response_id,
        action=action,
        target_id=target.target_id,
        execution_id=execution_id,
        purpose=purpose,
    )


def external_delivery_allowed(*, dry_run: bool) -> bool:
    """Whether a notification may leave ADIS: never while dry-run applies."""
    return not dry_run
