"""Phase 4 response execution contracts, shared by the response engine and its operators.

Pure modules (no I/O):

- ``contracts``: the action domain (Phase 3 decisions minus ``no_action``), response
  states, approval modes, targets, the response context and effect results;
- ``states``: the one authoritative state machine;
- ``errors``: the error taxonomy;
- ``plans``: the fixed plan of every action (the registry);
- ``safety``: the central safety gate and the mutation permits it alone can issue;
- ``identity``: deterministic response, idempotency and effect ids;
- ``auditing``: audit entries about responses.

``operations`` (database I/O) holds the operator commands (approve, reject, cancel,
request a rollback, acknowledge an alert), which only record decisions; the worker in
``apps.response_engine`` performs every mutation. See docs/RESPONSE_ENGINE.md.
"""

from packages.execution.contracts import (
    ACTION_TYPES,
    APPROVAL_MODES,
    FINAL_STATUSES,
    HONEYPOT_TEMPLATES,
    RESPONSE_STATUSES,
    SAFE_EFFECTS,
    WORK_STATUSES,
    ActionParameters,
    ActionType,
    ApprovalMode,
    EffectName,
    EffectResult,
    Impact,
    ResponseContext,
    ResponseStatus,
    ResponseTarget,
    Reversibility,
    StatusReason,
    VerificationResult,
)
from packages.execution.errors import (
    ErrorCategory,
    IntegrityError,
    InvalidRequestError,
    InvalidTransitionError,
    ResponseError,
    SafetyGateDeniedError,
    classify,
)
from packages.execution.plans import (
    ACTION_REGISTRY,
    HIGH_IMPACT_ACTIONS,
    NEVER_AUTOMATIC,
    ActionSpec,
    EffectSpec,
    resolve_action,
)
from packages.execution.safety import (
    GATES,
    Gate,
    GateFacts,
    GateReport,
    MutationPermit,
    evaluate,
    governing_approval_mode,
    issue_permit,
)
from packages.execution.states import TRANSITIONS, can_transition, ensure_transition

__all__ = [
    "ACTION_REGISTRY",
    "ACTION_TYPES",
    "APPROVAL_MODES",
    "FINAL_STATUSES",
    "GATES",
    "HIGH_IMPACT_ACTIONS",
    "HONEYPOT_TEMPLATES",
    "NEVER_AUTOMATIC",
    "RESPONSE_STATUSES",
    "SAFE_EFFECTS",
    "TRANSITIONS",
    "WORK_STATUSES",
    "ActionParameters",
    "ActionSpec",
    "ActionType",
    "ApprovalMode",
    "EffectName",
    "EffectResult",
    "EffectSpec",
    "ErrorCategory",
    "Gate",
    "GateFacts",
    "GateReport",
    "Impact",
    "IntegrityError",
    "InvalidRequestError",
    "InvalidTransitionError",
    "MutationPermit",
    "ResponseContext",
    "ResponseError",
    "ResponseStatus",
    "ResponseTarget",
    "Reversibility",
    "SafetyGateDeniedError",
    "StatusReason",
    "VerificationResult",
    "can_transition",
    "classify",
    "ensure_transition",
    "evaluate",
    "governing_approval_mode",
    "issue_permit",
    "resolve_action",
]
