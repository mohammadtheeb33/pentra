"""The response error taxonomy: every failure has one category, never a generic error.

| Category | Meaning | Retried |
|---|---|---|
| ``invalid_request`` | The request or command is malformed, unknown or not allowed now | no |
| ``unauthorized`` | The principal lacks the permission (``AuthorizationError``) | no |
| ``approval_required`` | A human approval is missing | no (wait) |
| ``action_disabled`` | The action's approval mode is ``disabled`` | no |
| ``dry_run`` | Something tried to mutate outside ADIS in dry-run | no |
| ``safety_gate_denied`` | A safety gate failed | no |
| ``transient`` | A dependency that may recover (lab controller, database) | yes, bounded |
| ``permanent`` | The action cannot succeed as asked | no |
| ``verification_failed`` | The intended state was not observed | no (compensate) |
| ``rollback_failed`` | The restore did not happen or was not observed | no (operator) |
| ``integrity`` | A contract or invariant is broken (forged permit, invalid transition) | no |
"""

from collections.abc import Sequence
from typing import ClassVar, Literal

from packages.security.authorization import AuthorizationError

ErrorCategory = Literal[
    "invalid_request",
    "unauthorized",
    "approval_required",
    "action_disabled",
    "dry_run",
    "safety_gate_denied",
    "transient",
    "permanent",
    "verification_failed",
    "rollback_failed",
    "integrity",
]


class ResponseError(Exception):
    """Base of every response failure; ``category`` classifies it."""

    category: ClassVar[ErrorCategory] = "permanent"
    retryable: ClassVar[bool] = False


class InvalidRequestError(ResponseError):
    """A malformed or unknown request, or a command not allowed in the current state."""

    category = "invalid_request"


class NotFoundError(InvalidRequestError):
    """No response (or alert) has the given id."""


class ApprovalRequiredError(ResponseError):
    """The action needs a human approval that has not been given."""

    category = "approval_required"


class ActionDisabledError(ResponseError):
    """The action's approval mode is ``disabled``."""

    category = "action_disabled"


class DryRunViolationError(ResponseError):
    """An external mutation was attempted while dry-run applies."""

    category = "dry_run"


class SafetyGateDeniedError(ResponseError):
    """The central safety gate refused the mutation; ``gates`` lists the failed gates."""

    category = "safety_gate_denied"

    def __init__(self, gates: Sequence[str]) -> None:
        super().__init__("safety gate denied: " + (", ".join(gates) or "no gate passed"))
        self.gates = tuple(gates)


class TransientInfrastructureError(ResponseError):
    """A dependency failed in a way that may recover; the step may be retried (bounded)."""

    category = "transient"
    retryable = True


class PermanentActionError(ResponseError):
    """The action cannot succeed as asked (for example an unknown lab target)."""

    category = "permanent"


class PartialEffectError(PermanentActionError):
    """The controller applied part of the effect and then failed (it must be compensated)."""


class VerificationError(ResponseError):
    """The intended state was not observed after execution."""

    category = "verification_failed"


class RollbackError(ResponseError):
    """The rollback did not run or its restore was not observed."""

    category = "rollback_failed"


class IntegrityError(ResponseError):
    """A contract or invariant is broken; nothing must proceed on this path."""

    category = "integrity"


class InvalidTransitionError(IntegrityError):
    """A status change the state machine does not allow."""

    def __init__(self, current: str, target: str) -> None:
        super().__init__(f"a response cannot move from {current} to {target}")
        self.current = current
        self.target = target


def classify(error: BaseException) -> ErrorCategory:
    """The category of any exception raised on a response path.

    Response errors carry their own; an ``AuthorizationError`` is ``unauthorized``;
    timeouts and connection problems are ``transient``; anything else is ``permanent``.
    """
    if isinstance(error, ResponseError):
        return error.category
    if isinstance(error, AuthorizationError):
        return "unauthorized"
    if isinstance(error, TimeoutError | ConnectionError):
        return "transient"
    return "permanent"
