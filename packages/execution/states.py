"""The one authoritative response state machine.

Every status change goes through :func:`ensure_transition`; anything not listed in
:data:`TRANSITIONS` raises :class:`~packages.execution.errors.InvalidTransitionError`.
The database update that applies a change is a compare-and-set on the expected status,
so two workers can never both apply a transition from the same state.
"""

from collections.abc import Mapping
from types import MappingProxyType
from typing import Final

from packages.execution.contracts import RESPONSE_STATUSES, ResponseStatus
from packages.execution.errors import InvalidTransitionError

TRANSITIONS: Final[Mapping[ResponseStatus, frozenset[ResponseStatus]]] = MappingProxyType(
    {
        # Admission: safe actions run their effects, high-impact ones wait or are denied.
        "recommended": frozenset(
            {"executing", "pending_approval", "approved", "cancelled", "failed"}
        ),
        "pending_approval": frozenset({"approved", "cancelled"}),
        # The lab could not be reached within the attempt budget, or a contract broke.
        "approved": frozenset({"executing", "cancelled", "failed"}),
        # A failed verification or a partial effect is compensated right away.
        "executing": frozenset({"successful", "failed", "rolling_back"}),
        "successful": frozenset({"rollback_pending"}),
        "failed": frozenset({"rollback_pending"}),
        "rollback_pending": frozenset({"rolling_back", "rollback_failed"}),
        "rolling_back": frozenset({"rolled_back", "rollback_failed"}),
        # Only an emergency retry (admin) leaves a failed rollback.
        "rollback_failed": frozenset({"rollback_pending"}),
        "rolled_back": frozenset(),
        "cancelled": frozenset(),
    }
)
"""Allowed successors of every status."""

if set(TRANSITIONS) != set(RESPONSE_STATUSES):  # pragma: no cover - import-time guard
    raise RuntimeError("every response status needs an entry in TRANSITIONS")


def can_transition(current: ResponseStatus, target: ResponseStatus) -> bool:
    """Whether ``current → target`` is allowed."""
    return target in TRANSITIONS[current]


def ensure_transition(current: ResponseStatus, target: ResponseStatus) -> None:
    """Refuse a transition the state machine does not allow.

    Raises:
        InvalidTransitionError: If ``current → target`` is not in :data:`TRANSITIONS`.
    """
    if not can_transition(current, target):
        raise InvalidTransitionError(current, target)
