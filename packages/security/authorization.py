"""Roles, permissions and principals: who may read, approve, cancel or roll back responses.

Roles are the ones ARCHITECTURE §7 proposed (viewer, analyst, admin). Until Phase 6 binds
actors to Supabase Auth identities, operators are configured in ``RESPONSE_OPERATORS``
(actor id → role). The response engine itself acts as the system principal
``system:response-engine``: it executes and cancels, but can never approve. Every check
goes through :func:`authorize`, which raises :class:`AuthorizationError`.
"""

import re
from collections.abc import Mapping
from dataclasses import dataclass
from types import MappingProxyType
from typing import Final, Literal

Role = Literal["viewer", "analyst", "admin"]
ROLES: Final[tuple[Role, ...]] = ("viewer", "analyst", "admin")

Permission = Literal[
    "responses:read",
    "responses:approve",
    "responses:approve_isolation",
    "responses:reject",
    "responses:cancel",
    "responses:rollback",
    "responses:emergency_rollback",
    "responses:execute",
    "alerts:acknowledge",
    "memory:correct",
    "control:manage",
    "detections:label",
]
"""The bounded vocabulary of permissions. ``memory:correct``: rewrite an immune memory
aggregate from its evidence (``memory rebuild --apply``, ADIS-P45-008). ``control:manage``:
request control-plane jobs (training, model activation, service actions, sensors) and
register monitored networks; a control worker executes them, never the requester."""

ActorType = Literal["system", "operator"]

_VIEWER: Final[frozenset[Permission]] = frozenset({"responses:read"})
_ANALYST: Final[frozenset[Permission]] = _VIEWER | {
    "responses:approve",
    "responses:reject",
    "responses:cancel",
    "responses:rollback",
    "alerts:acknowledge",
    "detections:label",
}
_ADMIN: Final[frozenset[Permission]] = _ANALYST | {
    "responses:approve_isolation",
    "responses:emergency_rollback",
    "memory:correct",
    "control:manage",
}

ROLE_PERMISSIONS: Final[Mapping[Role, frozenset[Permission]]] = MappingProxyType(
    {"viewer": _VIEWER, "analyst": _ANALYST, "admin": _ADMIN}
)
"""What each operator role may do. No role may execute: only the engine does."""

SYSTEM_PERMISSIONS: Final[frozenset[Permission]] = frozenset(
    {"responses:read", "responses:execute", "responses:cancel", "responses:rollback"}
)
"""The engine executes, cancels on gate denials or expiry, and compensates a failed
verification by rolling back. It never approves, rejects or acknowledges."""

SYSTEM_ACTOR_PREFIX: Final = "system:"
RESPONSE_ENGINE_ACTOR: Final = "system:response-engine"
ACTOR_PATTERN: Final = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._@-]{0,127}$")
"""Operator ids: no colon, so no operator can pose as a ``system:`` principal."""


class AuthorizationError(PermissionError):
    """A principal may not do what it asked. The message names the actor and permission."""

    def __init__(self, actor_id: str, permission: str, reason: str = "not permitted") -> None:
        super().__init__(f"{actor_id} may not {permission}: {reason}")
        self.actor_id = actor_id
        self.permission = permission
        self.reason = reason


@dataclass(frozen=True, slots=True)
class Principal:
    """Someone or something acting on responses, with its effective permissions."""

    actor_type: ActorType
    actor_id: str
    role: Role | None
    permissions: frozenset[Permission]

    def can(self, permission: Permission) -> bool:
        """Whether the principal holds ``permission``."""
        return permission in self.permissions


def system_principal(actor_id: str = RESPONSE_ENGINE_ACTOR) -> Principal:
    """The response engine's own principal."""
    if not actor_id.startswith(SYSTEM_ACTOR_PREFIX):
        raise ValueError("system principals are named system:<name>")
    return Principal("system", actor_id, None, SYSTEM_PERMISSIONS)


def operator_principal(actor_id: str, roles: Mapping[str, Role]) -> Principal:
    """The operator ``actor_id`` with the role configured for it.

    An unknown operator gets no role and no permission, so every check refuses it and
    the refusal can be audited under its name.

    Raises:
        AuthorizationError: If ``actor_id`` is not a valid operator id (for example a
            ``system:`` name).
    """
    if ACTOR_PATTERN.fullmatch(actor_id) is None:
        raise AuthorizationError("<invalid actor>", "act", "not a valid operator id")
    role = roles.get(actor_id)
    permissions = ROLE_PERMISSIONS[role] if role is not None else frozenset()
    return Principal("operator", actor_id, role, permissions)


def authorize(principal: Principal, permission: Permission) -> None:
    """Refuse ``permission`` unless ``principal`` holds it.

    Raises:
        AuthorizationError: The principal lacks the permission.
    """
    if principal.can(permission):
        return
    unknown = principal.actor_type == "operator" and principal.role is None
    reason = "unknown operator" if unknown else "role does not grant it"
    raise AuthorizationError(principal.actor_id, permission, reason)


def ensure_distinct_approver(requested_by: str, approver: str) -> None:
    """Refuse self-approval: whoever requested a response may not approve it.

    Raises:
        AuthorizationError: ``approver`` is the requester.
    """
    if requested_by == approver:
        raise AuthorizationError(approver, "responses:approve", "self-approval is not allowed")


def validate_operator_roles(roles: Mapping[str, str]) -> dict[str, Role]:
    """Check an operator map (actor id → role) and return it typed.

    Raises:
        ValueError: An actor id is invalid or a role unknown (the message names no value).
    """
    checked: dict[str, Role] = {}
    for actor, role in roles.items():
        if ACTOR_PATTERN.fullmatch(actor) is None:
            raise ValueError("operator ids must be 1-128 characters of [A-Za-z0-9._@-]")
        if role not in ROLES:
            raise ValueError("operator roles must be viewer, analyst or admin")
        checked[actor] = role
    return checked
