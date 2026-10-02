"""Authorization and audit helpers shared by the response engine and the future API.

- ``authorization``: roles (viewer, analyst, admin), permissions, principals (operators
  and the system principal of the response engine), :func:`authorize` and the
  self-approval rule.
- ``audit``: the audit event vocabulary, :class:`AuditEntry` and redacted, bounded audit
  metadata (persistence: ``adis.audit_log``).

Ingestion authentication and rate limiting live in ``apps.api``; user authentication (JWT)
comes with the dashboard API in Phase 5 (docs/IMPLEMENTATION_STATUS.md).
"""

from packages.security.audit import (
    AUDIT_EVENT_TYPES,
    MAX_AUDIT_JSON_BYTES,
    AuditEntry,
    AuditEventType,
    AuditResourceType,
    safe_json,
)
from packages.security.authorization import (
    ACTOR_PATTERN,
    RESPONSE_ENGINE_ACTOR,
    ROLE_PERMISSIONS,
    ROLES,
    SYSTEM_ACTOR_PREFIX,
    SYSTEM_PERMISSIONS,
    ActorType,
    AuthorizationError,
    Permission,
    Principal,
    Role,
    authorize,
    ensure_distinct_approver,
    operator_principal,
    system_principal,
    validate_operator_roles,
)

__all__ = [
    "ACTOR_PATTERN",
    "AUDIT_EVENT_TYPES",
    "MAX_AUDIT_JSON_BYTES",
    "RESPONSE_ENGINE_ACTOR",
    "ROLES",
    "ROLE_PERMISSIONS",
    "SYSTEM_ACTOR_PREFIX",
    "SYSTEM_PERMISSIONS",
    "ActorType",
    "AuditEntry",
    "AuditEventType",
    "AuditResourceType",
    "AuthorizationError",
    "Permission",
    "Principal",
    "Role",
    "authorize",
    "ensure_distinct_approver",
    "operator_principal",
    "safe_json",
    "system_principal",
    "validate_operator_roles",
]
