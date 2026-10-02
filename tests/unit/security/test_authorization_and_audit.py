"""Roles, permissions, the self-approval rule and redacted audit entries."""

import json
from uuid import uuid4

import pytest
from pydantic import ValidationError

from packages.security import (
    AUDIT_EVENT_TYPES,
    MAX_AUDIT_JSON_BYTES,
    ROLE_PERMISSIONS,
    SYSTEM_PERMISSIONS,
    AuditEntry,
    AuthorizationError,
    authorize,
    ensure_distinct_approver,
    operator_principal,
    safe_json,
    system_principal,
    validate_operator_roles,
)

ROLES = {"vera": "viewer", "alice": "analyst", "olivia": "admin"}


@pytest.mark.parametrize(
    ("actor", "permission", "allowed"),
    [
        ("vera", "responses:read", True),
        ("vera", "responses:approve", False),
        ("alice", "responses:approve", True),
        ("alice", "responses:approve_isolation", False),
        ("alice", "responses:rollback", True),
        ("alice", "responses:emergency_rollback", False),
        ("alice", "alerts:acknowledge", True),
        ("olivia", "responses:approve_isolation", True),
        ("olivia", "responses:emergency_rollback", True),
        ("mallory", "responses:read", False),
    ],
)
def test_role_permissions(actor: str, permission: str, allowed: bool) -> None:
    principal = operator_principal(actor, ROLES)  # type: ignore[arg-type]
    if allowed:
        authorize(principal, permission)  # type: ignore[arg-type]
    else:
        with pytest.raises(AuthorizationError, match=f"{actor} may not {permission}"):
            authorize(principal, permission)  # type: ignore[arg-type]


def test_no_operator_role_can_execute_and_the_engine_cannot_approve() -> None:
    assert all("responses:execute" not in permissions for permissions in ROLE_PERMISSIONS.values())
    engine = system_principal()
    assert engine.can("responses:execute")
    for permission in ("responses:approve", "responses:approve_isolation", "responses:reject"):
        assert permission not in SYSTEM_PERMISSIONS
        with pytest.raises(AuthorizationError):
            authorize(engine, permission)


def test_operators_can_never_pose_as_the_system() -> None:
    with pytest.raises(AuthorizationError, match="not a valid operator id"):
        operator_principal("system:response-engine", ROLES)  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="system:<name>"):
        system_principal("response-engine")


def test_an_unknown_operator_is_refused_as_such() -> None:
    with pytest.raises(AuthorizationError, match="unknown operator"):
        authorize(operator_principal("mallory", ROLES), "responses:read")  # type: ignore[arg-type]


def test_self_approval_is_refused() -> None:
    ensure_distinct_approver("system:response-engine", "alice")
    with pytest.raises(AuthorizationError, match="self-approval"):
        ensure_distinct_approver("alice", "alice")


def test_operator_maps_are_validated() -> None:
    assert validate_operator_roles({"alice": "analyst"}) == {"alice": "analyst"}
    with pytest.raises(ValueError, match="roles"):
        validate_operator_roles({"alice": "root"})
    with pytest.raises(ValueError, match="operator ids"):
        validate_operator_roles({"system:x": "admin"})


# ------------------------------------------------------------------------ audit entries


def entry(**changes: object) -> AuditEntry:
    values: dict[str, object] = {
        "event_type": "approval.approved",
        "actor_type": "operator",
        "actor_id": "alice",
        "resource_type": "response",
        "resource_id": str(uuid4()),
        "trace_id": "0af7651916cd43dd8448eb211c80319c",
        **changes,
    }
    return AuditEntry.model_validate(values)


def test_secrets_are_redacted_by_key_and_by_value() -> None:
    audited = entry(
        metadata={
            "reason": "ok Authorization: Bearer abcdefghijklmnopqrstuvwxyz password=hunter2",
            "api_key": "sk-123456",
            "token": "t0k3n",
            "nested": {
                "dsn": "postgresql://u:secret@db/x",
                "note": "-----BEGIN PRIVATE KEY-----\nabc\n-----END PRIVATE KEY-----",
            },
        },
        after_state={"status": "approved", "password": "x"},
    )
    stored = json.dumps([audited.metadata, audited.after_state])
    for secret in (
        "abcdefghijklmnopqrstuvwxyz",
        "hunter2",
        "sk-123456",
        "t0k3n",
        "secret@",
        "abc\n",
    ):
        assert secret not in stored
    assert audited.metadata["api_key"] == "[REDACTED]"
    assert audited.after_state == {"status": "approved", "password": "[REDACTED]"}


def test_audit_json_is_bounded() -> None:
    audited = entry(metadata={"blob": "x" * (MAX_AUDIT_JSON_BYTES + 1)})
    assert audited.metadata["truncated"] is True
    assert safe_json(None) is None


@pytest.mark.parametrize(
    ("actor_type", "actor_id"),
    [("operator", "system:response-engine"), ("system", "alice"), ("operator", "bad actor")],
)
def test_the_actor_must_be_consistent(actor_type: str, actor_id: str) -> None:
    with pytest.raises(ValidationError):
        entry(actor_type=actor_type, actor_id=actor_id)


def test_the_vocabulary_covers_every_lifecycle_event() -> None:
    required = {
        "response.requested",
        "approval.requested",
        "approval.approved",
        "approval.rejected",
        "response.cancelled",
        "execution.started",
        "execution.succeeded",
        "execution.failed",
        "verification.succeeded",
        "verification.failed",
        "rollback.requested",
        "rollback.started",
        "rollback.succeeded",
        "rollback.failed",
        "safety_gate.denied",
        "config.changed",
    }
    assert required <= set(AUDIT_EVENT_TYPES)
    with pytest.raises(ValidationError):
        entry(event_type="response.deleted")
