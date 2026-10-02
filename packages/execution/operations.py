"""Operator commands on responses: approve, reject, cancel, request a rollback, acknowledge.

Commands only **record decisions**; the response engine's worker performs every external
mutation, after re-evaluating the safety gate. Each command:

1. resolves the operator to a principal (``RESPONSE_OPERATORS``) and checks the
   permission the command needs for this action (isolation needs ``approve_isolation``);
2. locks the response row, so concurrent commands are serialized, and checks the state
   machine (an approval of a response that is no longer ``pending_approval`` is refused,
   which also covers double approvals and approvals after cancellation);
3. applies the change with a compare-and-set and appends its audit entry in the same
   transaction.

A refused authorization is audited in its own transaction (``authorization.denied``)
and re-raised. Expiry is applied, committed and then reported, so an expired approval
window is recorded as such even though the command fails.

Time is the database's, like every deadline the engine applies (ADIS-P4-012): the
approval window, ``approved_at``, ``completed_at`` and ``acknowledged_at`` never depend on
the clock of the host that runs the command.
"""

import logging
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from datetime import datetime
from typing import Final, Literal, cast
from uuid import UUID

from pydantic import JsonValue
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from packages.database import Database
from packages.database.ids import uuid7
from packages.database.models import ResponseActionRecord
from packages.database.repositories import AuditRepository, ResponseRepository
from packages.execution.auditing import response_entry
from packages.execution.contracts import ResponseStatus
from packages.execution.errors import InvalidRequestError, NotFoundError
from packages.execution.plans import resolve_action
from packages.execution.states import ensure_transition
from packages.observability import redact_text
from packages.security.audit import AuditEntry
from packages.security.authorization import (
    AuthorizationError,
    Permission,
    Principal,
    Role,
    authorize,
    ensure_distinct_approver,
    operator_principal,
)

logger = logging.getLogger(__name__)

MIN_REASON: Final = 10
MAX_REASON: Final = 1_000
CANCELLABLE: Final[frozenset[ResponseStatus]] = frozenset(
    {"recommended", "pending_approval", "approved"}
)


class ApprovalExpiredError(InvalidRequestError):
    """The approval window closed; the response was cancelled as expired."""


@dataclass(frozen=True, slots=True)
class OperatorPolicy:
    """What operator commands need from the configuration."""

    roles: Mapping[str, Role]
    config_version: str


@dataclass(frozen=True, slots=True)
class CommandResult:
    """The outcome of a command: the response (or alert) and its new status."""

    resource_id: UUID
    status: str


def _reason(text: str) -> str:
    """The operator's reason, scrubbed of recognizable secrets (it is stored and audited)."""
    cleaned = redact_text(text.strip())
    if not MIN_REASON <= len(cleaned) <= MAX_REASON:
        raise InvalidRequestError(f"give a reason of {MIN_REASON} to {MAX_REASON} characters")
    return cleaned


class ResponseOperations:
    """Operator commands against the database (see the module documentation)."""

    def __init__(
        self,
        database: Database,
        policy: OperatorPolicy,
        *,
        clock: Callable[[], datetime] | None = None,
    ) -> None:
        """Commands on ``database``; ``clock`` overrides the database's clock (tests only)."""
        self._database = database
        self._policy = policy
        self._clock = clock

    async def _now(self, session: AsyncSession) -> datetime:
        """The database's time (the transaction's start), unless a clock was injected."""
        if self._clock is not None:
            return self._clock()
        now: datetime = (await session.execute(select(func.now()))).scalar_one()
        return now

    def principal(self, actor: str) -> Principal:
        """The operator ``actor`` with its configured role (no role: no permission)."""
        return operator_principal(actor, self._policy.roles)

    async def approve(self, response_id: UUID, *, actor: str, reason: str) -> CommandResult:
        """Approve a response that waits for a human (see the module documentation).

        Raises:
            AuthorizationError: The operator may not approve this action, or requested it.
            ApprovalExpiredError: The approval window had closed (now recorded).
            InvalidRequestError: The response is not pending approval, or the reason is
                missing.
            NotFoundError: No such response.
        """
        return await self._decide(response_id, actor=actor, reason=reason, approve=True)

    async def reject(self, response_id: UUID, *, actor: str, reason: str) -> CommandResult:
        """Reject a response that waits for a human; it is cancelled (``approval_rejected``)."""
        return await self._decide(response_id, actor=actor, reason=reason, approve=False)

    async def cancel(self, response_id: UUID, *, actor: str, reason: str) -> CommandResult:
        """Cancel a response that has not started executing (``operator_cancelled``)."""
        text = _reason(reason)
        principal = self.principal(actor)
        await self._authorize(principal, "responses:cancel", response_id, "cancel")
        async with self._database.transaction() as session:
            repo = ResponseRepository(session)
            response = await self._locked(repo, response_id)
            current = cast(ResponseStatus, response.status)
            if current not in CANCELLABLE:
                raise InvalidRequestError(f"a response that is {current} cannot be cancelled")
            ensure_transition(current, "cancelled")
            now = await self._now(session)
            await self._update(
                repo,
                response,
                {"status": "cancelled", "status_reason": "operator_cancelled", "completed_at": now},
            )
            await AuditRepository(session).append(
                response_entry(
                    "response.cancelled",
                    response,
                    principal,
                    config_version=self._policy.config_version,
                    before=current,
                    after="cancelled",
                    metadata={"reason": text, "status_reason": "operator_cancelled"},
                )
            )
        return CommandResult(response_id, "cancelled")

    async def request_rollback(
        self, response_id: UUID, *, actor: str, reason: str
    ) -> CommandResult:
        """Ask the worker to roll back an executed lab action (``rollback_pending``).

        A failed rollback can be retried only with ``responses:emergency_rollback``.

        Raises:
            AuthorizationError: The operator lacks the permission.
            InvalidRequestError: Nothing to roll back (safe or dry-run response, no
                captured pre-state, an irreversible action) or the wrong status.
            NotFoundError: No such response.
        """
        text = _reason(reason)
        principal = self.principal(actor)
        async with self._database.session() as session:
            stored = await ResponseRepository(session).get(response_id)
        if stored is None:
            raise NotFoundError("no such response")
        permission: Permission = (
            "responses:emergency_rollback"
            if stored.status == "rollback_failed"
            else "responses:rollback"
        )
        await self._authorize(principal, permission, response_id, "rollback")
        async with self._database.transaction() as session:
            repo = ResponseRepository(session)
            response = await self._locked(repo, response_id)
            current = cast(ResponseStatus, response.status)
            spec = resolve_action(response.action_type)
            if spec.impact != "high" or response.dry_run:
                raise InvalidRequestError("only an executed lab action can be rolled back")
            if spec.reversibility in {"irreversible", "not_applicable"}:
                raise InvalidRequestError("this action cannot be rolled back")
            if response.rollback_metadata is None:
                raise InvalidRequestError("no pre-state was captured: nothing was changed")
            if current not in {"successful", "failed", "rollback_failed"}:
                raise InvalidRequestError(f"a response that is {current} cannot be rolled back")
            if current == "rollback_failed" and permission != "responses:emergency_rollback":
                raise InvalidRequestError("retrying a failed rollback is an emergency rollback")
            ensure_transition(current, "rollback_pending")
            now = await self._now(session)
            await self._update(
                repo,
                response,
                {
                    "status": "rollback_pending",
                    "rollback_requested_by": principal.actor_id,
                    "rollback_requested_at": now,
                },
            )
            await AuditRepository(session).append(
                response_entry(
                    "rollback.requested",
                    response,
                    principal,
                    config_version=self._policy.config_version,
                    before=current,
                    after="rollback_pending",
                    metadata={"reason": text, "emergency": current == "rollback_failed"},
                )
            )
        return CommandResult(response_id, "rollback_pending")

    async def acknowledge_alert(self, alert_id: UUID, *, actor: str) -> CommandResult:
        """Acknowledge an open alert.

        Raises:
            AuthorizationError: The operator may not acknowledge alerts.
            InvalidRequestError: The alert is not open.
            NotFoundError: No such alert.
        """
        principal = self.principal(actor)
        async with self._database.session() as session:
            stored = await ResponseRepository(session).alert(alert_id)
        if stored is None:
            raise NotFoundError("no such alert")
        await self._authorize(
            principal, "alerts:acknowledge", stored.response_id, "acknowledge_alert"
        )
        async with self._database.transaction() as session:
            repo = ResponseRepository(session)
            alert = await repo.alert(alert_id, for_update=True)
            if alert is None:
                raise NotFoundError("no such alert")
            if alert.status != "open":
                raise InvalidRequestError(f"the alert is already {alert.status}")
            await repo.acknowledge_alert(
                alert_id, actor=principal.actor_id, at=await self._now(session)
            )
            response = await repo.get(alert.response_id)
            if response is None:  # pragma: no cover - the foreign key keeps it
                raise NotFoundError("the alert's response vanished")
            await AuditRepository(session).append(
                response_entry(
                    "alert.acknowledged",
                    response,
                    principal,
                    config_version=self._policy.config_version,
                    resource_type="alert",
                    resource_id=str(alert_id),
                    metadata={"alert_status": "acknowledged"},
                )
            )
        return CommandResult(alert_id, "acknowledged")

    async def _decide(
        self, response_id: UUID, *, actor: str, reason: str, approve: bool
    ) -> CommandResult:
        text = _reason(reason)
        principal = self.principal(actor)
        async with self._database.session() as session:
            stored = await ResponseRepository(session).get(response_id)
        if stored is None:
            raise NotFoundError("no such response")
        spec = resolve_action(stored.action_type)
        if spec.approve_permission is None:
            raise InvalidRequestError("a safe action needs no approval")
        permission: Permission = spec.approve_permission if approve else "responses:reject"
        command = "approve" if approve else "reject"
        await self._authorize(principal, permission, response_id, command)
        if approve:
            try:
                ensure_distinct_approver(stored.requested_by, principal.actor_id)
            except AuthorizationError as error:
                await self._audit_denied(principal, error, response_id, command)
                raise
        expired = False
        async with self._database.transaction() as session:
            repo = ResponseRepository(session)
            response = await self._locked(repo, response_id)
            current = cast(ResponseStatus, response.status)
            if current != "pending_approval":
                raise InvalidRequestError(
                    f"a response that is {current} is not waiting for approval"
                )
            now = await self._now(repo.session)
            if response.expires_at is not None and now >= response.expires_at:
                expired = True
                await self._expire(repo, response, principal, now)
            else:
                await self._record_decision(repo, response, principal, text, approve, now)
        if expired:
            raise ApprovalExpiredError("the approval window had closed; the response expired")
        return CommandResult(response_id, "approved" if approve else "cancelled")

    async def _record_decision(
        self,
        repo: ResponseRepository,
        response: ResponseActionRecord,
        principal: Principal,
        reason: str,
        approve: bool,
        now: datetime,
    ) -> None:
        target: ResponseStatus = "approved" if approve else "cancelled"
        ensure_transition("pending_approval", target)
        role = principal.role
        if role is None:  # pragma: no cover - authorize refused principals without a role
            raise AuthorizationError(principal.actor_id, "responses:approve")
        recorded = await repo.record_approval(
            {
                "id": uuid7(),
                "response_id": response.id,
                "decision": "approved" if approve else "rejected",
                "actor_id": principal.actor_id,
                "actor_role": role,
                "reason": reason,
                "policy_version": response.policy_version,
                "config_version": self._policy.config_version,
            }
        )
        if not recorded:  # the row lock makes this a backstop for the unique index
            raise InvalidRequestError("a decision on this response is already recorded")
        values: dict[str, object] = (
            {"status": "approved", "approved_by": principal.actor_id, "approved_at": now}
            if approve
            else {"status": "cancelled", "status_reason": "approval_rejected", "completed_at": now}
        )
        await self._update(repo, response, values)
        audit = AuditRepository(repo.session)
        event: Literal["approval.approved", "approval.rejected"] = (
            "approval.approved" if approve else "approval.rejected"
        )
        await audit.append(
            response_entry(
                event,
                response,
                principal,
                config_version=self._policy.config_version,
                before="pending_approval",
                after=target,
                metadata={"reason": reason, "role": role, "action": response.action_type},
            )
        )
        if not approve:
            await audit.append(
                response_entry(
                    "response.cancelled",
                    response,
                    principal,
                    config_version=self._policy.config_version,
                    before="pending_approval",
                    after="cancelled",
                    metadata={"status_reason": "approval_rejected"},
                )
            )

    async def _expire(
        self,
        repo: ResponseRepository,
        response: ResponseActionRecord,
        principal: Principal,
        now: datetime,
    ) -> None:
        ensure_transition("pending_approval", "cancelled")
        await self._update(
            repo,
            response,
            {"status": "cancelled", "status_reason": "approval_expired", "completed_at": now},
        )
        await AuditRepository(repo.session).append(
            response_entry(
                "approval.expired",
                response,
                principal,
                config_version=self._policy.config_version,
                before="pending_approval",
                after="cancelled",
                metadata={
                    "expired_at": None
                    if response.expires_at is None
                    else response.expires_at.isoformat()
                },
            )
        )

    @staticmethod
    async def _locked(repo: ResponseRepository, response_id: UUID) -> ResponseActionRecord:
        response = await repo.locked(response_id)
        if response is None:
            raise NotFoundError("no such response")
        return response

    @staticmethod
    async def _update(
        repo: ResponseRepository, response: ResponseActionRecord, values: Mapping[str, object]
    ) -> None:
        applied = await repo.update_if(
            response.id, status=response.status, attempts=response.attempts, values=values
        )
        if not applied:  # pragma: no cover - the row is locked by this transaction
            raise InvalidRequestError("the response changed concurrently")

    async def _authorize(
        self, principal: Principal, permission: Permission, response_id: UUID | None, command: str
    ) -> None:
        try:
            authorize(principal, permission)
        except AuthorizationError as error:
            await self._audit_denied(principal, error, response_id, command)
            raise

    async def _audit_denied(
        self,
        principal: Principal,
        error: AuthorizationError,
        response_id: UUID | None,
        command: str,
    ) -> None:
        async with self._database.transaction() as session:
            stored = (
                None if response_id is None else await ResponseRepository(session).get(response_id)
            )
            metadata: dict[str, JsonValue] = {
                "command": command,
                "permission": error.permission,
                "why": error.reason,
            }
            if stored is None:
                entry = AuditEntry(
                    event_type="authorization.denied",
                    actor_type=principal.actor_type,
                    actor_id=principal.actor_id,
                    resource_type="response" if response_id is not None else "alert",
                    resource_id=str(response_id) if response_id is not None else "-",
                    response_id=response_id,
                    metadata=metadata,
                    config_version=self._policy.config_version,
                )
            else:
                entry = response_entry(
                    "authorization.denied",
                    stored,
                    principal,
                    config_version=self._policy.config_version,
                    metadata=metadata,
                )
            await AuditRepository(session).append(entry)
        logger.warning(
            "operator command refused",
            extra={
                "action": "response_command_denied",
                "command": command,
                "actor": principal.actor_id,
                "permission": error.permission,
            },
        )


__all__ = ["ApprovalExpiredError", "CommandResult", "OperatorPolicy", "ResponseOperations"]
