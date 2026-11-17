"""Who belongs to which workspace, and the workspace a request acts in.

Every provisioned operator gets a ``personal`` workspace the first time they list their
workspaces; platform administrators (the ``admin`` operator role) also join the ``lab``
workspace, which holds telemetry that no network claims. A request names its workspace
(``X-ADIS-Workspace``); without one it acts in the caller's personal workspace.
"""

from dataclasses import dataclass
from typing import Final
from uuid import UUID

from sqlalchemy import ColumnElement, literal, select
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.ext.asyncio import AsyncSession

from packages.database.ids import uuid7
from packages.database.models import WorkspaceMemberRecord, WorkspaceRecord
from packages.database.repositories.audit import AuditRepository
from packages.security.audit import AuditEntry
from packages.security.authorization import Principal

PLATFORM_ADMIN_ROLE: Final = "admin"
PERSONAL_NAME: Final = "Personal"
LAB_NAME: Final = "Lab"


class WorkspaceAccessError(Exception):
    """The caller is not a member of the workspace (or it does not exist)."""


@dataclass(frozen=True, slots=True)
class WorkspaceContext:
    """The workspace a request acts in, and the caller's role there."""

    id: UUID
    name: str
    kind: str
    role: str

    @property
    def is_lab(self) -> bool:
        """Whether unattributed telemetry (no network) is visible here."""
        return self.kind == "lab"

    @property
    def can_manage(self) -> bool:
        """Whether the caller administers this workspace (its networks and members)."""
        return self.role == "admin"


def is_platform_admin(principal: Principal) -> bool:
    """Platform administrators run the shared pipeline: services, models, this host."""
    return principal.role == PLATFORM_ADMIN_ROLE


async def ensure_defaults(session: AsyncSession, principal: Principal) -> None:
    """Create the caller's personal workspace, and the lab membership of platform admins.

    Idempotent and safe under concurrency (a console opens several requests at once on
    first sign-in): the unique indexes decide, so at most one workspace is created and
    audited. Call it inside a transaction.
    """
    actor = principal.actor_id
    personal = await _create_once(
        session, actor, PERSONAL_NAME, "personal", WorkspaceRecord.created_by == actor
    )
    await _ensure_member(session, personal, actor, "admin", actor)
    if is_platform_admin(principal):
        lab = await _create_once(session, actor, LAB_NAME, "lab", WorkspaceRecord.kind == "lab")
        await _ensure_member(session, lab, actor, "admin", actor)


async def memberships(session: AsyncSession, user_id: str) -> list[tuple[WorkspaceRecord, str]]:
    """The caller's workspaces with their role, personal first, then lab, then by name."""
    rows = (
        await session.execute(
            select(WorkspaceRecord, WorkspaceMemberRecord.role)
            .join(WorkspaceMemberRecord, WorkspaceMemberRecord.workspace_id == WorkspaceRecord.id)
            .where(WorkspaceMemberRecord.user_id == user_id)
        )
    ).all()
    order = {"personal": 0, "lab": 1, "shared": 2}
    return sorted(
        ((workspace, role) for workspace, role in rows),
        key=lambda item: (order.get(item[0].kind, 3), item[0].name.lower(), str(item[0].id)),
    )


async def resolve(
    session: AsyncSession, principal: Principal, workspace_id: UUID | None
) -> WorkspaceContext:
    """The workspace a request acts in.

    Raises:
        WorkspaceAccessError: The caller is not a member of ``workspace_id`` (or has no
            personal workspace yet, when none is named).
    """
    statement = select(WorkspaceRecord, WorkspaceMemberRecord.role).join(
        WorkspaceMemberRecord, WorkspaceMemberRecord.workspace_id == WorkspaceRecord.id
    )
    statement = statement.where(WorkspaceMemberRecord.user_id == principal.actor_id)
    if workspace_id is None:
        statement = statement.where(
            WorkspaceRecord.kind == "personal", WorkspaceRecord.created_by == principal.actor_id
        )
    else:
        statement = statement.where(WorkspaceRecord.id == workspace_id)
    row = (await session.execute(statement)).one_or_none()
    if row is None:
        raise WorkspaceAccessError("workspace not found")
    workspace, role = row
    return WorkspaceContext(id=workspace.id, name=workspace.name, kind=workspace.kind, role=role)


async def add_member(
    session: AsyncSession, workspace: WorkspaceContext, *, user_id: str, role: str, actor: str
) -> None:
    """Add (or change the role of) a member; audited as ``workspace.member_added``."""
    await _ensure_member(session, workspace.id, user_id, role, actor, replace=True)
    await AuditRepository(session).append(
        AuditEntry(
            event_type="workspace.member_added",
            actor_type="operator",
            actor_id=actor,
            resource_type="workspace",
            resource_id=str(workspace.id),
            after_state={"user_id": user_id, "role": role},
        )
    )


async def create_shared(session: AsyncSession, principal: Principal, name: str) -> UUID:
    """A team workspace administered by its creator."""
    workspace = await _create(session, principal.actor_id, name, "shared")
    await _ensure_member(session, workspace.id, principal.actor_id, "admin", principal.actor_id)
    return workspace.id


async def members(session: AsyncSession, workspace_id: UUID) -> list[WorkspaceMemberRecord]:
    """A workspace's members, oldest first."""
    return list(
        (
            await session.execute(
                select(WorkspaceMemberRecord)
                .where(WorkspaceMemberRecord.workspace_id == workspace_id)
                .order_by(WorkspaceMemberRecord.created_at, WorkspaceMemberRecord.user_id)
            )
        ).scalars()
    )


async def _create(session: AsyncSession, actor: str, name: str, kind: str) -> WorkspaceRecord:
    workspace = WorkspaceRecord(id=uuid7(), name=name, kind=kind, created_by=actor)
    session.add(workspace)
    await session.flush()
    await _audit_created(session, actor, workspace.id, name, kind)
    return workspace


async def _create_once(
    session: AsyncSession, actor: str, name: str, kind: str, existing: ColumnElement[bool]
) -> UUID:
    """The id of the single ``personal`` (per actor) or ``lab`` workspace, created if absent.

    The partial unique index of the kind arbitrates concurrent creators: the loser's
    insert does nothing and it reads the winner's row.
    """
    conflict = ["created_by"] if kind == "personal" else ["kind"]
    # The arbiter's predicate is rendered as a literal: with a bound parameter, PostgreSQL's
    # generic plan (from the sixth execution of the prepared statement on a connection) can
    # no longer prove it implies the partial index, and the insert fails.
    created: UUID | None = await session.scalar(
        insert(WorkspaceRecord)
        .values(id=uuid7(), name=name, kind=kind, created_by=actor)
        .on_conflict_do_nothing(
            index_elements=conflict,
            index_where=WorkspaceRecord.kind == literal(kind, literal_execute=True),
        )
        .returning(WorkspaceRecord.id)
    )
    if created is not None:
        await _audit_created(session, actor, created, name, kind)
        return created
    found = await session.scalar(
        select(WorkspaceRecord.id).where(WorkspaceRecord.kind == kind, existing)
    )
    if found is None:  # pragma: no cover - the conflicting row is visible once committed
        raise WorkspaceAccessError("workspace not found")
    return found


async def _audit_created(
    session: AsyncSession, actor: str, workspace_id: UUID, name: str, kind: str
) -> None:
    await AuditRepository(session).append(
        AuditEntry(
            event_type="workspace.created",
            actor_type="operator",
            actor_id=actor,
            resource_type="workspace",
            resource_id=str(workspace_id),
            after_state={"name": name, "kind": kind},
        )
    )


async def _ensure_member(
    session: AsyncSession,
    workspace_id: UUID,
    user_id: str,
    role: str,
    added_by: str,
    *,
    replace: bool = False,
) -> None:
    statement = insert(WorkspaceMemberRecord).values(
        workspace_id=workspace_id, user_id=user_id, role=role, added_by=added_by
    )
    keys = ["workspace_id", "user_id"]
    await session.execute(
        statement.on_conflict_do_update(index_elements=keys, set_={"role": role})
        if replace
        else statement.on_conflict_do_nothing(index_elements=keys)
    )
