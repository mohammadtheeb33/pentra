"""Workspace endpoints: the caller's workspaces, team workspaces and their members.

Listing creates the caller's personal workspace on first use (and the lab membership of
platform administrators). Only a workspace's administrators add members, and only
operators provisioned for ADIS can be added.
"""

from typing import Annotated, Any, Literal
from uuid import UUID

from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel, Field, StringConstraints
from sqlalchemy import func, select

from apps.operator_api.app import User, _state
from packages.database.models import NetworkProfileRecord
from packages.workspaces import (
    WorkspaceAccessError,
    add_member,
    create_shared,
    ensure_defaults,
    is_platform_admin,
    members,
    memberships,
    resolve,
)

router = APIRouter(prefix="/api/v1/operator", tags=["workspaces"])


class WorkspaceBody(BaseModel):
    """A team workspace to create."""

    name: Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=80)]


class MemberBody(BaseModel):
    """An operator to add to a workspace, with their role there."""

    user_id: str = Field(min_length=1, max_length=128)
    role: Literal["viewer", "analyst", "admin"]


@router.get("/workspaces")
async def list_workspaces(request: Request, user: User) -> dict[str, Any]:
    """The caller's workspaces, each with their role and network count."""
    async with _state(request).database.transaction() as session:
        await ensure_defaults(session, user)
        rows = await memberships(session, user.actor_id)
        counts = dict(
            (
                await session.execute(
                    select(NetworkProfileRecord.workspace_id, func.count())
                    .where(
                        NetworkProfileRecord.workspace_id.in_([ws.id for ws, _ in rows]),
                        NetworkProfileRecord.status == "active",
                    )
                    .group_by(NetworkProfileRecord.workspace_id)
                )
            ).all()
        )
    return {
        "platform_admin": is_platform_admin(user),
        "items": [
            {
                "id": str(workspace.id),
                "name": workspace.name,
                "kind": workspace.kind,
                "role": role,
                "networks": int(counts.get(workspace.id, 0)),
            }
            for workspace, role in rows
        ],
    }


@router.post("/workspaces", status_code=201)
async def create_workspace(request: Request, user: User, body: WorkspaceBody) -> dict[str, Any]:
    """Create a team workspace (platform administrators only)."""
    if not is_platform_admin(user):
        raise HTTPException(status_code=403, detail="Only an admin may create workspaces")
    async with _state(request).database.transaction() as session:
        workspace_id = await create_shared(session, user, body.name)
    return {"id": str(workspace_id), "name": body.name, "kind": "shared", "role": "admin"}


@router.get("/workspaces/{workspace_id}/members")
async def list_members(request: Request, user: User, workspace_id: UUID) -> dict[str, Any]:
    """A workspace's members (members only)."""
    async with _state(request).database.session() as session:
        try:
            await resolve(session, user, workspace_id)
        except WorkspaceAccessError as error:
            raise HTTPException(status_code=404, detail="Workspace not found") from error
        rows = await members(session, workspace_id)
    return {
        "items": [
            {
                "user_id": row.user_id,
                "role": row.role,
                "added_by": row.added_by,
                "created_at": row.created_at.isoformat(),
                "you": row.user_id == user.actor_id,
            }
            for row in rows
        ]
    }


@router.post("/workspaces/{workspace_id}/members", status_code=201)
async def put_member(
    request: Request, user: User, workspace_id: UUID, body: MemberBody
) -> dict[str, Any]:
    """Add an operator to the workspace, or change their role (workspace admins only)."""
    operators = _state(request).settings.response_operators
    async with _state(request).database.transaction() as session:
        try:
            workspace = await resolve(session, user, workspace_id)
        except WorkspaceAccessError as error:
            raise HTTPException(status_code=404, detail="Workspace not found") from error
        if not workspace.can_manage:
            raise HTTPException(status_code=403, detail="Only this workspace's admins add members")
        if workspace.kind == "personal":
            raise HTTPException(
                status_code=409, detail="A personal workspace has one member: create a team one"
            )
        if body.user_id not in operators:
            raise HTTPException(status_code=422, detail="That user is not an ADIS operator")
        if body.user_id == user.actor_id and body.role != "admin":
            raise HTTPException(status_code=409, detail="You cannot lower your own role")
        await add_member(
            session, workspace, user_id=body.user_id, role=body.role, actor=user.actor_id
        )
    return {"user_id": body.user_id, "role": body.role}
