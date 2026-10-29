"""SQL conditions that keep each query inside one workspace.

An event belongs to the network its agent speaks for (``security_events.network_id``).
Detections, threats and responses belong where their event belongs. The lab workspace
also holds every event no network claims, so its conditions exclude what *other*
workspaces' networks claim rather than listing its own events.
"""

from typing import Any
from uuid import UUID

from sqlalchemy import ColumnElement, Select, SQLColumnExpression, or_, select

from packages.database.models import (
    AgentRecord,
    NetworkProfileRecord,
    ResponseActionRecord,
    SecurityEventRecord,
    ThreatRecord,
)
from packages.workspaces.access import WorkspaceContext


def network_ids(workspace: WorkspaceContext) -> Select[Any]:
    """The workspace's network ids."""
    return select(NetworkProfileRecord.id).where(NetworkProfileRecord.workspace_id == workspace.id)


def networks(workspace: WorkspaceContext) -> ColumnElement[bool]:
    """Network profiles of the workspace."""
    return NetworkProfileRecord.workspace_id == workspace.id


def events(workspace: WorkspaceContext) -> ColumnElement[bool]:
    """Events of the workspace's networks (and, in the lab, events of no network)."""
    owned = SecurityEventRecord.network_id.in_(network_ids(workspace))
    if workspace.is_lab:
        return or_(owned, SecurityEventRecord.network_id.is_(None))
    return owned


def by_event(
    workspace: WorkspaceContext, event_id: SQLColumnExpression[UUID]
) -> ColumnElement[bool]:
    """Rows whose ``event_id`` column refers to an event of the workspace."""
    if workspace.is_lab:
        claimed_elsewhere = select(SecurityEventRecord.event_id).where(
            SecurityEventRecord.network_id.is_not(None),
            SecurityEventRecord.network_id.not_in(network_ids(workspace)),
        )
        result: ColumnElement[bool] = event_id.not_in(claimed_elsewhere)
        return result
    owned = select(SecurityEventRecord.event_id).where(
        SecurityEventRecord.network_id.in_(network_ids(workspace))
    )
    result = event_id.in_(owned)
    return result


def threats(workspace: WorkspaceContext) -> ColumnElement[bool]:
    """Threats whose first event belongs to the workspace."""
    return by_event(workspace, ThreatRecord.first_event_id)


def responses(workspace: WorkspaceContext) -> ColumnElement[bool]:
    """Responses to the workspace's threats."""
    return ResponseActionRecord.threat_id.in_(select(ThreatRecord.id).where(threats(workspace)))


def agents(workspace: WorkspaceContext) -> ColumnElement[bool]:
    """Agents that speak for the workspace's networks (in the lab: for no network)."""
    if workspace.is_lab:
        bound_elsewhere = select(NetworkProfileRecord.agent_id).where(
            NetworkProfileRecord.agent_id.is_not(None),
            NetworkProfileRecord.workspace_id != workspace.id,
        )
        return AgentRecord.id.not_in(bound_elsewhere)
    return AgentRecord.id.in_(
        select(NetworkProfileRecord.agent_id).where(
            NetworkProfileRecord.workspace_id == workspace.id,
            NetworkProfileRecord.agent_id.is_not(None),
        )
    )
