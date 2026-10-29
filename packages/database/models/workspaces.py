"""Workspaces: whose networks and telemetry an operator sees.

Every monitored network belongs to one workspace. An operator sees a workspace's networks,
events, detections, threats and responses only as one of its members. Telemetry that no
network claims (replayed datasets, simulators) belongs to the single ``lab`` workspace.
"""

from datetime import datetime
from typing import Final
from uuid import UUID

from sqlalchemy import CheckConstraint, ForeignKey, Index, String, func, text
from sqlalchemy.orm import Mapped, mapped_column

from packages.database.base import Base
from packages.database.ids import uuid7

WORKSPACE_KINDS: Final = ("personal", "shared", "lab")
MEMBER_ROLES: Final = ("viewer", "analyst", "admin")


class WorkspaceRecord(Base):
    """An account's (``personal``), a team's (``shared``) or the ``lab`` workspace."""

    __tablename__ = "workspaces"
    __table_args__ = (
        CheckConstraint("kind IN ('personal', 'shared', 'lab')", name="kind"),
        CheckConstraint("char_length(btrim(name)) BETWEEN 1 AND 80", name="name_length"),
        Index(
            "uq_workspaces_personal_owner",
            "created_by",
            unique=True,
            postgresql_where=text("kind = 'personal'"),
        ),
        Index("uq_workspaces_lab", "kind", unique=True, postgresql_where=text("kind = 'lab'")),
    )
    __mapper_args__ = {"eager_defaults": True}  # noqa: RUF012 - SQLAlchemy declarative API

    id: Mapped[UUID] = mapped_column(
        primary_key=True, default=uuid7, server_default=text("gen_random_uuid()")
    )
    name: Mapped[str] = mapped_column(String(80))
    kind: Mapped[str] = mapped_column(String(16))
    created_by: Mapped[str] = mapped_column(String(128))
    created_at: Mapped[datetime] = mapped_column(server_default=func.now())


class WorkspaceMemberRecord(Base):
    """An operator's role inside one workspace."""

    __tablename__ = "workspace_members"
    __table_args__ = (
        CheckConstraint("role IN ('viewer', 'analyst', 'admin')", name="role"),
        Index("ix_workspace_members_user_id", "user_id"),
    )
    __mapper_args__ = {"eager_defaults": True}  # noqa: RUF012 - SQLAlchemy declarative API

    workspace_id: Mapped[UUID] = mapped_column(
        ForeignKey(WorkspaceRecord.id, ondelete="CASCADE"), primary_key=True
    )
    user_id: Mapped[str] = mapped_column(String(128), primary_key=True)
    role: Mapped[str] = mapped_column(String(16))
    added_by: Mapped[str] = mapped_column(String(128))
    created_at: Mapped[datetime] = mapped_column(server_default=func.now())
