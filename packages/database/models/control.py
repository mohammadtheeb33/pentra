"""Operator control plane: requested jobs, monitored network profiles, control workers.

The operator API records what an administrator asked for; a separate control worker on
the deployment host executes it (training in the detector's runtime image, registry
activation, allowlisted service actions, telemetry sensors). Like Phase 4, recording and
executing are separated: the API never runs a job itself.
"""

from datetime import datetime
from typing import Any, Final
from uuid import UUID

from sqlalchemy import CheckConstraint, ForeignKey, Index, String, Text, func, text
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column

from packages.database.base import Base
from packages.database.ids import uuid7
from packages.database.models.workspaces import WorkspaceRecord

JOB_KINDS: Final = (
    "train_isolation_forest",
    "train_autoencoder",
    "learn_novelty_baseline",
    "check_novelty_drift",
    "activate_model",
    "retire_model",
    "service_action",
    "start_sensor",
    "stop_sensor",
    "train_network_detectors",
    "calibrate_network_fusion",
    "activate_detector_bundle",
    "start_detection_test",
    "evaluate_detection_gates",
    "set_detection_mode",
    "monitor_detection",
    "train_known_threat",
    "retention_run",
    "build_profiles",
    "manage_context_entry",
    "set_range_roles",
)
JOB_STATUSES: Final = ("queued", "running", "succeeded", "failed", "cancelled")
SOURCE_KINDS: Final = (
    "live_capture",
    "netflow",
    "syslog",
    "pcap",
    "windows_logs",
    "log_files",
)
PROFILE_STATUSES: Final = ("active", "archived")
DETECTION_MODES: Final = ("learning", "shadow", "enforcing")
"""Learning: model-free detectors only; shadow: models scored, not published; enforcing."""
SCOPE_MODES: Final = ("host", "entity")
"""What detection state is keyed by in a network: the reporting host, or the internal address."""
MAX_JOB_LOG: Final = 65_536
"""Characters of process output kept per job (the tail)."""


def _sql_list(values: tuple[str, ...]) -> str:
    return "(" + ", ".join(f"'{value}'" for value in values) + ")"


class ControlJobRecord(Base):
    """One administrator request and its execution by a control worker.

    ``kind``, ``params``, ``requested_by``, ``reason`` and ``created_at`` never change
    (trigger ``guard_control_jobs``); only the execution columns move forward.
    """

    __tablename__ = "control_jobs"
    __table_args__ = (
        CheckConstraint(f"kind IN {_sql_list(JOB_KINDS)}", name="kind"),
        CheckConstraint(f"status IN {_sql_list(JOB_STATUSES)}", name="status"),
        CheckConstraint("jsonb_typeof(params) = 'object'", name="params_object"),
        CheckConstraint("result IS NULL OR jsonb_typeof(result) = 'object'", name="result_object"),
        CheckConstraint("char_length(reason) BETWEEN 10 AND 1000", name="reason_length"),
        CheckConstraint(f"char_length(log) <= {MAX_JOB_LOG}", name="log_length"),
        CheckConstraint(
            "(status = 'queued') = (started_at IS NULL) OR status = 'cancelled'",
            name="started_when_run",
        ),
        CheckConstraint(
            "(status IN ('succeeded', 'failed', 'cancelled')) = (finished_at IS NOT NULL)",
            name="finished_when_done",
        ),
        Index("ix_control_jobs_status_created_at", "status", "created_at"),
        Index("ix_control_jobs_created_at", "created_at"),
        Index(
            "ix_control_jobs_workspace_id_created_at",
            "workspace_id",
            "created_at",
            postgresql_where=text("workspace_id IS NOT NULL"),
        ),
    )
    __mapper_args__ = {"eager_defaults": True}  # noqa: RUF012 - SQLAlchemy declarative API

    id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid7)
    kind: Mapped[str] = mapped_column(String(32))
    params: Mapped[dict[str, Any]] = mapped_column(JSONB)
    status: Mapped[str] = mapped_column(String(16), server_default="queued")
    requested_by: Mapped[str] = mapped_column(String(128))
    reason: Mapped[str] = mapped_column(Text)
    worker_id: Mapped[str | None] = mapped_column(String(128))
    log: Mapped[str] = mapped_column(Text, server_default="")
    result: Mapped[dict[str, Any] | None] = mapped_column(JSONB)
    error: Mapped[str | None] = mapped_column(String(500))
    cancel_requested_at: Mapped[datetime | None]
    created_at: Mapped[datetime] = mapped_column(server_default=func.now())
    started_at: Mapped[datetime | None]
    finished_at: Mapped[datetime | None]
    workspace_id: Mapped[UUID | None] = mapped_column(ForeignKey(WorkspaceRecord.id))
    """The workspace of the network a sensor job acts on; ``None`` for platform jobs."""


class NetworkProfileRecord(Base):
    """A network the operator is authorized to monitor, and how its telemetry is collected.

    ``settings`` holds collector settings only, never a credential: the sensor's ingest
    token stays in the control worker's environment. Names are unique per workspace.
    """

    __tablename__ = "network_profiles"
    __table_args__ = (
        CheckConstraint(f"source_kind IN {_sql_list(SOURCE_KINDS)}", name="source_kind"),
        CheckConstraint(f"status IN {_sql_list(PROFILE_STATUSES)}", name="status"),
        CheckConstraint(f"detection_mode IN {_sql_list(DETECTION_MODES)}", name="detection_mode"),
        CheckConstraint(f"scope_mode IN {_sql_list(SCOPE_MODES)}", name="scope_mode"),
        CheckConstraint("jsonb_typeof(cidrs) = 'array'", name="cidrs_array"),
        CheckConstraint("jsonb_typeof(range_roles) = 'array'", name="range_roles_array"),
        CheckConstraint("jsonb_typeof(settings) = 'object'", name="settings_object"),
        CheckConstraint("name ~ '^[a-z0-9][a-z0-9-]{1,62}$'", name="name_format"),
        CheckConstraint(
            "char_length(authorization_note) BETWEEN 10 AND 1000", name="authorization_note"
        ),
        Index("uq_network_profiles_workspace_id_name", "workspace_id", "name", unique=True),
        Index(
            "uq_network_profiles_agent_id",
            "agent_id",
            unique=True,
            postgresql_where=text("agent_id IS NOT NULL"),
        ),
    )
    __mapper_args__ = {"eager_defaults": True}  # noqa: RUF012 - SQLAlchemy declarative API

    id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid7)
    workspace_id: Mapped[UUID] = mapped_column(ForeignKey(WorkspaceRecord.id))
    agent_id: Mapped[UUID | None]
    """The agent identity its sensor speaks with; events from it belong to this network.
    Immutable once set (trigger ``guard_network_agent``)."""
    name: Mapped[str] = mapped_column(String(64))
    description: Mapped[str] = mapped_column(String(500), server_default="")
    source_kind: Mapped[str] = mapped_column(String(24))
    cidrs: Mapped[list[str]] = mapped_column(JSONB)
    range_roles: Mapped[list[dict[str, str]]] = mapped_column(
        JSONB, server_default=text("'[]'::jsonb")
    )
    """Roles of address ranges inside ``cidrs`` (``{cidr, role}``; packages/features/roles.py),
    the peer groups of role models (Step 2.21-a). Set by the ``set_range_roles`` job."""
    settings: Mapped[dict[str, Any]] = mapped_column(JSONB)
    status: Mapped[str] = mapped_column(String(16), server_default="active")
    detection_mode: Mapped[str] = mapped_column(String(16), server_default="learning")
    scope_mode: Mapped[str] = mapped_column(String(8), server_default="host")
    """``host``: detection per reporting host; ``entity``: per internal address inside
    ``cidrs`` (sensors that see a whole network; packages/features/entity.py)."""
    authorized_by: Mapped[str] = mapped_column(String(128))
    authorization_note: Mapped[str] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(server_default=func.now())
    updated_at: Mapped[datetime] = mapped_column(server_default=func.now())


class ControlWorkerRecord(Base):
    """A control worker's heartbeat and its latest host report (interfaces, services, sensors)."""

    __tablename__ = "control_workers"
    __table_args__ = (CheckConstraint("jsonb_typeof(report) = 'object'", name="report_object"),)

    worker_id: Mapped[str] = mapped_column(String(128), primary_key=True)
    hostname: Mapped[str] = mapped_column(String(255))
    started_at: Mapped[datetime]
    heartbeat_at: Mapped[datetime]
    report: Mapped[dict[str, Any]] = mapped_column(JSONB, server_default=text("'{}'::jsonb"))
