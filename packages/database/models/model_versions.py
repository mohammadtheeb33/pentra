"""Generic, immutable model versions and their append-only lifecycle journal."""

from datetime import datetime
from enum import StrEnum
from typing import Any
from uuid import UUID

from sqlalchemy import CheckConstraint, ForeignKey, Index, String, UniqueConstraint, func, text
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column

from packages.database.base import Base
from packages.database.ids import uuid7
from packages.database.models.control import NetworkProfileRecord

LAB_SCOPE = "'00000000-0000-0000-0000-000000000000'::uuid"
"""Stands in for a NULL (lab) network in the active-scope index."""


class ModelStatus(StrEnum):
    """Lifecycle shared by every model family."""

    TRAINING = "training"
    CANDIDATE = "candidate"
    ACTIVE = "active"
    RETIRED = "retired"
    FAILED = "failed"


class ModelVersionRecord(Base):
    """One version of a named model; at most one active version per family, network and role."""

    __tablename__ = "model_versions"
    __table_args__ = (
        UniqueConstraint("model_type", "model_name", "version"),
        CheckConstraint("model_type ~ '^[a-z][a-z0-9_]{0,63}$'", name="model_type"),
        CheckConstraint("model_name ~ '^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$'", name="model_name"),
        CheckConstraint("version ~ '^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$'", name="version"),
        CheckConstraint(
            "status IN ('training', 'candidate', 'active', 'retired', 'failed')", name="status"
        ),
        CheckConstraint("is_active = (status = 'active')", name="active_status"),
        CheckConstraint(
            "(artifact_path IS NULL AND artifact_checksum IS NULL AND artifact_bucket IS NULL) OR "
            "(artifact_path IS NOT NULL AND artifact_checksum ~ '^[a-f0-9]{64}$' AND "
            "artifact_bucket IS NOT NULL AND artifact_checksum IS NOT NULL AND "
            "training_completed_at IS NOT NULL)",
            name="artifact_fields",
        ),
        CheckConstraint(
            "status NOT IN ('candidate', 'active', 'retired') OR "
            "(artifact_checksum IS NOT NULL AND validated_at IS NOT NULL)",
            name="validated_status",
        ),
        CheckConstraint(
            "training_completed_at IS NULL OR training_completed_at >= training_started_at",
            name="training_order",
        ),
        CheckConstraint(
            "jsonb_typeof(training_dataset) = 'object' AND jsonb_typeof(metrics) = 'object' AND "
            "jsonb_typeof(hyperparameters) = 'object' AND jsonb_typeof(metadata) = 'object'",
            name="json_objects",
        ),
        CheckConstraint(
            "scope_role IS NULL OR "
            "(network_id IS NOT NULL AND scope_role ~ '^[a-z][a-z0-9_]{0,31}$')",
            name="scope_role",
        ),
        Index(
            "uq_model_versions_active_scope",
            "model_type",
            text(f"COALESCE(network_id, {LAB_SCOPE})"),
            text("COALESCE(scope_role, '')"),
            unique=True,
            postgresql_where=text("is_active"),
        ),
        Index(
            "ix_model_versions_network_id_model_type",
            "network_id",
            "model_type",
            postgresql_where=text("network_id IS NOT NULL"),
        ),
        Index("ix_model_versions_identity_id", "model_type", "model_name", "id"),
    )
    __mapper_args__ = {"eager_defaults": True}  # noqa: RUF012 - SQLAlchemy API

    id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid7)
    model_name: Mapped[str] = mapped_column(String(64))
    model_type: Mapped[str] = mapped_column(String(64))
    network_id: Mapped[UUID | None] = mapped_column(ForeignKey(NetworkProfileRecord.id))
    """The network the version was trained for and may decide for; NULL is the lab."""
    scope_role: Mapped[str | None] = mapped_column(String(32))
    """The peer group (address range role) of a network's role model; NULL: the whole
    network (Step 2.21-a). At most one active version per family, network and role."""
    version: Mapped[str] = mapped_column(String(64))
    artifact_path: Mapped[str | None] = mapped_column(String(256))
    artifact_bucket: Mapped[str | None] = mapped_column(String(63))
    artifact_checksum: Mapped[str | None] = mapped_column(String(64))
    feature_schema_version: Mapped[str] = mapped_column(String(64))
    preprocessing_version: Mapped[str] = mapped_column(String(64))
    training_dataset: Mapped[dict[str, Any]] = mapped_column(JSONB)
    training_started_at: Mapped[datetime]
    training_completed_at: Mapped[datetime | None]
    metrics: Mapped[dict[str, Any]] = mapped_column(
        JSONB, default=dict, server_default=text("'{}'::jsonb")
    )
    hyperparameters: Mapped[dict[str, Any]] = mapped_column(JSONB)
    metadata_json: Mapped[dict[str, Any]] = mapped_column(
        "metadata", JSONB, default=dict, server_default=text("'{}'::jsonb")
    )
    status: Mapped[str] = mapped_column(
        String(16), default=ModelStatus.TRAINING.value, server_default="training"
    )
    is_active: Mapped[bool] = mapped_column(default=False, server_default=text("false"))
    validated_at: Mapped[datetime | None]
    activated_at: Mapped[datetime | None]
    created_at: Mapped[datetime] = mapped_column(server_default=func.now())
    updated_at: Mapped[datetime] = mapped_column(server_default=func.now(), onupdate=func.now())


class ModelVersionEventRecord(Base):
    """An immutable audit event committed atomically with its model version update."""

    __tablename__ = "model_version_events"
    __table_args__ = (Index("ix_model_version_events_version_id_id", "version_id", "id"),)
    __mapper_args__ = {"eager_defaults": True}  # noqa: RUF012 - SQLAlchemy API

    id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid7)
    version_id: Mapped[UUID] = mapped_column(
        ForeignKey("adis.model_versions.id", ondelete="RESTRICT")
    )
    action: Mapped[str] = mapped_column(String(64))
    from_status: Mapped[str | None] = mapped_column(String(16))
    to_status: Mapped[str] = mapped_column(String(16))
    actor: Mapped[str] = mapped_column(String(128))
    reason: Mapped[str] = mapped_column(String(512))
    created_at: Mapped[datetime] = mapped_column(server_default=func.now())
