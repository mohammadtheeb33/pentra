"""Per-network detection: immutable detector bundles, the active one, and the mode journal.

A **detector bundle** is one network's set of model versions that fusion loads and decides
with as a unit (docs/PHASE2_DEVELOPMENT_PLAN.md, Step 2.9-d): a calibration is valid only
for the exact models it was measured with, so they are activated, loaded and recorded
together. Bundles are immutable; trigger ``guard_detector_bundle`` checks that every
member is a validated version of the member's family and of the bundle's network. A
bundle of feature set 5.0 may add role models (``detector_bundle_roles``, Step 2.21-a).
"""

from datetime import datetime
from typing import Any, Final
from uuid import UUID

from sqlalchemy import (
    Boolean,
    CheckConstraint,
    ForeignKey,
    ForeignKeyConstraint,
    Index,
    String,
    UniqueConstraint,
    func,
    text,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column

from packages.database.base import Base
from packages.database.models.control import DETECTION_MODES, NetworkProfileRecord
from packages.database.models.model_versions import ModelVersionRecord


def sql_list(values: tuple[str, ...]) -> str:
    """A SQL ``IN`` list of constant strings."""
    return "(" + ", ".join(f"'{value}'" for value in values) + ")"


BUNDLE_MEMBERS: Final = (
    ("isolation_forest_version_id", "isolation_forest"),
    ("autoencoder_version_id", "autoencoder"),
    ("novelty_baseline_version_id", "novelty_baseline"),
    ("known_threat_version_id", "known_threat"),
    ("calibration_version_id", "fusion_calibration"),
)
"""Bundle column and the model family of the version it holds."""


class DetectorBundleRecord(Base):
    """One network's immutable set of detector versions; ``id`` is derived from its content."""

    __tablename__ = "detector_bundles"
    __table_args__ = (
        UniqueConstraint("id", "network_id"),
        CheckConstraint("char_length(btrim(reason)) BETWEEN 1 AND 512", name="reason"),
        CheckConstraint(
            "(scope IS NULL) = (scope_fingerprint IS NULL) AND "
            "(scope IS NULL OR jsonb_typeof(scope) = 'object') AND "
            "(scope_fingerprint IS NULL OR scope_fingerprint ~ '^[a-f0-9]{64}$')",
            name="scope",
        ),
        Index("ix_detector_bundles_network_id_created_at", "network_id", "created_at"),
    )

    id: Mapped[UUID] = mapped_column(primary_key=True)
    network_id: Mapped[UUID] = mapped_column(ForeignKey(NetworkProfileRecord.id))
    isolation_forest_version_id: Mapped[UUID] = mapped_column(ForeignKey(ModelVersionRecord.id))
    autoencoder_version_id: Mapped[UUID] = mapped_column(ForeignKey(ModelVersionRecord.id))
    novelty_baseline_version_id: Mapped[UUID | None] = mapped_column(
        ForeignKey(ModelVersionRecord.id)
    )
    known_threat_version_id: Mapped[UUID | None] = mapped_column(ForeignKey(ModelVersionRecord.id))
    calibration_version_id: Mapped[UUID | None] = mapped_column(ForeignKey(ModelVersionRecord.id))
    feature_set: Mapped[str | None] = mapped_column(String(16))
    """The members' feature set when recorded (Step 2.21-a; NULL in earlier bundles)."""
    scope: Mapped[dict[str, Any] | None] = mapped_column(JSONB(none_as_null=True))
    """The ranges and role assignments the role models were trained with (feature set 5.0)."""
    scope_fingerprint: Mapped[str | None] = mapped_column(String(64))
    """SHA-256 of ``scope`` (packages/features/roles.py); fusion compares it with the
    network's current ranges and roles."""
    created_by: Mapped[str] = mapped_column(String(128))
    reason: Mapped[str] = mapped_column(String(512))
    created_at: Mapped[datetime] = mapped_column(server_default=func.now())


ROLE_FAMILIES: Final = ("isolation_forest", "autoencoder")
"""Families a bundle may hold per role."""


class DetectorBundleRoleRecord(Base):
    """One role model of a bundle (Step 2.21-a): immutable, like its bundle.

    Trigger ``guard_detector_bundle_role`` checks that the version is a validated one of
    ``family``, trained for the bundle's network and for ``role``.
    """

    __tablename__ = "detector_bundle_roles"
    __table_args__ = (
        ForeignKeyConstraint(
            ["bundle_id", "network_id"],
            [DetectorBundleRecord.id, DetectorBundleRecord.network_id],
        ),
        CheckConstraint(f"family IN {sql_list(ROLE_FAMILIES)}", name="family"),
        CheckConstraint("role ~ '^[a-z][a-z0-9_]{0,31}$'", name="role"),
        Index("ix_detector_bundle_roles_model_version_id", "model_version_id"),
    )

    bundle_id: Mapped[UUID] = mapped_column(primary_key=True)
    role: Mapped[str] = mapped_column(String(32), primary_key=True)
    family: Mapped[str] = mapped_column(String(32), primary_key=True)
    network_id: Mapped[UUID]
    model_version_id: Mapped[UUID] = mapped_column(ForeignKey(ModelVersionRecord.id))


class NetworkActiveBundleRecord(Base):
    """The bundle a network decides with; the composite key keeps it one of its own."""

    __tablename__ = "network_active_bundles"
    __table_args__ = (
        ForeignKeyConstraint(
            ["bundle_id", "network_id"],
            [DetectorBundleRecord.id, DetectorBundleRecord.network_id],
        ),
    )

    network_id: Mapped[UUID] = mapped_column(ForeignKey(NetworkProfileRecord.id), primary_key=True)
    bundle_id: Mapped[UUID]
    activated_by: Mapped[str] = mapped_column(String(128))
    activated_at: Mapped[datetime] = mapped_column(server_default=func.now())
    critical_verified: Mapped[bool] = mapped_column(Boolean, server_default=text("false"))
    """Whether the network's critical gate passed for this bundle (reset on activation)."""


class NetworkDetectionEventRecord(Base):
    """Append-only journal of a network's detection mode and bundle changes."""

    __tablename__ = "network_detection_events"
    __table_args__ = (
        CheckConstraint(
            f"from_mode IS NULL OR from_mode IN {sql_list(DETECTION_MODES)}", name="from_mode"
        ),
        CheckConstraint(f"to_mode IN {sql_list(DETECTION_MODES)}", name="to_mode"),
        CheckConstraint("jsonb_typeof(details) = 'object'", name="details_object"),
        CheckConstraint("char_length(btrim(reason)) BETWEEN 1 AND 512", name="reason"),
        Index("ix_network_detection_events_network_id_created_at", "network_id", "created_at"),
    )
    __mapper_args__ = {"eager_defaults": True}  # noqa: RUF012 - SQLAlchemy declarative API

    id: Mapped[UUID] = mapped_column(primary_key=True, server_default=text("gen_random_uuid()"))
    network_id: Mapped[UUID] = mapped_column(ForeignKey(NetworkProfileRecord.id))
    action: Mapped[str] = mapped_column(String(32))
    from_mode: Mapped[str | None] = mapped_column(String(16))
    to_mode: Mapped[str] = mapped_column(String(16))
    bundle_id: Mapped[UUID | None] = mapped_column(ForeignKey(DetectorBundleRecord.id))
    actor: Mapped[str] = mapped_column(String(128))
    reason: Mapped[str] = mapped_column(String(512))
    details: Mapped[dict[str, Any]] = mapped_column(JSONB, server_default=text("'{}'::jsonb"))
    created_at: Mapped[datetime] = mapped_column(server_default=func.now())


LAB_SCOPE_SQL: Final = "'00000000-0000-0000-0000-000000000000'::uuid"
INCIDENT_LEVELS: Final = ("medium", "high", "critical")
BEHAVIOR_CLASSES: Final = (
    "scan_sweep",
    "credential",
    "exfil_volume",
    "flood_burst",
    "anomaly_other",
    "known_threat",
    "beaconing",
    "slow_burn",
)


def _span_checks() -> tuple[CheckConstraint, ...]:
    return (
        CheckConstraint("status IN ('open', 'closed')", name="status"),
        CheckConstraint(f"max_level IN {sql_list(INCIDENT_LEVELS)}", name="max_level"),
        CheckConstraint(
            "(status = 'open') = (closed_reason IS NULL) "
            "AND (closed_reason IS NULL OR closed_reason IN ('gap', 'ttl'))",
            name="closed",
        ),
        CheckConstraint("first_seen <= last_seen", name="span"),
    )


class DetectionIncidentRecord(Base):
    """One entity's incident in one network (packages/fusion/incidents.py)."""

    __tablename__ = "detection_incidents"
    __table_args__ = (
        *_span_checks(),
        Index(
            "uq_detection_incidents_open_entity",
            text(f"COALESCE(network_id, {LAB_SCOPE_SQL})"),
            "entity",
            unique=True,
            postgresql_where=text("status = 'open'"),
        ),
        Index("ix_detection_incidents_network_id_first_seen", "network_id", "first_seen"),
    )
    __mapper_args__ = {"eager_defaults": True}  # noqa: RUF012 - SQLAlchemy declarative API

    id: Mapped[UUID] = mapped_column(primary_key=True)
    network_id: Mapped[UUID | None] = mapped_column(ForeignKey(NetworkProfileRecord.id))
    entity: Mapped[str] = mapped_column(String(300))
    status: Mapped[str] = mapped_column(String(8))
    first_seen: Mapped[datetime]
    last_seen: Mapped[datetime]
    max_level: Mapped[str] = mapped_column(String(8))
    closed_reason: Mapped[str | None] = mapped_column(String(8))
    previous_id: Mapped[UUID | None] = mapped_column(ForeignKey("adis.detection_incidents.id"))
    created_at: Mapped[datetime] = mapped_column(server_default=func.now())


class DetectionActivityRecord(Base):
    """One behavior class within an incident."""

    __tablename__ = "detection_activities"
    __table_args__ = (
        CheckConstraint(f"behavior_class IN {sql_list(BEHAVIOR_CLASSES)}", name="behavior_class"),
        *_span_checks(),
        Index(
            "uq_detection_activities_open_class",
            "incident_id",
            "behavior_class",
            unique=True,
            postgresql_where=text("status = 'open'"),
        ),
    )
    __mapper_args__ = {"eager_defaults": True}  # noqa: RUF012 - SQLAlchemy declarative API

    id: Mapped[UUID] = mapped_column(primary_key=True)
    incident_id: Mapped[UUID] = mapped_column(ForeignKey(DetectionIncidentRecord.id))
    behavior_class: Mapped[str] = mapped_column(String(16))
    status: Mapped[str] = mapped_column(String(8))
    first_seen: Mapped[datetime]
    last_seen: Mapped[datetime]
    max_level: Mapped[str] = mapped_column(String(8))
    closed_reason: Mapped[str | None] = mapped_column(String(8))
    previous_id: Mapped[UUID | None] = mapped_column(ForeignKey("adis.detection_activities.id"))
    created_at: Mapped[datetime] = mapped_column(server_default=func.now())


class DetectionActivityMemberRecord(Base):
    """A stored result held by an activity."""

    __tablename__ = "detection_activity_members"
    __table_args__ = (
        Index("ix_detection_activity_members_anomaly_result_id", "anomaly_result_id"),
    )

    activity_id: Mapped[UUID] = mapped_column(
        ForeignKey(DetectionActivityRecord.id), primary_key=True
    )
    anomaly_result_id: Mapped[UUID] = mapped_column(
        ForeignKey("adis.anomaly_results.id"), primary_key=True
    )
