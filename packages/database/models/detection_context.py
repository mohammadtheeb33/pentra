"""Detection context entries and sensor gaps (Step 2.21-e and 2.21-f).

* ``detection_context_entries``: a reviewed exception muting one evidence class of one
  entity of a network until it expires (packages/fusion/context.py). Created, extended
  and revoked only through the ``manage_context_entry`` control job, so every change has
  its requester, reason and audit trail; rows are never deleted (a revoked entry keeps
  explaining the results it muted).
* ``sensor_gaps``: a period in which a network's sensor delivered nothing (``SILENT``) or
  less than it should; training, calibration and test gates leave gaps out.
"""

from datetime import datetime
from typing import Final
from uuid import UUID

from sqlalchemy import CheckConstraint, ForeignKey, Index, String, func, text
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column

from packages.database.base import Base
from packages.database.models.control import NetworkProfileRecord
from packages.database.models.detection_scope import sql_list

CONTEXT_CLASSES: Final = (
    "scan_sweep",
    "credential",
    "exfil_volume",
    "flood_burst",
    "beaconing",
    "anomaly_other",
)
TARGET_SCOPES: Final = ("internal_only", "any")
GAP_REASONS: Final = ("SILENT", "SAMPLING_CHANGED", "CLOCK_SKEW", "TEMPLATE_LOSS")


class DetectionContextEntryRecord(Base):
    """One context entry of a network."""

    __tablename__ = "detection_context_entries"
    __table_args__ = (
        CheckConstraint(f"evidence_class IN {sql_list(CONTEXT_CLASSES)}", name="evidence_class"),
        CheckConstraint(f"target_scope IN {sql_list(TARGET_SCOPES)}", name="target_scope"),
        CheckConstraint(
            "expires_at > created_at AND expires_at <= created_at + interval '180 days'",
            name="expiry",
        ),
        CheckConstraint("char_length(reason) BETWEEN 10 AND 1000", name="reason"),
        CheckConstraint("revoked_at IS NULL OR revoked_at >= created_at", name="revoked"),
        CheckConstraint("entity ~ '^ip:[0-9A-Fa-f:.]{2,45}$'", name="entity"),
        Index("ix_detection_context_entries_network_id_entity", "network_id", "entity"),
    )
    __mapper_args__ = {"eager_defaults": True}  # noqa: RUF012 - SQLAlchemy declarative API

    id: Mapped[UUID] = mapped_column(primary_key=True)
    network_id: Mapped[UUID] = mapped_column(ForeignKey(NetworkProfileRecord.id))
    entity: Mapped[str] = mapped_column(String(64))
    evidence_class: Mapped[str] = mapped_column(String(16))
    target_scope: Mapped[str] = mapped_column(String(16))
    owner: Mapped[str] = mapped_column(String(128))
    reason: Mapped[str] = mapped_column(String(1000))
    created_by: Mapped[str] = mapped_column(String(128))
    created_at: Mapped[datetime] = mapped_column(server_default=func.now())
    expires_at: Mapped[datetime]
    revoked_at: Mapped[datetime | None]
    revoked_by: Mapped[str | None] = mapped_column(String(128))


class SensorGapRecord(Base):
    """A period of reduced detection capability of one network's sensor."""

    __tablename__ = "sensor_gaps"
    __table_args__ = (
        CheckConstraint(f"reason IN {sql_list(GAP_REASONS)}", name="reason"),
        CheckConstraint("ended_at IS NULL OR ended_at >= started_at", name="span"),
        Index("ix_sensor_gaps_network_id_started_at", "network_id", "started_at"),
        Index(
            "uq_sensor_gaps_open",
            "network_id",
            "reason",
            unique=True,
            postgresql_where=text("ended_at IS NULL"),
        ),
    )
    __mapper_args__ = {"eager_defaults": True}  # noqa: RUF012 - SQLAlchemy declarative API

    id: Mapped[UUID] = mapped_column(primary_key=True)
    network_id: Mapped[UUID] = mapped_column(ForeignKey(NetworkProfileRecord.id))
    reason: Mapped[str] = mapped_column(String(16))
    started_at: Mapped[datetime]
    ended_at: Mapped[datetime | None]
    details: Mapped[dict[str, object]] = mapped_column(JSONB, server_default=text("'{}'::jsonb"))
    created_at: Mapped[datetime] = mapped_column(server_default=func.now())
