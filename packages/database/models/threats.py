"""Threats and their many-to-many link to the security events they contain."""

from datetime import datetime
from typing import Any
from uuid import UUID

from sqlalchemy import (
    Boolean,
    CheckConstraint,
    Float,
    ForeignKey,
    Index,
    Integer,
    String,
    func,
    text,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column

from packages.database.base import Base

THREAT_STATUS_CHECK = (
    "status IN ('open', 'investigating', 'contained', 'resolved', 'false_positive')"
)
THREAT_SEVERITY_CHECK = "severity IN ('info', 'low', 'medium', 'high', 'critical')"


class ThreatRecord(Base):
    """One tracked threat. Identity columns are immutable; event aggregates only grow.

    ``host_id``, ``first_seen``, ``last_seen`` and ``event_count`` are derived from the
    linked security events by ``ThreatRepository``; a trigger refuses changes to
    ``id``, ``first_event_id``, ``host_id`` and ``created_at``, refuses shrinking
    aggregates and maintains ``updated_at``.
    """

    __tablename__ = "threats"
    __table_args__ = (
        CheckConstraint(THREAT_STATUS_CHECK, name="status"),
        CheckConstraint(THREAT_SEVERITY_CHECK, name="severity"),
        CheckConstraint("threat_type ~ '^[a-z][a-z0-9_.-]{0,63}$'", name="threat_type_format"),
        CheckConstraint("anomaly_score BETWEEN 0 AND 1", name="anomaly_score_range"),
        CheckConstraint("confidence BETWEEN 0 AND 1", name="confidence_range"),
        CheckConstraint("event_count >= 1", name="event_count_positive"),
        CheckConstraint("first_seen <= last_seen", name="seen_order"),
        CheckConstraint("updated_at >= created_at", name="update_order"),
        CheckConstraint("jsonb_typeof(metadata) = 'object'", name="metadata_object"),
        Index("ix_threats_last_seen_id", "last_seen", "id"),
        Index("ix_threats_status_last_seen_id", "status", "last_seen", "id"),
        Index("ix_threats_host_id_last_seen", "host_id", "last_seen"),
        Index("ix_threats_first_event_id", "first_event_id"),
        Index(
            "ix_threats_cluster_id", "cluster_id", postgresql_where=text("cluster_id IS NOT NULL")
        ),
    )
    __mapper_args__ = {"eager_defaults": True}  # noqa: RUF012 - SQLAlchemy declarative API

    id: Mapped[UUID] = mapped_column(primary_key=True)
    first_event_id: Mapped[UUID] = mapped_column(
        ForeignKey("adis.security_events.event_id", ondelete="RESTRICT")
    )
    host_id: Mapped[str] = mapped_column(String(255))
    threat_type: Mapped[str] = mapped_column(String(64))
    status: Mapped[str] = mapped_column(String(32), server_default="open")
    severity: Mapped[str] = mapped_column(String(16))
    anomaly_score: Mapped[float] = mapped_column(Float)
    confidence: Mapped[float] = mapped_column(Float)
    first_seen: Mapped[datetime]
    last_seen: Mapped[datetime]
    event_count: Mapped[int] = mapped_column(Integer)
    cluster_id: Mapped[UUID | None] = mapped_column(
        ForeignKey("adis.clusters.id", ondelete="SET NULL")
    )
    known_threat: Mapped[bool] = mapped_column(Boolean, server_default=text("false"))
    metadata_json: Mapped[dict[str, Any]] = mapped_column(
        "metadata", JSONB, server_default=text("'{}'::jsonb")
    )
    created_at: Mapped[datetime] = mapped_column(server_default=func.now())
    updated_at: Mapped[datetime] = mapped_column(server_default=func.now())


class ThreatEventRecord(Base):
    """Membership of a security event in a threat (an event may belong to several)."""

    __tablename__ = "threat_events"
    __table_args__ = (Index("ix_threat_events_event_id", "event_id"),)

    threat_id: Mapped[UUID] = mapped_column(
        ForeignKey("adis.threats.id", ondelete="CASCADE"), primary_key=True
    )
    event_id: Mapped[UUID] = mapped_column(
        ForeignKey("adis.security_events.event_id", ondelete="RESTRICT"), primary_key=True
    )
