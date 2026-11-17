"""Durable authoritative anomaly results, also serving as their publication outbox."""

from datetime import datetime
from typing import Any
from uuid import UUID

from sqlalchemy import (
    Boolean,
    CheckConstraint,
    Float,
    ForeignKey,
    Index,
    String,
    UniqueConstraint,
    text,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column

from packages.database.base import Base
from packages.database.models.control import NetworkProfileRecord


class AnomalyResultRecord(Base):
    """Immutable final evidence with one mutable, monotonic Kafka delivery timestamp."""

    __tablename__ = "anomaly_results"
    __table_args__ = (
        UniqueConstraint("feature_vector_id", "fusion_version"),
        CheckConstraint("if_score BETWEEN 0 AND 1", name="if_score_range"),
        CheckConstraint("ae_score BETWEEN 0 AND 1", name="ae_score_range"),
        CheckConstraint("stat_score BETWEEN 0 AND 1", name="stat_score_range"),
        CheckConstraint("final_score BETWEEN 0 AND 1", name="final_score_range"),
        CheckConstraint("confidence IS NULL", name="no_unfounded_confidence"),
        CheckConstraint("jsonb_typeof(payload) = 'object'", name="payload_object"),
        CheckConstraint("jsonb_typeof(missing_detectors) = 'array'", name="missing_array"),
        CheckConstraint("jsonb_typeof(reason_codes) = 'array'", name="reasons_array"),
        CheckConstraint("jsonb_typeof(effective_weights) = 'object'", name="weights_object"),
        CheckConstraint("jsonb_typeof(model_versions) = 'object'", name="versions_object"),
        CheckConstraint(
            "published_at IS NULL OR published_at >= created_at", name="delivery_order"
        ),
        CheckConstraint(
            "detection_level IN ('none', 'low', 'medium', 'high', 'critical')",
            name="detection_level_known",
        ),
        CheckConstraint(
            "detection_level IS NOT DISTINCT FROM (payload ->> 'detection_level')",
            name="detection_level_matches_payload",
        ),
        Index("ix_anomaly_results_host_id_created_at", "host_id", "created_at"),
        Index(
            "ix_anomaly_results_network_id_host_id_created_at",
            "network_id",
            "host_id",
            "created_at",
        ),
        Index("ix_anomaly_results_event_id", "event_id"),
        Index("ix_anomaly_results_created_at_brin", "created_at", postgresql_using="brin"),
        Index(
            "ix_anomaly_results_pending",
            "created_at",
            "id",
            postgresql_where=text("published_at IS NULL"),
        ),
    )

    id: Mapped[UUID] = mapped_column(primary_key=True)
    feature_vector_id: Mapped[UUID] = mapped_column(
        ForeignKey("adis.feature_vectors.id", ondelete="RESTRICT")
    )
    event_id: Mapped[UUID] = mapped_column(
        ForeignKey("adis.security_events.event_id", ondelete="RESTRICT")
    )
    host_id: Mapped[str] = mapped_column(String(255))
    network_id: Mapped[UUID | None] = mapped_column(ForeignKey(NetworkProfileRecord.id))
    """The feature vector's network, set on insert by trigger ``assign_anomaly_network``."""
    feature_schema_version: Mapped[str] = mapped_column(String(16))
    fusion_version: Mapped[str] = mapped_column(String(129))
    if_score: Mapped[float | None] = mapped_column(Float)
    ae_score: Mapped[float | None] = mapped_column(Float)
    stat_score: Mapped[float | None] = mapped_column(Float)
    final_score: Mapped[float] = mapped_column(Float)
    confidence: Mapped[float | None] = mapped_column(Float)
    degraded: Mapped[bool] = mapped_column(Boolean)
    missing_detectors: Mapped[list[str]] = mapped_column(JSONB)
    reason_codes: Mapped[list[str]] = mapped_column(JSONB)
    effective_weights: Mapped[dict[str, Any]] = mapped_column(JSONB)
    model_versions: Mapped[dict[str, Any]] = mapped_column(JSONB)
    payload: Mapped[dict[str, Any]] = mapped_column(JSONB)
    trace_id: Mapped[str] = mapped_column(String(32))
    producer: Mapped[str] = mapped_column(String(255))
    created_at: Mapped[datetime]
    published_at: Mapped[datetime | None]
    # Level under dynamic thresholds (fusion weighted-mean-v3); NULL for earlier algorithms.
    detection_level: Mapped[str | None] = mapped_column(String(8))
