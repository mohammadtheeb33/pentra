"""Ground-truth labels and the detection calibrations measured from them.

- ``event_labels`` holds operator-supplied ground truth per stored security event. It is
  append-only and is never read by feature extraction or training (a test enforces it):
  labels come from a trusted operator channel, never from the telemetry itself, so a
  client cannot label its own events benign.
- ``detection_calibrations`` records, per fusion version and exact detector versions, the
  lowest anomaly score at which each response tier keeps its false-positive rate below the
  operator's target, with the evidence behind it. Measurements are immutable; only the
  lifecycle (candidate → approved → retired) changes, by an explicit operator step.
"""

from datetime import datetime
from typing import Any
from uuid import UUID

from sqlalchemy import CheckConstraint, ForeignKey, Index, Integer, String, Text, func, text
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column

from packages.database.base import Base

LABEL_CHECK = "label IN ('malicious', 'benign')"
LABEL_SOURCE_CHECK = "source IN ('lab_scenario', 'analyst', 'dataset')"
CALIBRATION_STATUS_CHECK = "status IN ('candidate', 'approved', 'retired')"
CALIBRATION_ENVIRONMENT_CHECK = "environment IN ('lab', 'staging', 'production')"


class EventLabelRecord(Base):
    """Ground truth for one stored security event (at most one label per event)."""

    __tablename__ = "event_labels"
    __table_args__ = (
        CheckConstraint(LABEL_CHECK, name="label"),
        CheckConstraint(LABEL_SOURCE_CHECK, name="source"),
        CheckConstraint("scenario ~ '^[a-z][a-z0-9_]{0,63}$'", name="scenario_format"),
        Index("ix_event_labels_source_source_ref", "source", "source_ref"),
    )
    __mapper_args__ = {"eager_defaults": True}  # noqa: RUF012 - SQLAlchemy declarative API

    event_id: Mapped[UUID] = mapped_column(
        ForeignKey("adis.security_events.event_id", ondelete="RESTRICT"), primary_key=True
    )
    host_id: Mapped[str] = mapped_column(String(255))
    label: Mapped[str] = mapped_column(String(16))
    scenario: Mapped[str] = mapped_column(String(64))
    source: Mapped[str] = mapped_column(String(32))
    source_ref: Mapped[str] = mapped_column(String(255))
    labelled_by: Mapped[str] = mapped_column(String(255))
    created_at: Mapped[datetime] = mapped_column(server_default=func.now())


class DetectionCalibrationRecord(Base):
    """One measured calibration of the final anomaly score against labelled events."""

    __tablename__ = "detection_calibrations"
    __table_args__ = (
        CheckConstraint(CALIBRATION_STATUS_CHECK, name="status"),
        CheckConstraint(CALIBRATION_ENVIRONMENT_CHECK, name="environment"),
        CheckConstraint("benign_count >= 0 AND malicious_count >= 0", name="counts"),
        CheckConstraint("dataset_sha256 ~ '^[a-f0-9]{64}$'", name="dataset_sha256_format"),
        CheckConstraint("jsonb_typeof(model_versions) = 'object'", name="versions_object"),
        CheckConstraint("jsonb_typeof(label_sources) = 'array'", name="sources_array"),
        CheckConstraint("jsonb_typeof(targets) = 'object'", name="targets_object"),
        CheckConstraint("jsonb_typeof(tiers) = 'object'", name="tiers_object"),
        CheckConstraint(
            "status <> 'approved' OR (approved_at IS NOT NULL AND approved_by IS NOT NULL)",
            name="approval_recorded",
        ),
        CheckConstraint(
            "status <> 'retired' OR retired_at IS NOT NULL", name="retirement_recorded"
        ),
        Index(
            "uq_detection_calibrations_approved",
            "fusion_version",
            "environment",
            unique=True,
            postgresql_where=text("status = 'approved'"),
        ),
    )
    __mapper_args__ = {"eager_defaults": True}  # noqa: RUF012 - SQLAlchemy declarative API

    id: Mapped[UUID] = mapped_column(primary_key=True)
    fusion_version: Mapped[str] = mapped_column(String(255))
    model_versions: Mapped[dict[str, Any]] = mapped_column(JSONB)
    environment: Mapped[str] = mapped_column(String(32))
    calibration_version: Mapped[str] = mapped_column(String(64))
    label_sources: Mapped[list[Any]] = mapped_column(JSONB)
    dataset_sha256: Mapped[str] = mapped_column(String(64))
    benign_count: Mapped[int] = mapped_column(Integer)
    malicious_count: Mapped[int] = mapped_column(Integer)
    targets: Mapped[dict[str, Any]] = mapped_column(JSONB)
    tiers: Mapped[dict[str, Any]] = mapped_column(JSONB)
    status: Mapped[str] = mapped_column(String(16), server_default="candidate")
    created_by: Mapped[str] = mapped_column(String(255))
    created_at: Mapped[datetime] = mapped_column(server_default=func.now())
    approved_by: Mapped[str | None] = mapped_column(String(255))
    approved_at: Mapped[datetime | None]
    approval_reason: Mapped[str | None] = mapped_column(Text)
    retired_at: Mapped[datetime | None]
