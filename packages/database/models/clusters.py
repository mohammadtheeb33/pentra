"""Threat clustering snapshots: runs, their clusters and cluster membership.

A run is an immutable snapshot of DBSCAN over one window of final anomalies. Its
clusters and memberships never change after insertion (a trigger refuses updates);
retention deletes whole runs, which cascades. ``cluster_members.run_id`` repeats the
cluster's run (a composite foreign key keeps them equal) so that the database itself
guarantees an anomaly belongs to at most one cluster per run.
"""

from datetime import datetime
from typing import Any
from uuid import UUID

from sqlalchemy import (
    Boolean,
    CheckConstraint,
    Float,
    ForeignKey,
    ForeignKeyConstraint,
    Index,
    Integer,
    String,
    UniqueConstraint,
    func,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column

from packages.database.base import Base


class ClusterRunRecord(Base):
    """One DBSCAN run: parameters, window, input fingerprint, counts and quality."""

    __tablename__ = "cluster_runs"
    __table_args__ = (
        CheckConstraint("algorithm = 'dbscan'", name="algorithm"),
        CheckConstraint("window_start < window_end", name="window_order"),
        CheckConstraint(
            "input_count >= 0 AND clustered_count >= 0 AND noise_count >= 0 AND cluster_count >= 0",
            name="counts_non_negative",
        ),
        CheckConstraint("input_count = clustered_count + noise_count", name="counts_add_up"),
        CheckConstraint("cluster_count <= clustered_count", name="cluster_count_bound"),
        CheckConstraint("input_sha256 ~ '^[a-f0-9]{64}$'", name="input_sha256_format"),
        CheckConstraint("jsonb_typeof(parameters) = 'object'", name="parameters_object"),
        CheckConstraint("jsonb_typeof(quality) = 'object'", name="quality_object"),
        Index("ix_cluster_runs_window_end_created_at", "window_end", "created_at"),
    )
    __mapper_args__ = {"eager_defaults": True}  # noqa: RUF012 - SQLAlchemy declarative API

    id: Mapped[UUID] = mapped_column(primary_key=True)
    algorithm: Mapped[str] = mapped_column(String(32))
    feature_set: Mapped[str] = mapped_column(String(32))
    parameters: Mapped[dict[str, Any]] = mapped_column(JSONB)
    window_start: Mapped[datetime]
    window_end: Mapped[datetime]
    input_sha256: Mapped[str] = mapped_column(String(64))
    input_count: Mapped[int] = mapped_column(Integer)
    clustered_count: Mapped[int] = mapped_column(Integer)
    noise_count: Mapped[int] = mapped_column(Integer)
    cluster_count: Mapped[int] = mapped_column(Integer)
    quality: Mapped[dict[str, Any]] = mapped_column(JSONB)
    created_at: Mapped[datetime] = mapped_column(server_default=func.now())


class ClusterRecord(Base):
    """One cluster of a run, with its metadata and explanation."""

    __tablename__ = "clusters"
    __table_args__ = (
        UniqueConstraint("run_id", "label"),
        UniqueConstraint("id", "run_id", name="uq_clusters_id_run_id"),
        CheckConstraint("label >= 0", name="label_non_negative"),
        CheckConstraint("core_count >= 1 AND core_count <= size", name="core_count_bound"),
        CheckConstraint("host_count >= 1 AND host_count <= size", name="host_count_bound"),
        CheckConstraint("first_seen <= last_seen", name="seen_order"),
        CheckConstraint(
            "mean_anomaly_score BETWEEN 0 AND 1 AND max_anomaly_score BETWEEN 0 AND 1 "
            "AND mean_anomaly_score <= max_anomaly_score",
            name="score_range",
        ),
        CheckConstraint("radius >= 0", name="radius_non_negative"),
        CheckConstraint("stability IS NULL OR stability BETWEEN 0 AND 1", name="stability_range"),
        CheckConstraint("jsonb_typeof(centroid) = 'object'", name="centroid_object"),
        CheckConstraint("jsonb_typeof(explanation) = 'object'", name="explanation_object"),
    )
    __mapper_args__ = {"eager_defaults": True}  # noqa: RUF012 - SQLAlchemy declarative API

    id: Mapped[UUID] = mapped_column(primary_key=True)
    run_id: Mapped[UUID] = mapped_column(ForeignKey("adis.cluster_runs.id", ondelete="CASCADE"))
    label: Mapped[int] = mapped_column(Integer)
    size: Mapped[int] = mapped_column(Integer)
    core_count: Mapped[int] = mapped_column(Integer)
    host_count: Mapped[int] = mapped_column(Integer)
    first_seen: Mapped[datetime]
    last_seen: Mapped[datetime]
    mean_anomaly_score: Mapped[float] = mapped_column(Float)
    max_anomaly_score: Mapped[float] = mapped_column(Float)
    radius: Mapped[float] = mapped_column(Float)
    stability: Mapped[float | None] = mapped_column(Float)
    centroid: Mapped[dict[str, Any]] = mapped_column(JSONB)
    explanation: Mapped[dict[str, Any]] = mapped_column(JSONB)
    created_at: Mapped[datetime] = mapped_column(server_default=func.now())


class ClusterMemberRecord(Base):
    """One anomaly result in one cluster (at most one cluster per run)."""

    __tablename__ = "cluster_members"
    __table_args__ = (
        ForeignKeyConstraint(
            ["cluster_id", "run_id"],
            ["adis.clusters.id", "adis.clusters.run_id"],
            ondelete="CASCADE",
        ),
        UniqueConstraint("run_id", "anomaly_result_id"),
        CheckConstraint("distance >= 0", name="distance_non_negative"),
        Index("ix_cluster_members_anomaly_result_id", "anomaly_result_id"),
    )

    cluster_id: Mapped[UUID] = mapped_column(primary_key=True)
    anomaly_result_id: Mapped[UUID] = mapped_column(
        ForeignKey("adis.anomaly_results.id", ondelete="RESTRICT"), primary_key=True
    )
    run_id: Mapped[UUID]
    is_core: Mapped[bool] = mapped_column(Boolean)
    distance: Mapped[float] = mapped_column(Float)
