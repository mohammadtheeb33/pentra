"""Stored feature vectors: one per scored event and feature schema version, or per window."""

from datetime import date, datetime
from typing import Any
from uuid import UUID

from sqlalchemy import (
    BigInteger,
    Boolean,
    CheckConstraint,
    Date,
    ForeignKey,
    Index,
    Integer,
    SmallInteger,
    String,
    func,
    text,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column

from packages.database.base import Base
from packages.database.models.control import NetworkProfileRecord


class FeatureVectorRecord(Base):
    """The behavioral features of a host, computed when one of its events was received.

    - ``id`` is derived from ``(feature_schema_version, event_id)``
      (:func:`packages.features.feature_vector_id`), so recomputing a vector never adds a
      row; ``UNIQUE (event_id, feature_schema_version)`` enforces it.
    - ``features`` maps every feature name of the version to its value.
    - Every window of the vector lies in ``(window_start, window_end]``; ``window_end``
      is the event's time. The observation's ``known_at`` is the event's ``received_at``
      (``security_events.received_at``).
    - There is no foreign key to ``security_events``: the normalizer publishes an event
      before its transaction commits, so a vector can be written first, and the two
      tables may follow different retention.

    - ``network_id`` is the network the event's agent belongs to (NULL: the lab), written
      by the feature generator; detection state is keyed by ``(network_id, host_id)``.
    - ``window_trigger`` (Step 2.20): NULL for a per-event vector; ``tick`` for an entity
      window vector of feature set 5.0 (:mod:`packages.features.window_record`), whose
      ``event_id`` is its anchor (it may repeat), whose id derives from its window, and
      whose ``host_id`` is the entity. The uniqueness of ``(event_id,
      feature_schema_version)`` holds for per-event vectors only.

    Indexing: ``(host_id, window_end)`` for a host's timeline, ``(network_id, host_id,
    window_end)`` for a host within its network; BRIN on ``created_at`` (rows arrive in
    that order) for cheap retention deletes.
    """

    __tablename__ = "feature_vectors"
    __table_args__ = (
        Index(
            "uq_feature_vectors_event_id",
            "event_id",
            "feature_schema_version",
            unique=True,
            postgresql_where=text("window_trigger IS NULL"),
        ),
        CheckConstraint("window_start < window_end", name="window_order"),
        CheckConstraint(
            "window_trigger IS NULL OR window_trigger IN ('tick', 'burst')", name="window_trigger"
        ),
        CheckConstraint(
            "(window_trigger IS NOT NULL) = (feature_schema_version = '5.0')", name="window_rows"
        ),
        CheckConstraint("jsonb_typeof(features) = 'object'", name="features_object"),
        CheckConstraint(
            "(state_complete AND ingest IS NULL) OR "
            "(NOT state_complete AND ingest IS NOT NULL AND jsonb_typeof(ingest) = 'object')",
            name="ingest_of_incomplete",
        ),
        Index("ix_feature_vectors_host_id_window_end", "host_id", "window_end"),
        Index(
            "ix_feature_vectors_network_id_host_id_window_end",
            "network_id",
            "host_id",
            "window_end",
        ),
        Index("ix_feature_vectors_created_at_brin", "created_at", postgresql_using="brin"),
    )
    __mapper_args__ = {"eager_defaults": True}  # noqa: RUF012 - SQLAlchemy declarative API

    id: Mapped[UUID] = mapped_column(primary_key=True)
    event_id: Mapped[UUID]
    host_id: Mapped[str] = mapped_column(String(255))
    network_id: Mapped[UUID | None] = mapped_column(ForeignKey(NetworkProfileRecord.id))
    state_complete: Mapped[bool] = mapped_column(Boolean, server_default=text("true"))
    """False when the scope's rolling state had dropped an event its windows may include
    (overflow): the features are lower bounds and never feed models (Step 2.10-c)."""
    ingest: Mapped[dict[str, Any] | None] = mapped_column(JSONB(none_as_null=True))
    """The scope's exact one-minute ingest counters, stored with incomplete vectors only.
    ``none_as_null``: Python None is SQL NULL here, never JSON ``null`` (the CHECK needs it)."""
    window_start: Mapped[datetime]
    window_end: Mapped[datetime]
    feature_schema_version: Mapped[str] = mapped_column(String(16))
    features: Mapped[dict[str, Any]] = mapped_column(JSONB)
    window_trigger: Mapped[str | None] = mapped_column(String(8))
    created_at: Mapped[datetime] = mapped_column(server_default=func.now())


class EntityDailyProfileRecord(Base):
    """One entity's day: peers, services and listening ports (feature set 5.0 novelty).

    ``profile`` is :meth:`packages.features.profiles.DailyProfile.to_json`.
    """

    __tablename__ = "entity_daily_profiles"
    __table_args__ = (
        CheckConstraint("jsonb_typeof(profile) = 'object'", name="profile"),
        Index("ix_entity_daily_profiles_network_id_day", "network_id", "day"),
    )

    network_id: Mapped[UUID] = mapped_column(ForeignKey(NetworkProfileRecord.id), primary_key=True)
    entity: Mapped[str] = mapped_column(String(255), primary_key=True)
    day: Mapped[date] = mapped_column(Date, primary_key=True)
    profile: Mapped[dict[str, Any]] = mapped_column(JSONB)
    built_at: Mapped[datetime] = mapped_column(server_default=func.now())


class ProfileSnapshotRecord(Base):
    """A network's processed day: its snapshot (the last 14 days) is ready from ``built_at``."""

    __tablename__ = "profile_snapshots"
    __table_args__ = (
        CheckConstraint("entities >= 0", name="entities"),
        CheckConstraint("days_covered BETWEEN 1 AND 14", name="days_covered"),
        CheckConstraint("checksum ~ '^[0-9a-f]{64}$'", name="checksum"),
    )

    network_id: Mapped[UUID] = mapped_column(ForeignKey(NetworkProfileRecord.id), primary_key=True)
    day: Mapped[date] = mapped_column(Date, primary_key=True)
    built_at: Mapped[datetime] = mapped_column(server_default=func.now())
    entities: Mapped[int] = mapped_column(Integer)
    days_covered: Mapped[int] = mapped_column(SmallInteger)
    checksum: Mapped[str] = mapped_column(String(64))


class FeatureStateGapRecord(Base):
    """A period a scope's rolling state was incomplete (overflow), and how it recovered."""

    __tablename__ = "feature_state_gaps"
    __table_args__ = (
        CheckConstraint(
            "recovery IS NULL OR recovery IN ('compacted', 'rebuilt')", name="recovery"
        ),
        CheckConstraint(
            "(ended_at IS NULL) = (recovery IS NULL) "
            "AND (ended_at IS NULL OR ended_at >= started_at)",
            name="closed",
        ),
        CheckConstraint("dropped_events >= 0", name="dropped"),
        Index("ix_feature_state_gaps_network_id_started_at", "network_id", "started_at"),
        Index("ix_feature_state_gaps_open", "host_id", postgresql_where=text("ended_at IS NULL")),
    )

    id: Mapped[UUID] = mapped_column(primary_key=True)
    network_id: Mapped[UUID | None] = mapped_column(ForeignKey(NetworkProfileRecord.id))
    host_id: Mapped[str] = mapped_column(String(255))
    started_at: Mapped[datetime]
    ended_at: Mapped[datetime | None]
    dropped_events: Mapped[int] = mapped_column(BigInteger)
    recovery: Mapped[str | None] = mapped_column(String(16))
