"""Stored feature vectors: one per scored event and feature schema version."""

from datetime import datetime
from typing import Any
from uuid import UUID

from sqlalchemy import CheckConstraint, Index, String, UniqueConstraint, func
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column

from packages.database.base import Base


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

    Indexing: ``(host_id, window_end)`` for a host's timeline; BRIN on ``created_at``
    (rows arrive in that order) for cheap retention deletes.
    """

    __tablename__ = "feature_vectors"
    __table_args__ = (
        UniqueConstraint("event_id", "feature_schema_version"),
        CheckConstraint("window_start < window_end", name="window_order"),
        CheckConstraint("jsonb_typeof(features) = 'object'", name="features_object"),
        Index("ix_feature_vectors_host_id_window_end", "host_id", "window_end"),
        Index("ix_feature_vectors_created_at_brin", "created_at", postgresql_using="brin"),
    )
    __mapper_args__ = {"eager_defaults": True}  # noqa: RUF012 - SQLAlchemy declarative API

    id: Mapped[UUID] = mapped_column(primary_key=True)
    event_id: Mapped[UUID]
    host_id: Mapped[str] = mapped_column(String(255))
    window_start: Mapped[datetime]
    window_end: Mapped[datetime]
    feature_schema_version: Mapped[str] = mapped_column(String(16))
    features: Mapped[dict[str, Any]] = mapped_column(JSONB)
    created_at: Mapped[datetime] = mapped_column(server_default=func.now())
