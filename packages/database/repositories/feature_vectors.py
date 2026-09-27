"""Persistence of per-event feature vectors."""

from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from datetime import datetime
from uuid import UUID

from sqlalchemy import select, tuple_
from sqlalchemy.dialects.postgresql import insert

from packages.database.models import FeatureVectorRecord, SecurityEventRecord
from packages.database.repository import Repository
from packages.features import EventFeatureVector, FeatureVectorError


@dataclass(frozen=True, slots=True)
class FeatureCursor:
    """Position after a page in (window_end, id) order."""

    window_end: datetime
    id: UUID


@dataclass(frozen=True, slots=True)
class VectorStoreResult:
    """Outcome of storing feature vectors, in input order.

    Attributes:
        inserted: ``id`` of every vector written by this call.
        existing: ``id`` of every input that was already stored (or repeated in the call).
    """

    inserted: tuple[UUID, ...]
    existing: tuple[UUID, ...]


def feature_vector_row(vector: EventFeatureVector) -> dict[str, object]:
    """Column values for ``vector``. ``known_at`` is the event's ``received_at``, not stored."""
    return {
        "id": vector.id,
        "event_id": vector.event_id,
        "host_id": vector.host_id,
        "window_start": vector.window_start,
        "window_end": vector.window_end,
        "feature_schema_version": vector.feature_schema_version,
        "features": dict(vector.features),
    }


class FeatureVectorRepository(Repository[FeatureVectorRecord]):
    """Stores feature vectors idempotently: a vector already stored is never rewritten.

    Vector ids are derived from ``(feature_schema_version, event_id)``, so storing the same
    vector again, after a redelivery or a replay, finds the existing row. Like every
    repository, it never commits.
    """

    model = FeatureVectorRecord

    async def find_vectors(
        self,
        *,
        feature_schema_version: str,
        since: datetime,
        until: datetime,
        after: FeatureCursor | None = None,
        limit: int = 1000,
    ) -> list[EventFeatureVector]:
        """Read [since, until) in stable order and recover known_at from the event.

        An outer join detects retention or corruption instead of silently dropping
        vectors. Only the event's receipt, host and timestamp projections are read;
        raw telemetry and labels never enter the training data path.
        """
        if not 1 <= limit <= 1000:
            raise ValueError("limit must be between 1 and 1000")
        if since.tzinfo is None or until.tzinfo is None or since >= until:
            raise ValueError("query needs aware datetimes with since < until")
        if after is not None and after.window_end.tzinfo is None:
            raise ValueError("cursor must have an aware window_end")
        statement = (
            select(
                FeatureVectorRecord,
                SecurityEventRecord.received_at,
                SecurityEventRecord.host_id,
                SecurityEventRecord.timestamp,
            )
            .outerjoin(
                SecurityEventRecord, FeatureVectorRecord.event_id == SecurityEventRecord.event_id
            )
            .where(
                FeatureVectorRecord.feature_schema_version == feature_schema_version,
                FeatureVectorRecord.window_end >= since,
                FeatureVectorRecord.window_end < until,
            )
            .order_by(FeatureVectorRecord.window_end, FeatureVectorRecord.id)
            .limit(limit)
        )
        if after is not None:
            statement = statement.where(
                tuple_(FeatureVectorRecord.window_end, FeatureVectorRecord.id)
                > tuple_(after.window_end, after.id)
            )
        records: list[EventFeatureVector] = []
        for row, known_at, host_id, timestamp in await self.session.execute(statement):
            if known_at is None:
                raise FeatureVectorError("feature vector has no source event; known_at unavailable")
            if host_id != row.host_id or min(timestamp, known_at) != row.window_end:
                raise FeatureVectorError("feature vector disagrees with source event metadata")
            records.append(
                EventFeatureVector.model_validate(
                    {
                        "id": row.id,
                        "event_id": row.event_id,
                        "host_id": row.host_id,
                        "window_start": row.window_start,
                        "window_end": row.window_end,
                        "known_at": known_at,
                        "feature_schema_version": row.feature_schema_version,
                        "features": row.features,
                    }
                )
            )
        return records

    async def store_vectors(self, vectors: Sequence[EventFeatureVector]) -> VectorStoreResult:
        """Insert the vectors in one statement; those already stored are reported."""
        unique: dict[UUID, EventFeatureVector] = {}
        for vector in vectors:
            unique.setdefault(vector.id, vector)
        if not unique:
            return VectorStoreResult(inserted=(), existing=())
        statement = (
            insert(FeatureVectorRecord)
            .on_conflict_do_nothing(
                index_elements=[
                    FeatureVectorRecord.event_id,
                    FeatureVectorRecord.feature_schema_version,
                ]
            )
            .returning(FeatureVectorRecord.id)
        )
        rows = [feature_vector_row(vector) for vector in unique.values()]
        written = set((await self.session.execute(statement, rows)).scalars())
        inserted: list[UUID] = []
        existing: list[UUID] = []
        for vector in vectors:
            if vector.id in written:
                written.discard(vector.id)  # later repeats in the call are existing
                inserted.append(vector.id)
            else:
                existing.append(vector.id)
        return VectorStoreResult(inserted=tuple(inserted), existing=tuple(existing))

    async def find_features(self, ids: Iterable[UUID]) -> dict[UUID, dict[str, object]]:
        """The stored ``features`` of each of ``ids`` that exists."""
        wanted = list(dict.fromkeys(ids))
        if not wanted:
            return {}
        statement = select(FeatureVectorRecord.id, FeatureVectorRecord.features).where(
            FeatureVectorRecord.id.in_(wanted)
        )
        rows = await self.session.execute(statement)
        return {vector_id: dict(features) for vector_id, features in rows}
