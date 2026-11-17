"""Persistence of per-event feature vectors."""

from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime
from uuid import UUID

from sqlalchemy import select, tuple_
from sqlalchemy.dialects.postgresql import insert

from packages.database.models import (
    FeatureStateGapRecord,
    FeatureVectorRecord,
    SecurityEventRecord,
)
from packages.database.repositories.network_scope import NetworkScope
from packages.database.repository import Repository
from packages.features import EventFeatureVector, FeatureVectorError
from packages.features.entity import same_source
from packages.features.window_record import EntityWindowVector


def _text(address: object) -> str | None:
    return None if address is None else str(address)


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


def feature_vector_row(
    vector: EventFeatureVector,
    network_id: UUID | None = None,
    ingest: Mapping[str, int] | None = None,
) -> dict[str, object]:
    """Column values for ``vector``. ``known_at`` is the event's ``received_at``, not stored.

    ``network_id`` is the network of the vector's event (None: the lab). ``ingest`` marks
    an incomplete vector (overflow) and holds its exact ingest counters.
    """
    return {
        "id": vector.id,
        "network_id": network_id,
        "state_complete": ingest is None,
        "ingest": None if ingest is None else dict(ingest),
        "event_id": vector.event_id,
        "host_id": vector.host_id,
        "window_start": vector.window_start,
        "window_end": vector.window_end,
        "feature_schema_version": vector.feature_schema_version,
        "features": dict(vector.features),
    }


def window_vector_row(vector: EntityWindowVector) -> dict[str, object]:
    """Column values of an entity window vector (Step 2.20; ``event_id`` is its anchor).

    An incomplete window (overflow) stores ``ingest = {"window_state_complete": 0}``: the
    windows' counts are lower bounds, and no exact ingest counters exist for a window.
    """
    complete = vector.complete
    return {
        "id": vector.id,
        "network_id": vector.network_id,
        "state_complete": complete,
        "ingest": None if complete else {"window_state_complete": 0},
        "event_id": vector.anchor_event_id,
        "host_id": vector.host_id,
        "window_start": vector.window_start,
        "window_end": vector.window_end,
        "feature_schema_version": vector.feature_schema_version,
        "features": dict(vector.features),
        "window_trigger": vector.trigger,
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
        network: NetworkScope | None = None,
        complete_only: bool = False,
    ) -> list[EventFeatureVector]:
        """Read [since, until) in stable order and recover known_at from the event.

        An outer join detects retention or corruption instead of silently dropping
        vectors. Only the event's receipt, host and timestamp projections are read;
        raw telemetry and labels never enter the training data path. ``network`` confines
        the read to one network (or the lab); without it every network is read, as the
        lab models always were. ``complete_only`` skips vectors computed from an
        overflowed rolling state (their features are lower bounds).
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
                SecurityEventRecord.src_ip,
                SecurityEventRecord.dst_ip,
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
        if network is not None:
            statement = statement.where(network.condition(FeatureVectorRecord.network_id))
        if complete_only:
            statement = statement.where(FeatureVectorRecord.state_complete.is_(True))
        if after is not None:
            statement = statement.where(
                tuple_(FeatureVectorRecord.window_end, FeatureVectorRecord.id)
                > tuple_(after.window_end, after.id)
            )
        records: list[EventFeatureVector] = []
        for row, known_at, host_id, timestamp, src, dst in await self.session.execute(statement):
            if known_at is None:
                raise FeatureVectorError("feature vector has no source event; known_at unavailable")
            source = same_source(row.host_id, host_id, _text(src), _text(dst))
            if not source or min(timestamp, known_at) != row.window_end:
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

    async def store_vectors(
        self,
        vectors: Sequence[EventFeatureVector],
        networks: Mapping[UUID, UUID | None] | None = None,
        incomplete: Mapping[UUID, Mapping[str, int]] | None = None,
    ) -> VectorStoreResult:
        """Insert the vectors in one statement; those already stored are reported.

        ``networks`` maps vector ids to their event's network; a vector absent from it
        (or every vector, without a mapping) belongs to the lab. ``incomplete`` maps the
        ids of incomplete vectors to their ingest counters.
        """
        unique: dict[UUID, EventFeatureVector] = {}
        for vector in vectors:
            unique.setdefault(vector.id, vector)
        if not unique:
            return VectorStoreResult(inserted=(), existing=())
        statement = (
            insert(FeatureVectorRecord)
            # No conflict target (ADIS-P45-001): the id derives from the event and schema
            # version, so a racing insert may collide on either unique index.
            .on_conflict_do_nothing()
            .returning(FeatureVectorRecord.id)
        )
        scopes, partial = networks or {}, incomplete or {}
        rows = [
            feature_vector_row(vector, scopes.get(vector.id), partial.get(vector.id))
            for vector in unique.values()
        ]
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

    async def store_window_vectors(
        self, vectors: Sequence[EntityWindowVector]
    ) -> VectorStoreResult:
        """Insert entity window vectors in one statement; those already stored are reported."""
        unique = {vector.id: vector for vector in reversed(vectors)}
        if not unique:
            return VectorStoreResult(inserted=(), existing=())
        statement = (
            insert(FeatureVectorRecord).on_conflict_do_nothing().returning(FeatureVectorRecord.id)
        )
        rows = [window_vector_row(vector) for vector in unique.values()]
        written = set((await self.session.execute(statement, rows)).scalars())
        inserted: list[UUID] = []
        existing: list[UUID] = []
        for vector in vectors:
            if vector.id in written:
                written.discard(vector.id)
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


@dataclass(frozen=True, slots=True)
class StateGap:
    """A period a (network, host) state was incomplete; written when opened and updated."""

    id: UUID
    network_id: UUID | None
    host_id: str
    started_at: datetime
    dropped_events: int
    ended_at: datetime | None = None
    recovery: str | None = None


class FeatureStateGapRepository(Repository[FeatureStateGapRecord]):
    """The overflow gap journal of rolling feature state."""

    model = FeatureStateGapRecord

    async def record(self, gaps: Sequence[StateGap]) -> None:
        """Insert new gaps and update known ones (count, end, recovery), in one statement."""
        if not gaps:
            return
        latest = {gap.id: gap for gap in gaps}
        statement = insert(FeatureStateGapRecord).values(
            [
                {
                    "id": gap.id,
                    "network_id": gap.network_id,
                    "host_id": gap.host_id,
                    "started_at": gap.started_at,
                    "dropped_events": gap.dropped_events,
                    "ended_at": gap.ended_at,
                    "recovery": gap.recovery,
                }
                for gap in latest.values()
            ]
        )
        await self.session.execute(
            statement.on_conflict_do_update(
                index_elements=[FeatureStateGapRecord.id],
                set_={
                    "dropped_events": statement.excluded.dropped_events,
                    "ended_at": statement.excluded.ended_at,
                    "recovery": statement.excluded.recovery,
                },
            )
        )
