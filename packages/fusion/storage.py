"""Transactional result/outbox access with canonical input verification."""

import logging
from collections.abc import AsyncIterator, Sequence
from contextlib import asynccontextmanager
from dataclasses import dataclass
from typing import Literal, Protocol
from uuid import UUID

from sqlalchemy import select
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.ext.asyncio import AsyncSession

from packages.database import Database
from packages.database.errors import is_transient_database_error, sqlstate_of
from packages.database.models import (
    AnomalyResultRecord,
    FeatureVectorRecord,
    SecurityEventRecord,
)
from packages.database.repositories.anomaly_results import AnomalyResultRepository
from packages.database.repositories.feature_vectors import window_vector_row
from packages.database.repositories.incidents import IncidentInput, IncidentRepository
from packages.database.repositories.statistical_history import (
    StatisticalHistoryRepository,
    record_of,
)
from packages.events import EventEnvelope
from packages.features import EventFeatureVector, FeatureVectorError
from packages.features.window_record import AnyFeatureVector, EntityWindowVector
from packages.fusion.contracts import FusionResult, anomaly_id, input_fingerprint
from packages.fusion.errors import FeatureNotCommittedError, FusionPersistenceError
from packages.fusion.incidents import IncidentPolicy

logger = logging.getLogger(__name__)


@dataclass(frozen=True, slots=True)
class StoredAnomaly:
    """Immutable Kafka envelope plus durable publication completion state."""

    result: FusionResult
    envelope: EventEnvelope
    published: bool


@dataclass(frozen=True, slots=True)
class VectorScope:
    """What a ``weighted-mean-v6`` decision reads about a stored vector and its event."""

    network_id: UUID | None
    state_complete: bool = True
    ingest: dict[str, int] | None = None
    source_ip: str | None = None


class FusionStore(Protocol):
    """Committed storage operations; each returns only after its transaction succeeds."""

    async def find(self, vector: AnyFeatureVector, version: str) -> StoredAnomaly | None:
        """Read saved evidence, or verify source commitment before any new inference."""
        ...

    async def save(
        self,
        vector: AnyFeatureVector,
        result: FusionResult,
        *,
        producer: str,
        trace_id: str,
        incident: IncidentInput | None = None,
    ) -> StoredAnomaly:
        """Commit the winner (and its incident) before it can be published."""
        ...

    async def scope(self, vector: AnyFeatureVector) -> VectorScope:
        """The stored vector's network, completeness and event source (``v6``)."""
        ...

    async def mark_published(self, result_id: UUID) -> None:
        """Commit the delivery receipt before Kafka input acknowledgement."""
        ...

    async def find_many(
        self, vectors: Sequence[AnyFeatureVector], version: str
    ) -> dict[UUID, StoredAnomaly | None]:
        """One lookup for a batch: per vector id, its saved result or None (compute it).

        A vector left out (missing or inconsistent source, invalid stored evidence) takes
        the per-vector :meth:`find` path, with its waiting and quarantine rules.
        """
        ...

    async def mark_published_many(self, result_ids: Sequence[UUID]) -> None:
        """Commit the delivery receipts of a batch at once (each set at most once)."""
        ...

    async def healthy(self) -> bool:
        """Check the mandatory durable database."""
        ...

    async def pending(self) -> tuple[StoredAnomaly, ...]:
        """Bounded pending deliveries from every saved policy revision."""
        ...


def _stored(row: AnomalyResultRecord, vector: AnyFeatureVector | None = None) -> StoredAnomaly:
    try:
        result = FusionResult.model_validate(row.payload)
    except ValueError:
        raise FusionPersistenceError("stored anomaly evidence is invalid") from None
    if result.id != row.id or (
        vector is not None and result.input_sha256 != input_fingerprint(vector)
    ):
        raise FusionPersistenceError("stored anomaly disagrees with canonical input")
    return StoredAnomaly(
        result,
        result.to_envelope(producer=row.producer, trace_id=row.trace_id),
        row.published_at is not None,
    )


async def _check_window(session: AsyncSession, vector: EntityWindowVector) -> None:
    """The window is stored as published, and its anchor event is committed.

    Raises:
        FeatureNotCommittedError: The vector or its anchor is not committed yet.
        FusionPersistenceError: The stored window disagrees with the published one.
    """
    row = (
        await session.execute(
            select(FeatureVectorRecord, SecurityEventRecord.event_id)
            .outerjoin(
                SecurityEventRecord,
                SecurityEventRecord.event_id == FeatureVectorRecord.event_id,
            )
            .where(FeatureVectorRecord.id == vector.id)
        )
    ).one_or_none()
    if row is None:
        raise FeatureNotCommittedError("canonical feature not yet committed")
    stored, anchor = row
    if anchor is None:
        raise FeatureNotCommittedError("source event not yet committed or retained")
    expected = window_vector_row(vector)
    if any(getattr(stored, name) != value for name, value in expected.items()):
        raise FusionPersistenceError("published window disagrees with database")


class DatabaseFusionStore:
    """Reuse the established causal source-provenance check and database unit of work."""

    def __init__(self, database: Database, *, incidents: IncidentPolicy | None = None) -> None:
        self._database = database
        self._incidents = incidents

    @asynccontextmanager
    async def _unit(
        self, kind: Literal["write", "read", "single"] = "write"
    ) -> AsyncIterator[AsyncSession]:
        """A unit of work: a transaction, a read-only one, or one autocommit statement."""
        unit = {
            "write": self._database.transaction,
            "read": self._database.read_only,
            "single": self._database.autocommit,
        }[kind]
        try:
            async with unit() as session:
                yield session
        except SQLAlchemyError as error:
            if is_transient_database_error(error):
                raise
            logger.error(
                "anomaly database operation rejected (%s, %s)",
                type(error).__name__,
                sqlstate_of(error),
                extra={
                    "action": "fusion_database_rejected",
                    "error_type": type(error).__name__,
                    "sqlstate": sqlstate_of(error),
                },
            )
            raise FusionPersistenceError("anomaly database operation failed") from None

    async def find(self, vector: AnyFeatureVector, version: str) -> StoredAnomaly | None:
        """Replay a saved result without loading current models or recomputing a baseline."""
        async with self._unit("read") as session:
            row = await AnomalyResultRepository(session).find(anomaly_id(vector.id, version))
            if row is not None:
                return _stored(row, vector)
            if isinstance(vector, EntityWindowVector):
                await _check_window(session, vector)
                return None
            stored = await StatisticalHistoryRepository(session).current_row(vector)
            # The joined read shows a missing event as NULL receipt columns; the separate
            # event probe runs only when the vector itself is missing, to keep the reason.
            event_missing = (
                stored[1] is None
                if stored is not None
                else await session.scalar(
                    select(SecurityEventRecord.event_id).where(
                        SecurityEventRecord.event_id == vector.event_id
                    )
                )
                is None
            )
            if event_missing:
                raise FeatureNotCommittedError("source event not yet committed or retained")
            if stored is None:
                raise FeatureNotCommittedError("canonical feature not yet committed")
            try:
                current = record_of(*stored)
            except FeatureVectorError:
                raise FusionPersistenceError("source provenance is invalid") from None
            if current != vector:
                raise FusionPersistenceError("published feature disagrees with database")
        return None

    async def save(
        self,
        vector: AnyFeatureVector,
        result: FusionResult,
        *,
        producer: str,
        trace_id: str,
        incident: IncidentInput | None = None,
    ) -> StoredAnomaly:
        """Commit one complete result and return the first winner, including under races.

        An ``incident`` joins the result to its incident and activities in the same
        transaction (idempotent: a replay of a saved winner adds nothing).
        """
        result = FusionResult.model_validate(result.model_dump(warnings=False))
        if result.input_sha256 != input_fingerprint(vector):
            raise FusionPersistenceError("fusion result does not describe its input")
        async with self._unit() as session:
            row = await AnomalyResultRepository(session).store(
                result, producer=producer, trace_id=trace_id
            )
            stored = _stored(row, vector)
            if incident is not None and self._incidents is not None and row.id == result.id:
                await IncidentRepository(session).apply(incident, self._incidents)
        return stored

    async def scope(self, vector: AnyFeatureVector) -> VectorScope:
        """One read of the stored vector and its event (both committed after :meth:`find`)."""
        async with self._unit() as session:
            row = (
                await session.execute(
                    select(
                        FeatureVectorRecord.network_id,
                        FeatureVectorRecord.state_complete,
                        FeatureVectorRecord.ingest,
                        SecurityEventRecord.src_ip,
                    )
                    .outerjoin(
                        SecurityEventRecord,
                        SecurityEventRecord.event_id == FeatureVectorRecord.event_id,
                    )
                    .where(FeatureVectorRecord.id == vector.id)
                )
            ).one_or_none()
        if row is None:
            raise FeatureNotCommittedError("canonical feature not yet committed")
        network_id, complete, ingest, source = row
        return VectorScope(
            network_id=network_id,
            state_complete=bool(complete),
            ingest=None if ingest is None else {str(k): int(v) for k, v in ingest.items()},
            source_ip=None if source is None else str(source),
        )

    async def find_many(
        self, vectors: Sequence[AnyFeatureVector], version: str
    ) -> dict[UUID, StoredAnomaly | None]:
        """Two statements for the whole batch; anything unusual is left to :meth:`find`."""
        ids = {anomaly_id(vector.id, version): vector for vector in vectors}
        found: dict[UUID, StoredAnomaly | None] = {}
        async with self._unit("read") as session:
            rows = await AnomalyResultRepository(session).find_many(list(ids))
            for row in rows:
                vector = ids[row.id]
                try:
                    found[vector.id] = _stored(row, vector)
                except FusionPersistenceError:
                    continue  # the per-vector path quarantines it
            # Window vectors not saved yet take the per-vector path (their own source check).
            rest = [
                vector
                for vector in vectors
                if vector.id not in found and isinstance(vector, EventFeatureVector)
            ]
            current = await StatisticalHistoryRepository(session).current_rows(rest)
        for vector in rest:
            stored = current.get(vector.id)
            if stored is None or stored[1] is None:
                continue  # not committed yet: the per-vector path waits
            try:
                if record_of(*stored) == vector:
                    found[vector.id] = None
            except FeatureVectorError:
                continue
        return found

    async def mark_published_many(self, result_ids: Sequence[UUID]) -> None:
        """One statement for the batch's receipts."""
        if not result_ids:
            return
        async with self._unit("single") as session:
            await AnomalyResultRepository(session).mark_published_many(result_ids)

    async def mark_published(self, result_id: UUID) -> None:
        """Only delivery metadata changes after initial persistence (one statement)."""
        async with self._unit("single") as session:
            await AnomalyResultRepository(session).mark_published(result_id)

    async def healthy(self) -> bool:
        """Require PostgreSQL even when model degradation is allowed."""
        return (await self._database.health_check()).healthy

    async def pending(self) -> tuple[StoredAnomaly, ...]:
        """Recover immutable pending envelopes, including after input retention/policy changes."""
        async with self._unit() as session:
            rows = await AnomalyResultRepository(session).pending()
            return tuple(_stored(row) for row in rows)
