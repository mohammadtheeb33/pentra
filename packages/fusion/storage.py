"""Transactional result/outbox access with canonical input verification."""

import logging
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from dataclasses import dataclass
from typing import Protocol
from uuid import UUID

from sqlalchemy import select
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.ext.asyncio import AsyncSession

from packages.database import Database
from packages.database.errors import is_transient_database_error, sqlstate_of
from packages.database.models import AnomalyResultRecord, SecurityEventRecord
from packages.database.repositories.anomaly_results import AnomalyResultRepository
from packages.database.repositories.statistical_history import StatisticalHistoryRepository
from packages.events import EventEnvelope
from packages.features import EventFeatureVector, FeatureVectorError
from packages.fusion.contracts import FusionResult, anomaly_id, input_fingerprint
from packages.fusion.errors import FeatureNotCommittedError, FusionPersistenceError

logger = logging.getLogger(__name__)


@dataclass(frozen=True, slots=True)
class StoredAnomaly:
    """Immutable Kafka envelope plus durable publication completion state."""

    result: FusionResult
    envelope: EventEnvelope
    published: bool


class FusionStore(Protocol):
    """Committed storage operations; each returns only after its transaction succeeds."""

    async def find(self, vector: EventFeatureVector, version: str) -> StoredAnomaly | None:
        """Read saved evidence, or verify source commitment before any new inference."""
        ...

    async def save(
        self, vector: EventFeatureVector, result: FusionResult, *, producer: str, trace_id: str
    ) -> StoredAnomaly:
        """Commit the winner before it can be published."""
        ...

    async def mark_published(self, result_id: UUID) -> None:
        """Commit the delivery receipt before Kafka input acknowledgement."""
        ...

    async def healthy(self) -> bool:
        """Check the mandatory durable database."""
        ...

    async def pending(self) -> tuple[StoredAnomaly, ...]:
        """Bounded pending deliveries from every saved policy revision."""
        ...


def _stored(row: AnomalyResultRecord, vector: EventFeatureVector | None = None) -> StoredAnomaly:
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


class DatabaseFusionStore:
    """Reuse the established causal source-provenance check and database unit of work."""

    def __init__(self, database: Database) -> None:
        self._database = database

    @asynccontextmanager
    async def _unit(self) -> AsyncIterator[AsyncSession]:
        try:
            async with self._database.transaction() as session:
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

    async def find(self, vector: EventFeatureVector, version: str) -> StoredAnomaly | None:
        """Replay a saved result without loading current models or recomputing a baseline."""
        async with self._unit() as session:
            row = await AnomalyResultRepository(session).find(anomaly_id(vector.id, version))
            if row is not None:
                return _stored(row, vector)
            if (
                await session.scalar(
                    select(SecurityEventRecord.event_id).where(
                        SecurityEventRecord.event_id == vector.event_id
                    )
                )
                is None
            ):
                raise FeatureNotCommittedError("source event not yet committed or retained")
            try:
                current = await StatisticalHistoryRepository(session).current(vector)
            except FeatureVectorError:
                raise FusionPersistenceError("source provenance is invalid") from None
            if current is None:
                raise FeatureNotCommittedError("canonical feature not yet committed")
            if current != vector:
                raise FusionPersistenceError("published feature disagrees with database")
        return None

    async def save(
        self, vector: EventFeatureVector, result: FusionResult, *, producer: str, trace_id: str
    ) -> StoredAnomaly:
        """Commit one complete result and return the first winner, including under races."""
        result = FusionResult.model_validate(result.model_dump(warnings=False))
        if result.input_sha256 != input_fingerprint(vector):
            raise FusionPersistenceError("fusion result does not describe its input")
        async with self._unit() as session:
            row = await AnomalyResultRepository(session).store(
                result, producer=producer, trace_id=trace_id
            )
            stored = _stored(row, vector)
        return stored

    async def mark_published(self, result_id: UUID) -> None:
        """Only delivery metadata changes after initial persistence."""
        async with self._unit() as session:
            await AnomalyResultRepository(session).mark_published(result_id)

    async def healthy(self) -> bool:
        """Require PostgreSQL even when model degradation is allowed."""
        return (await self._database.health_check()).healthy

    async def pending(self) -> tuple[StoredAnomaly, ...]:
        """Recover immutable pending envelopes, including after input retention/policy changes."""
        async with self._unit() as session:
            rows = await AnomalyResultRepository(session).pending()
            return tuple(_stored(row) for row in rows)
