"""Database access of the feature generator: host history in, feature vectors out."""

import logging
from collections.abc import AsyncIterator, Iterable, Sequence
from contextlib import AbstractAsyncContextManager, asynccontextmanager
from datetime import datetime
from typing import Protocol
from uuid import UUID

from sqlalchemy.ext.asyncio import AsyncSession

from packages.database import Database
from packages.database.repositories import (
    MAX_QUERY_LIMIT,
    EventCursor,
    FeatureVectorRepository,
    SecurityEventRepository,
    VectorStoreResult,
)
from packages.events.canonical import AnyCanonicalEvent, CanonicalEventError
from packages.features import EventFeatureVector

logger = logging.getLogger(__name__)


class FeatureWriter(Protocol):
    """What the pipeline does inside one unit of work."""

    async def store_vectors(self, vectors: Sequence[EventFeatureVector]) -> VectorStoreResult:
        """Store vectors; those already stored are reported, not written."""
        ...

    async def find_features(self, ids: Iterable[UUID]) -> dict[UUID, dict[str, object]]:
        """Stored features of the given vectors, for comparing recomputations."""
        ...


class FeatureStore(Protocol):
    """The source of truth: event history to read, and units of work to write vectors."""

    async def load_history(
        self, host_id: str, *, since: datetime, received_until: datetime
    ) -> list[AnyCanonicalEvent]:
        """Stored events of ``host_id`` with ``timestamp > since``, received by then."""
        ...

    def unit_of_work(self) -> AbstractAsyncContextManager[FeatureWriter]:
        """One transaction: committed when the block exits normally, rolled back otherwise."""
        ...


class DatabaseFeatureWriter:
    """The feature vector repository inside one transaction."""

    def __init__(self, session: AsyncSession) -> None:
        self._vectors = FeatureVectorRepository(session)

    async def store_vectors(self, vectors: Sequence[EventFeatureVector]) -> VectorStoreResult:
        """See :meth:`FeatureVectorRepository.store_vectors`."""
        return await self._vectors.store_vectors(vectors)

    async def find_features(self, ids: Iterable[UUID]) -> dict[UUID, dict[str, object]]:
        """See :meth:`FeatureVectorRepository.find_features`."""
        return await self._vectors.find_features(ids)


class DatabaseFeatureStore:
    """Reads history in pages; each unit of work is one database transaction."""

    def __init__(self, database: Database, *, page_size: int = MAX_QUERY_LIMIT) -> None:
        self._database = database
        self._page_size = page_size

    async def load_history(
        self, host_id: str, *, since: datetime, received_until: datetime
    ) -> list[AnyCanonicalEvent]:
        """Every matching stored event, oldest first.

        A row whose payload no longer parses is skipped and logged: it cannot be an event
        of the current schema, so it cannot contribute to any feature.
        """
        events: list[AnyCanonicalEvent] = []
        after: EventCursor | None = None
        async with self._database.session() as session:
            repository = SecurityEventRepository(session)
            while True:
                page = await repository.find_host_history(
                    host_id,
                    since=since,
                    received_until=received_until,
                    limit=self._page_size,
                    after=after,
                )
                for row in page:
                    try:
                        events.append(row.to_canonical())
                    except CanonicalEventError:
                        logger.warning(
                            "stored event skipped: its payload is not a canonical event",
                            extra={
                                "action": "feature_generator_history_row_skipped",
                                "event_id": str(row.event_id),
                            },
                        )
                if len(page) < self._page_size:
                    return events
                after = EventCursor.after_record(page[-1])

    @asynccontextmanager
    async def unit_of_work(self) -> AsyncIterator[DatabaseFeatureWriter]:
        """A writer bound to a new transaction."""
        async with self._database.transaction() as session:
            yield DatabaseFeatureWriter(session)
