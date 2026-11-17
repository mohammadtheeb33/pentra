"""Database access of the feature generator: host history in, feature vectors out."""

import logging
from collections.abc import AsyncIterator, Iterable, Mapping, Sequence
from contextlib import AbstractAsyncContextManager, asynccontextmanager
from datetime import datetime
from typing import Protocol
from uuid import UUID

from sqlalchemy.ext.asyncio import AsyncSession

from packages.database import Database
from packages.database.repositories import (
    MAX_QUERY_LIMIT,
    EventCursor,
    FeatureStateGapRepository,
    FeatureVectorRepository,
    NetworkScope,
    SecurityEventRepository,
    StateGap,
    VectorStoreResult,
)
from packages.events.canonical import AnyCanonicalEvent, CanonicalEventError
from packages.features import EventFeatureVector
from packages.features.entity import entity_address
from packages.features.window_record import EntityWindowVector

logger = logging.getLogger(__name__)


class FeatureWriter(Protocol):
    """What the pipeline does inside one unit of work."""

    async def store_vectors(
        self,
        vectors: Sequence[EventFeatureVector],
        networks: Mapping[UUID, UUID | None],
        incomplete: Mapping[UUID, Mapping[str, int]],
    ) -> VectorStoreResult:
        """Store vectors with their network (and, if incomplete, their ingest counters)."""
        ...

    async def find_features(self, ids: Iterable[UUID]) -> dict[UUID, dict[str, object]]:
        """Stored features of the given vectors, for comparing recomputations."""
        ...

    async def store_windows(self, vectors: Sequence[EntityWindowVector]) -> VectorStoreResult:
        """Store entity window vectors (feature set 5.0)."""
        ...


class FeatureStore(Protocol):
    """The source of truth: event history to read, and units of work to write vectors."""

    async def load_history(
        self, host_id: str, *, scope: NetworkScope, since: datetime, received_until: datetime
    ) -> list[AnyCanonicalEvent]:
        """Stored events of ``host_id`` in ``scope``, ``timestamp > since``, received by then."""
        ...

    def unit_of_work(self) -> AbstractAsyncContextManager[FeatureWriter]:
        """One transaction: committed when the block exits normally, rolled back otherwise."""
        ...

    async def record_gaps(self, gaps: Sequence[StateGap]) -> None:
        """Journal opened, updated and closed overflow gaps."""
        ...


class DatabaseFeatureWriter:
    """The feature vector repository inside one transaction."""

    def __init__(self, session: AsyncSession) -> None:
        self._vectors = FeatureVectorRepository(session)

    async def store_vectors(
        self,
        vectors: Sequence[EventFeatureVector],
        networks: Mapping[UUID, UUID | None],
        incomplete: Mapping[UUID, Mapping[str, int]],
    ) -> VectorStoreResult:
        """See :meth:`FeatureVectorRepository.store_vectors`."""
        return await self._vectors.store_vectors(vectors, networks, incomplete)

    async def find_features(self, ids: Iterable[UUID]) -> dict[UUID, dict[str, object]]:
        """See :meth:`FeatureVectorRepository.find_features`."""
        return await self._vectors.find_features(ids)

    async def store_windows(self, vectors: Sequence[EntityWindowVector]) -> VectorStoreResult:
        """See :meth:`FeatureVectorRepository.store_window_vectors`."""
        return await self._vectors.store_window_vectors(vectors)


class DatabaseFeatureStore:
    """Reads history in pages; each unit of work is one database transaction."""

    def __init__(self, database: Database, *, page_size: int = MAX_QUERY_LIMIT) -> None:
        self._database = database
        self._page_size = page_size

    async def load_history(
        self, host_id: str, *, scope: NetworkScope, since: datetime, received_until: datetime
    ) -> list[AnyCanonicalEvent]:
        """Every matching stored event of the host in ``scope``, oldest first.

        For an entity (``ip:<address>``, Step 2.19) of a network, the events with that
        address as source or destination: the caller orients and projects them. A row
        whose payload no longer parses is skipped and logged: it cannot be an event of the
        current schema, so it cannot contribute to any feature.
        """
        events: list[AnyCanonicalEvent] = []
        after: EventCursor | None = None
        address = entity_address(host_id)
        async with self._database.session() as session:
            repository = SecurityEventRepository(session)
            while True:
                if address is not None and scope.network_id is not None:
                    page = await repository.find_address_history(
                        str(address),
                        network_id=scope.network_id,
                        since=since,
                        received_until=received_until,
                        limit=self._page_size,
                        after=after,
                    )
                else:
                    page = await repository.find_host_history(
                        host_id,
                        since=since,
                        received_until=received_until,
                        limit=self._page_size,
                        after=after,
                        scope=scope,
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

    async def record_gaps(self, gaps: Sequence[StateGap]) -> None:
        """See :meth:`FeatureStateGapRepository.record`."""
        async with self._database.transaction() as session:
            await FeatureStateGapRepository(session).record(gaps)
