"""Bounded snapshot reads of existing feature vectors; never recompute from raw events."""

from collections.abc import Sequence
from datetime import datetime
from typing import Protocol

from sqlalchemy import text

from packages.database import Database
from packages.database.repositories.feature_vectors import FeatureCursor, FeatureVectorRepository
from packages.database.repositories.network_scope import NetworkScope
from packages.features import EventFeatureVector


class FeatureSource(Protocol):
    """Offline source of the same per-event vectors consumed by the detector."""

    async def load(
        self, *, since: datetime, until: datetime, feature_schema_version: str
    ) -> list[EventFeatureVector]:
        """Load a bounded, consistent snapshot of [since, until)."""
        ...


class DatabaseFeatureSource:
    """Paginate the existing repository in a read-only REPEATABLE READ transaction.

    New arrivals and retention cannot shift the snapshot between pages. A memory bound
    is explicit; exceeding it fails rather than returning a silently truncated dataset.
    ``network`` and ``complete_only`` are passed to every page read
    (:meth:`FeatureVectorRepository.find_vectors`).
    """

    def __init__(
        self,
        database: Database,
        *,
        max_vectors: int = 100_000,
        page_size: int = 1000,
        network: NetworkScope | None = None,
        complete_only: bool = False,
    ) -> None:
        if max_vectors < 1 or not 1 <= page_size <= 1000:
            raise ValueError("invalid dataset limits")
        self._database = database
        self._max_vectors = max_vectors
        self._page_size = page_size
        self._network = network
        self._complete_only = complete_only

    async def load(
        self, *, since: datetime, until: datetime, feature_schema_version: str
    ) -> list[EventFeatureVector]:
        """Load only feature values and provenance; a missing source event is an error."""
        records: list[EventFeatureVector] = []
        after: FeatureCursor | None = None
        async with self._database.session() as session:
            await session.execute(
                text("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
            )
            repository = FeatureVectorRepository(session)
            while True:
                page = await repository.find_vectors(
                    since=since,
                    until=until,
                    feature_schema_version=feature_schema_version,
                    after=after,
                    limit=self._page_size,
                    network=self._network,
                    complete_only=self._complete_only,
                )
                records.extend(page)
                if len(records) > self._max_vectors:
                    raise ValueError("dataset exceeds max_vectors; narrow the time range")
                if len(page) < self._page_size:
                    return records
                after = FeatureCursor(page[-1].window_end, page[-1].id)


class MemoryFeatureSource:
    """Vectors already selected in memory (the clean set of a network training job)."""

    def __init__(self, vectors: Sequence[EventFeatureVector]) -> None:
        self._vectors = tuple(sorted(vectors, key=lambda vector: (vector.window_end, vector.id)))

    async def load(
        self, *, since: datetime, until: datetime, feature_schema_version: str
    ) -> list[EventFeatureVector]:
        """The held vectors of ``[since, until)`` and ``feature_schema_version``."""
        return [
            vector
            for vector in self._vectors
            if since <= vector.window_end < until
            and vector.feature_schema_version == feature_schema_version
        ]
