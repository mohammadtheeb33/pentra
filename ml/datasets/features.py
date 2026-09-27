"""Bounded snapshot reads of existing feature vectors; never recompute from raw events."""

from datetime import datetime
from typing import Protocol

from sqlalchemy import text

from packages.database import Database
from packages.database.repositories.feature_vectors import FeatureCursor, FeatureVectorRepository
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
    """

    def __init__(
        self, database: Database, *, max_vectors: int = 100_000, page_size: int = 1000
    ) -> None:
        if max_vectors < 1 or not 1 <= page_size <= 1000:
            raise ValueError("invalid dataset limits")
        self._database = database
        self._max_vectors = max_vectors
        self._page_size = page_size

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
                )
                records.extend(page)
                if len(records) > self._max_vectors:
                    raise ValueError("dataset exceeds max_vectors; narrow the time range")
                if len(page) < self._page_size:
                    return records
                after = FeatureCursor(page[-1].window_end, page[-1].id)
