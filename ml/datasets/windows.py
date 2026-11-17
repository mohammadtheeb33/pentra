"""Bounded snapshot reads of stored entity windows (feature set 5.0) for training (2.21-a).

A window is stored in ``feature_vectors`` with its anchor as ``event_id`` and
``window_trigger`` set (``packages/database/repositories/feature_vectors.py``). Two fields
of the published vector are not stored: ``known_at`` is by definition the tick plus the
generator's allowed lateness (``FEATURE_GENERATOR_ALLOWED_LATENESS_SECONDS``), and
``profile_day`` (provenance only, never a model input) is read back as ``None``.
"""

from collections.abc import Sequence
from datetime import datetime, timedelta
from typing import Protocol
from uuid import UUID

from sqlalchemy import select, text, tuple_

from packages.database import Database
from packages.database.models import FeatureVectorRecord
from packages.features.window_record import EntityWindowVector
from packages.features.windows import FEATURE_SET_V5


class WindowSource(Protocol):
    """Offline source of a network's entity windows."""

    async def load(
        self, *, since: datetime, until: datetime, feature_schema_version: str
    ) -> list[EntityWindowVector]:
        """Load a bounded, consistent snapshot of [since, until)."""
        ...


def window_of(row: FeatureVectorRecord, lateness: timedelta) -> EntityWindowVector:
    """The window vector of a stored row (validated like a published one).

    Raises:
        ValueError: The row is not a valid stored window.
    """
    if row.window_trigger is None:
        raise ValueError("not a window vector row")
    return EntityWindowVector.model_validate(
        {
            "id": row.id,
            "network_id": row.network_id,
            "host_id": row.host_id,
            "anchor_event_id": row.event_id,
            "window_start": row.window_start,
            "window_end": row.window_end,
            "known_at": row.window_end + lateness,
            "trigger": row.window_trigger,
            "profile_day": None,
            "feature_schema_version": row.feature_schema_version,
            "features": dict(row.features),
        }
    )


class DatabaseWindowSource:
    """A network's complete tick windows, paginated in one read-only REPEATABLE READ snapshot.

    Exceeding ``max_vectors`` fails rather than returning a silently truncated dataset.
    """

    def __init__(
        self,
        database: Database,
        *,
        network_id: UUID,
        lateness_seconds: float,
        max_vectors: int = 500_000,
        page_size: int = 1000,
    ) -> None:
        if max_vectors < 1 or not 1 <= page_size <= 5000 or lateness_seconds < 0:
            raise ValueError("invalid dataset limits")
        self._database = database
        self._network_id = network_id
        self._lateness = timedelta(seconds=lateness_seconds)
        self._max_vectors = max_vectors
        self._page_size = page_size

    async def load(
        self, *, since: datetime, until: datetime, feature_schema_version: str = FEATURE_SET_V5
    ) -> list[EntityWindowVector]:
        """The network's complete ``tick`` windows ending in ``[since, until)``."""
        if feature_schema_version != FEATURE_SET_V5:
            raise ValueError("entity windows are feature set 5.0")
        vector = FeatureVectorRecord
        records: list[EntityWindowVector] = []
        after: tuple[datetime, UUID] | None = None
        async with self._database.session() as session:
            await session.execute(
                text("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
            )
            while True:
                statement = (
                    select(vector)
                    .where(
                        vector.network_id == self._network_id,
                        vector.feature_schema_version == FEATURE_SET_V5,
                        vector.window_trigger == "tick",
                        vector.state_complete.is_(True),
                        vector.window_end >= since,
                        vector.window_end < until,
                    )
                    .order_by(vector.window_end, vector.id)
                    .limit(self._page_size)
                )
                if after is not None:
                    statement = statement.where(tuple_(vector.window_end, vector.id) > after)
                page = (await session.scalars(statement)).all()
                records.extend(window_of(row, self._lateness) for row in page)
                if len(records) > self._max_vectors:
                    raise ValueError("dataset exceeds max_vectors; narrow the time range")
                if len(page) < self._page_size:
                    return records
                after = (page[-1].window_end, page[-1].id)


class MemoryWindowSource:
    """Windows already selected in memory (a role's clean set in the training job)."""

    def __init__(self, vectors: Sequence[EntityWindowVector]) -> None:
        self._vectors = tuple(sorted(vectors, key=lambda vector: (vector.window_end, vector.id)))

    async def load(
        self, *, since: datetime, until: datetime, feature_schema_version: str = FEATURE_SET_V5
    ) -> list[EntityWindowVector]:
        """The held windows of ``[since, until)``."""
        return [
            vector
            for vector in self._vectors
            if since <= vector.window_end < until
            and vector.feature_schema_version == feature_schema_version
        ]
