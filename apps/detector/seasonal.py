"""Async runtime of ``entity-seasonal-v1``: reference from PostgreSQL, scoring off the loop."""

import asyncio
import logging
import time
from datetime import UTC, datetime
from typing import Protocol

from pydantic import ValidationError
from sqlalchemy.exc import SQLAlchemyError

from apps.detector.metrics import DetectorMetrics
from packages.config import SeasonalSettings
from packages.database import Database
from packages.database.repositories.seasonal_history import SeasonalHistoryRepository
from packages.features.window_record import EntityWindowVector
from packages.statistical.errors import BaselineIntegrityError, BaselineUnavailableError
from packages.statistical.result import SEASONAL_VERSION, StatisticalResult
from packages.statistical.seasonal import (
    SeasonalSample,
    policy_of,
    reference_slots,
    score,
)

logger = logging.getLogger(__name__)


class SeasonalSource(Protocol):
    """Replaceable source of an entity's earlier complete windows."""

    async def samples(
        self,
        vector: EntityWindowVector,
        slots: tuple[tuple[datetime, datetime], ...],
        *,
        per_slot: int,
    ) -> list[SeasonalSample]:
        """The newest ``per_slot`` complete windows of each ``(start, end]`` slot."""
        ...

    async def healthy(self) -> bool:
        """Whether the reference is reachable."""
        ...


class DatabaseSeasonalSource:
    """Read the reference from one read-only snapshot of ``feature_vectors``."""

    def __init__(self, database: Database) -> None:
        self._database = database

    async def samples(
        self,
        vector: EntityWindowVector,
        slots: tuple[tuple[datetime, datetime], ...],
        *,
        per_slot: int,
    ) -> list[SeasonalSample]:
        """Raises ``BaselineUnavailableError`` (retry) on a database outage."""
        try:
            async with self._database.read_only() as session:
                return await SeasonalHistoryRepository(session).samples(
                    vector, slots, per_slot=per_slot
                )
        except (SQLAlchemyError, OSError, TimeoutError):
            raise BaselineUnavailableError("seasonal reference is unavailable") from None

    async def healthy(self) -> bool:
        """Report database availability."""
        return (await self._database.health_check()).healthy


class SeasonalRuntime:
    """The statistical detector of entity windows; no fitted artifact, no shared state."""

    def __init__(
        self,
        source: SeasonalSource,
        settings: SeasonalSettings,
        *,
        metrics: DetectorMetrics | None = None,
    ) -> None:
        self._source = source
        self.policy = policy_of(settings)
        self._metrics = metrics

    @property
    def model_version(self) -> str:
        """The algorithm revision."""
        return SEASONAL_VERSION

    async def healthy(self) -> bool:
        """Whether the reference is reachable."""
        return await self._source.healthy()

    async def detect_async(self, vector: EntityWindowVector) -> StatisticalResult:
        """Score ``vector`` against its entity's seasonal reference.

        Raises:
            BaselineUnavailableError: The reference cannot be read (transient: retry).
            BaselineIntegrityError: The stored reference is inconsistent.
        """
        started = time.perf_counter()
        slots = reference_slots(vector.window_end, self.policy)
        per_slot = max(1, self.policy.max_samples // self.policy.weeks)
        samples = await self._source.samples(vector, slots, per_slot=per_slot)
        try:
            evaluation = await asyncio.to_thread(
                score, vector.window_end, vector.features, samples, self.policy
            )
            result = StatisticalResult(
                **evaluation.model_dump(),
                feature_vector_id=vector.id,
                event_id=vector.event_id,
                host_id=vector.host_id,
                feature_schema_version=vector.feature_schema_version,
                observation_time=vector.window_end,
                known_at=vector.known_at,
                inference_timestamp=datetime.now(UTC),
            )
        except (ValueError, ValidationError):
            raise BaselineIntegrityError("seasonal reference is inconsistent") from None
        if self._metrics is not None:
            self._metrics.inferences.labels(
                "insufficient_history" if result.insufficient_history else "scored"
            ).inc()
            self._metrics.latency.observe(time.perf_counter() - started)
        return result
