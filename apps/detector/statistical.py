"""Async statistical runtime: authoritative history, pure scoring and bounded observability."""

import asyncio
import logging
import time
from datetime import UTC, datetime

from apps.detector.metrics import DetectorMetrics
from packages.config import StatisticalSettings
from packages.detection.preprocessing import validate_record
from packages.features import EventFeatureVector
from packages.statistical.baseline import StatisticalDetector
from packages.statistical.errors import BaselineUnavailableError
from packages.statistical.history import BaselineSource
from packages.statistical.result import STATISTICAL_VERSION, StatisticalResult

logger = logging.getLogger(__name__)


class StatisticalRuntime:
    """Independently callable statistical inference, with no mutable cross-host baseline."""

    def __init__(
        self,
        source: BaselineSource,
        settings: StatisticalSettings,
        *,
        metrics: DetectorMetrics | None = None,
        log_events: bool = True,
    ) -> None:
        self._source = source
        self._detector = StatisticalDetector(settings)
        self._metrics = metrics
        self._log_events = log_events
        self._history_available = True

    @property
    def model_version(self) -> str:
        """Deterministic algorithm revision; this detector has no fitted model artifact."""
        return STATISTICAL_VERSION

    async def healthy(self) -> bool:
        """Statistical readiness additionally requires authoritative history availability."""
        return self._history_available and await self._source.healthy()

    async def detect_async(self, record: EventFeatureVector) -> StatisticalResult:
        """Use existing feature records, loading history before off-loop statistical work."""
        started = time.perf_counter()
        try:
            current = validate_record(record)
            settings = self._detector.settings
            try:
                history = await self._source.load(
                    current,
                    history_seconds=settings.statistical_history_seconds,
                    max_samples=settings.statistical_max_samples,
                )
            except BaselineUnavailableError:
                self._history_available = False
                raise
            self._history_available = True
            evaluation = await asyncio.to_thread(self._detector.score, current.to_vector(), history)
            result = StatisticalResult(
                **evaluation.model_dump(),
                feature_vector_id=current.id,
                event_id=current.event_id,
                host_id=current.host_id,
                feature_schema_version=current.feature_schema_version,
                observation_time=current.window_end,
                known_at=current.known_at,
                inference_timestamp=datetime.now(UTC),
            )
        except Exception:
            if self._metrics is not None:
                self._metrics.inferences.labels("failed").inc()
            raise
        elapsed = time.perf_counter() - started
        if self._metrics is not None:
            self._metrics.inferences.labels(
                "insufficient_history" if result.insufficient_history else "scored"
            ).inc()
            self._metrics.latency.observe(elapsed)
            self._metrics.scores.observe(result.statistical_anomaly_score)
            self._metrics.history_size.observe(result.history_size)
        if self._log_events:
            logger.info(
                "statistical feature vector scored",
                extra={
                    "action": "detector_statistical_scored",
                    "detector": "statistical",
                    "feature_vector_id": str(result.feature_vector_id),
                    "event_id": str(result.event_id),
                    "host_id": result.host_id,
                    "score": result.statistical_anomaly_score,
                    "history_size": result.history_size,
                    "insufficient_history": result.insufficient_history,
                    "latency_ms": round(elapsed * 1000, 3),
                },
            )
        return result
