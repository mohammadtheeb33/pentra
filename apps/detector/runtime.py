"""Independently callable detector with a single explicitly owned model instance."""

import asyncio
import logging
import time
from datetime import UTC, datetime
from typing import Self

from apps.detector.metrics import DetectorMetrics
from packages.detection.artifacts import ArtifactStore, deserialize_model, load_model
from packages.detection.model import IsolationForestModel
from packages.detection.preprocessing import model_input, validate_any
from packages.detection.result import InferenceResult
from packages.features.window_record import AnyFeatureVector
from packages.model_registry.domain import ModelVersion
from packages.model_registry.service import ModelRegistry, ResolvedArtifact
from packages.observability import log_context

logger = logging.getLogger(__name__)


class RuntimeDetector:
    """Load once, validate schema, then reuse read-only inference state for every vector."""

    def __init__(
        self,
        model: IsolationForestModel,
        *,
        metrics: DetectorMetrics | None = None,
        log_events: bool = True,
        registry_entry: ModelVersion | None = None,
    ) -> None:
        self._model = model
        self._metrics = metrics
        self._log_events = log_events
        self._registry_entry = registry_entry

    @property
    def model_version(self) -> str:
        """The exact loaded version; never a mutable deployment alias."""
        return self._model.metadata.model_version

    @classmethod
    async def load_active(
        cls,
        registry: ModelRegistry,
        *,
        model_name: str,
        expected_version: str | None = None,
        metrics: DetectorMetrics | None = None,
        log_events: bool = True,
    ) -> Self:
        """Resolve the active registry entry, verify integrity and cache one fitted model."""
        resolved = await registry.resolve_active_artifact(
            "isolation_forest",
            model_name=model_name,
            expected_version=expected_version,
        )
        return await cls.load_resolved(resolved, metrics=metrics, log_events=log_events)

    @classmethod
    async def load_resolved(
        cls,
        resolved: ResolvedArtifact,
        *,
        metrics: DetectorMetrics | None = None,
        log_events: bool = True,
    ) -> Self:
        """Cache the model of an artifact the registry already verified (a bundle member)."""
        model = await asyncio.to_thread(
            deserialize_model,
            resolved.data,
            expected_version=resolved.entry.version,
        )
        logger.info(
            "detector registry model loaded",
            extra={
                "action": "detector_registry_model_loaded",
                "model_version": resolved.entry.version,
                "registry_model_name": resolved.entry.model_name,
                "registry_version_id": str(resolved.entry.id),
            },
        )
        return cls(model, metrics=metrics, log_events=log_events, registry_entry=resolved.entry)

    @classmethod
    async def load(
        cls,
        store: ArtifactStore,
        model_version: str,
        *,
        metrics: DetectorMetrics | None = None,
        log_events: bool = True,
    ) -> Self:
        """Load one specific artifact; missing/corrupt/incompatible models fail startup."""
        model = await load_model(store, model_version)
        logger.info(
            "detector model loaded",
            extra={
                "action": "detector_model_loaded",
                "model_name": model.metadata.model_name,
                "model_version": model_version,
            },
        )
        return cls(model, metrics=metrics, log_events=log_events)

    def detect(self, record: AnyFeatureVector) -> InferenceResult:
        """Return a normalized score from the streamed feature contract.

        An entity window (feature set 5.0) is scored by a model trained on windows; any
        other model refuses it (:class:`SchemaMismatchError`).
        """
        started = time.perf_counter()
        try:
            checked = validate_any(record)
            score = self._model.score(model_input(checked))
            result = InferenceResult(
                feature_vector_id=checked.id,
                event_id=checked.event_id,
                host_id=checked.host_id,
                model_version=self._model.metadata.model_version,
                feature_schema_version=checked.feature_schema_version,
                raw_score=score.raw_score,
                anomaly_score=score.anomaly_score,
                anomaly_threshold=self._model.metadata.anomaly_threshold,
                inference_timestamp=datetime.now(UTC),
                registry_version_id=self._registry_entry.id if self._registry_entry else None,
                registry_model_name=self._registry_entry.model_name
                if self._registry_entry
                else None,
            )
        except Exception:
            if self._metrics is not None:
                self._metrics.inferences.labels("failed").inc()
            raise
        elapsed = time.perf_counter() - started
        if self._metrics is not None:
            self._metrics.inferences.labels("scored").inc()
            self._metrics.latency.observe(elapsed)
            self._metrics.scores.observe(result.anomaly_score)
        if self._log_events:
            with log_context(event_id=checked.event_id, host_id=checked.host_id):
                logger.info(
                    "feature vector scored",
                    extra={
                        "action": "detector_vector_scored",
                        "feature_vector_id": str(checked.id),
                        "model_name": result.model_name,
                        "model_version": result.model_version,
                        "inference_latency_ms": round(elapsed * 1000, 3),
                        "latency_ms": round(elapsed * 1000, 3),
                    },
                )
        return result

    async def detect_async(self, record: AnyFeatureVector) -> InferenceResult:
        """Use the shared worker contract while preserving the synchronous public API."""
        return await asyncio.to_thread(self.detect, record)

    async def healthy(self) -> bool:
        """The verified cached forest requires no online database or artifact requests."""
        return True
