"""Cached registry-backed Autoencoder runtime implementing the existing detector interface."""

import asyncio
import logging
import time
from datetime import UTC, datetime
from typing import Self

from prometheus_client import Histogram

from apps.detector.metrics import DetectorMetrics
from packages.autoencoder.artifacts import deserialize_model
from packages.autoencoder.model import AutoencoderModel
from packages.autoencoder.result import AEInferenceResult
from packages.detection.preprocessing import model_input, validate_any
from packages.features.window_record import AnyFeatureVector
from packages.model_registry.domain import ModelVersion
from packages.model_registry.service import ModelRegistry, ResolvedArtifact

logger = logging.getLogger(__name__)


class AutoencoderMetrics(DetectorMetrics):
    """Existing detector metrics plus raw reconstruction error with bounded buckets."""

    def __init__(self) -> None:
        super().__init__("autoencoder")
        self.reconstruction_error = Histogram(
            "adis_autoencoder_reconstruction_error",
            "Raw normalized-space reconstruction MSE.",
            buckets=(0, 1e-4, 1e-3, 0.01, 0.1, 0.5, 1, 2, 5, 10, 100, 1000),
            registry=self.registry,
        )


class AutoencoderRuntime:
    """Load an active artifact once, then perform only validation/preprocessing/inference."""

    def __init__(
        self,
        model: AutoencoderModel,
        *,
        metrics: AutoencoderMetrics | None = None,
        registry_entry: ModelVersion | None = None,
        log_events: bool = True,
    ) -> None:
        self._model = model
        self._metrics = metrics
        self._entry = registry_entry
        self._log_events = log_events

    @property
    def model_version(self) -> str:
        """Exact cached version, applied on worker start/restart."""
        return self._model.metadata.model_version

    @classmethod
    async def load_active(
        cls,
        registry: ModelRegistry,
        *,
        model_name: str,
        expected_version: str | None = None,
        device: str = "cpu",
        batch_size: int = 256,
        metrics: AutoencoderMetrics | None = None,
        log_events: bool = True,
    ) -> Self:
        """Resolve the active AE family, verify Storage checksum/compatibility and cache it."""
        resolved = await registry.resolve_active_artifact(
            "autoencoder", model_name=model_name, expected_version=expected_version
        )
        return await cls.load_resolved(
            resolved, device=device, batch_size=batch_size, metrics=metrics, log_events=log_events
        )

    @classmethod
    async def load_resolved(
        cls,
        resolved: ResolvedArtifact,
        *,
        device: str = "cpu",
        batch_size: int = 256,
        metrics: AutoencoderMetrics | None = None,
        log_events: bool = True,
    ) -> Self:
        """Cache the model of an artifact the registry already verified (a bundle member)."""
        model = await asyncio.to_thread(
            deserialize_model,
            resolved.data,
            expected_version=resolved.entry.version,
            device=device,
            batch_size=batch_size,
        )
        logger.info(
            "autoencoder registry model loaded",
            extra={
                "action": "autoencoder_registry_model_loaded",
                "model_type": "autoencoder",
                "model_name": resolved.entry.model_name,
                "model_version": resolved.entry.version,
                "registry_version_id": str(resolved.entry.id),
                "device": device,
            },
        )
        return cls(model, metrics=metrics, registry_entry=resolved.entry, log_events=log_events)

    def detect(self, record: AnyFeatureVector) -> AEInferenceResult:
        """Validate canonical input, score with cached state and record value-free telemetry.

        An entity window (feature set 5.0) needs a model trained on windows.
        """
        started = time.perf_counter()
        try:
            current = validate_any(record)
            score = self._model.score(model_input(current))
            result = AEInferenceResult(
                feature_vector_id=current.id,
                event_id=current.event_id,
                host_id=current.host_id,
                model_name=self._model.metadata.model_name,
                model_version=self.model_version,
                registry_version_id=self._entry.id if self._entry else None,
                feature_schema_version=current.feature_schema_version,
                reconstruction_error=score.reconstruction_error,
                reconstruction_threshold=self._model.metadata.calibration.threshold,
                autoencoder_anomaly_score=score.anomaly_score,
                inference_timestamp=datetime.now(UTC),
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
            self._metrics.reconstruction_error.observe(result.reconstruction_error)
        if self._log_events:
            logger.info(
                "autoencoder feature vector scored",
                extra={
                    "action": "detector_autoencoder_scored",
                    "model_type": "autoencoder",
                    "model_name": result.model_name,
                    "model_version": result.model_version,
                    "feature_vector_id": str(result.feature_vector_id),
                    "event_id": str(result.event_id),
                    "host_id": result.host_id,
                    "inference_latency_ms": round(elapsed * 1000, 3),
                    "reconstruction_error": result.reconstruction_error,
                    "anomaly_score": result.anomaly_score,
                },
            )
        return result

    async def detect_async(self, record: AnyFeatureVector) -> AEInferenceResult:
        """Keep CPU/device execution off the Kafka event loop."""
        return await asyncio.to_thread(self.detect, record)

    async def healthy(self) -> bool:
        """Loaded inference has no per-event database or Storage dependency."""
        return True
