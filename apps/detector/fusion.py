"""Compose the three public runtime contracts without training or per-event model reloads."""

import logging
import time
from collections.abc import Mapping

from apps.detector.fusion_metrics import FusionMetrics
from apps.detector.interfaces import DetectorRuntime
from packages.autoencoder.errors import DeviceError
from packages.autoencoder.result import AEInferenceResult
from packages.detection.errors import InvalidFeatureError, InvalidScoreError
from packages.detection.preprocessing import validate_record
from packages.detection.result import InferenceResult
from packages.features import EventFeatureVector
from packages.fusion.contracts import (
    EXPECTED_ABSTENTIONS,
    Contribution,
    FusionResult,
    MissingReason,
    contribution,
)
from packages.fusion.engine import fuse
from packages.fusion.errors import DetectorUnavailableError, InvalidDetectorResultError
from packages.fusion.policy import DETECTORS, DetectorName, FusionPolicy
from packages.fusion.storage import FusionStore
from packages.statistical.errors import BaselineUnavailableError
from packages.statistical.result import StatisticalResult

logger = logging.getLogger(__name__)


class FusionRuntime:
    """Independent authoritative fusion runtime over existing stable detector results."""

    def __init__(
        self,
        policy: FusionPolicy,
        detectors: Mapping[DetectorName, DetectorRuntime | None],
        *,
        store: FusionStore,
        metrics: FusionMetrics,
        log_events: bool = True,
    ) -> None:
        self.policy = FusionPolicy.model_validate(policy.model_dump())
        if set(detectors) != set(DETECTORS):
            raise ValueError("fusion requires an explicit runtime slot for each detector")
        self._detectors = dict(detectors)
        self._store = store
        self._metrics = metrics
        self._log_events = log_events
        if policy.mode == "strict" and any(detector is None for detector in detectors.values()):
            raise DetectorUnavailableError("strict fusion requires every detector at startup")
        if not any(detectors[name] is not None and policy.weights[name] > 0 for name in DETECTORS):
            raise DetectorUnavailableError("no positively weighted detector is available")

    @property
    def model_version(self) -> str:
        """The immutable fusion behavior identifier exposed by worker readiness."""
        return self.policy.version

    async def detect_async(self, record: EventFeatureVector) -> FusionResult:
        """Infer through public APIs; capture unavailable components explicitly.

        Statistical warm-up is an expected abstention. An unreachable baseline database
        (``BaselineUnavailableError``) is a transient outage: it propagates so the caller
        retries before any result exists, never becoming a degraded result.
        """
        vector = validate_record(record)
        started = time.perf_counter()
        signals: dict[DetectorName, Contribution] = {}
        for name in DETECTORS:
            detector = self._detectors[name]
            reason: MissingReason | None = "not_loaded" if detector is None else None
            if detector is not None:
                before = time.perf_counter()
                try:
                    result = await detector.detect_async(vector)
                    if not isinstance(
                        result, InferenceResult | AEInferenceResult | StatisticalResult
                    ):
                        raise InvalidDetectorResultError("unexpected detector output contract")
                    signals[name] = contribution(
                        name, result, vector, expected_version=detector.model_version
                    )
                    reason = signals[name].missing_reason
                except BaselineUnavailableError:
                    self._metrics.failures.labels(name, "history_retry").inc()
                    raise
                except (DeviceError, InvalidScoreError):
                    reason = "inference_failed"
                except (InvalidFeatureError, InvalidDetectorResultError):
                    self._metrics.failures.labels(name, "invalid_result").inc()
                    raise InvalidDetectorResultError(
                        "detector rejected validated input or returned invalid output"
                    ) from None
                finally:
                    self._metrics.model_latency.labels(name).observe(time.perf_counter() - before)
            if reason in EXPECTED_ABSTENTIONS:
                self._metrics.warmups.inc()
                logger.info(
                    "fusion detector abstained during warm-up",
                    extra={
                        "action": "fusion_detector_warmup",
                        "detector": name,
                        "reason": reason,
                        "feature_vector_id": str(vector.id),
                        "host_id": vector.host_id,
                    },
                )
            elif reason is not None:
                self._metrics.failures.labels(name, reason).inc()
                logger.warning(
                    "fusion detector unavailable",
                    extra={
                        "action": "fusion_detector_unavailable",
                        "detector": name,
                        "reason": reason,
                        "feature_vector_id": str(vector.id),
                        "host_id": vector.host_id,
                    },
                )
                if name not in signals:
                    signals[name] = Contribution(
                        score=None, missing_reason=reason, model=None, result_id=None, result=None
                    )
        final = fuse(vector, signals, self.policy)
        self._metrics.latency.observe(time.perf_counter() - started)
        self._metrics.scores.observe(final.final_anomaly_score)
        if final.degraded:
            self._metrics.degraded.inc()
        if self._log_events:
            logger.info(
                "feature anomaly fused",
                extra={
                    "action": "anomaly_fused",
                    "feature_vector_id": str(final.feature_vector_id),
                    "host_id": final.host_id,
                    "fusion_version": final.fusion_version,
                    "model_versions": {
                        name: value.model_dump(mode="json") if value else None
                        for name, value in final.model_versions.items()
                    },
                    "final_anomaly_score": final.final_anomaly_score,
                    "degraded": final.degraded,
                    "missing_detectors": list(final.missing_detectors),
                },
            )
        return final

    async def healthy(self) -> bool:
        """Database is mandatory; strict mode additionally needs every runtime dependency."""
        if not await self._store.healthy():
            return False
        healthy_weight = 0.0
        for name, detector in self._detectors.items():
            available = detector is not None and await detector.healthy()
            if not available and self.policy.mode == "strict":
                return False
            if available:
                healthy_weight += self.policy.weights[name]
        return healthy_weight > 0
