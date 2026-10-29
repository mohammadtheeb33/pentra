"""Compose the three public runtime contracts without training or per-event model reloads."""

import asyncio
import logging
import time
from collections.abc import Mapping, Sequence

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
from packages.fusion.history import ScoreHistorySource
from packages.fusion.levels import ScoreSample
from packages.fusion.novelty import NoveltyBaseline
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
        history: ScoreHistorySource | None = None,
        log_events: bool = True,
        novelty_baseline: NoveltyBaseline | None = None,
    ) -> None:
        self.policy = FusionPolicy.model_validate(policy.model_dump())
        if (self.policy.novelty is None) != (novelty_baseline is None) or (
            novelty_baseline is not None
            and self.policy.novelty is not None
            and novelty_baseline.sha256 != self.policy.novelty.baseline_sha256
        ):
            raise ValueError("a novelty policy needs exactly the baseline it pins")
        self._novelty_baseline = novelty_baseline
        if set(detectors) != set(DETECTORS):
            raise ValueError("fusion requires an explicit runtime slot for each detector")
        if self.policy.levels is not None and history is None:
            raise ValueError("a levelled fusion policy needs the host score history source")
        self._detectors = dict(detectors)
        self._history = history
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

        Statistical warm-up is an expected abstention. An unreachable baseline or score
        history (``BaselineUnavailableError``, ``ScoreHistoryUnavailableError``) is a
        transient outage: it propagates so the caller retries before any result exists,
        never becoming a degraded result or base thresholds.

        The three detectors and the score-history read run concurrently (inference in
        threads, history reads on their own connections); every one completes before an
        error is raised, in detector order, so failures are classified as when they ran
        one after another.
        """
        vector = validate_record(record)
        started = time.perf_counter()
        forest, autoencoder, statistical, history = await asyncio.gather(
            self._component("isolation_forest", vector),
            self._component("autoencoder", vector),
            self._component("statistical", vector),
            self._score_history(vector),
            return_exceptions=True,
        )
        outcomes = {
            "isolation_forest": forest,
            "autoencoder": autoencoder,
            "statistical": statistical,
        }
        for outcome in (*outcomes.values(), history):
            if isinstance(outcome, BaseException):
                raise outcome
        signals: dict[DetectorName, Contribution] = {}
        for name in DETECTORS:
            outcome = outcomes[name]
            if isinstance(outcome, BaseException):  # pragma: no cover - raised above
                raise outcome
            signal, reason = outcome
            if signal is not None:
                signals[name] = signal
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
        if isinstance(history, BaseException):  # pragma: no cover - raised above
            raise history
        final = fuse(
            vector,
            signals,
            self.policy,
            score_history=history,
            novelty_baseline=self._novelty_baseline,
        )
        self._metrics.latency.observe(time.perf_counter() - started)
        self._metrics.scores.observe(final.final_anomaly_score)
        if final.novelty is not None:
            self._metrics.novelty_scores.observe(final.novelty.score)
            self._metrics.novelty_signals.labels(
                "fired" if final.novelty.score > 0 else "quiet"
            ).inc()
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
                    "detection_level": final.detection_level,
                    "threshold_context": (
                        None if final.level_evidence is None else final.level_evidence.context
                    ),
                    "degraded": final.degraded,
                    "missing_detectors": list(final.missing_detectors),
                },
            )
        return final

    async def _component(
        self, name: DetectorName, vector: EventFeatureVector
    ) -> tuple[Contribution | None, MissingReason | None]:
        """One detector's validated contribution, or why it is missing (explicit failures)."""
        detector = self._detectors[name]
        if detector is None:
            return None, "not_loaded"
        before = time.perf_counter()
        try:
            result = await detector.detect_async(vector)
            if not isinstance(result, InferenceResult | AEInferenceResult | StatisticalResult):
                raise InvalidDetectorResultError("unexpected detector output contract")
            signal = contribution(name, result, vector, expected_version=detector.model_version)
        except BaselineUnavailableError:
            self._metrics.failures.labels(name, "history_retry").inc()
            raise
        except (DeviceError, InvalidScoreError):
            return None, "inference_failed"
        except (InvalidFeatureError, InvalidDetectorResultError):
            self._metrics.failures.labels(name, "invalid_result").inc()
            raise InvalidDetectorResultError(
                "detector rejected validated input or returned invalid output"
            ) from None
        finally:
            self._metrics.model_latency.labels(name).observe(time.perf_counter() - before)
        return signal, signal.missing_reason

    async def _score_history(self, vector: EventFeatureVector) -> Sequence[ScoreSample]:
        """The host's causal earlier final scores, read only under a levelled policy."""
        if self.policy.levels is None or self._history is None:
            return ()
        before = time.perf_counter()
        try:
            return await self._history.load(
                vector, fusion_version=self.policy.version, policy=self.policy.levels
            )
        finally:
            self._metrics.stages.labels("score_history").observe(time.perf_counter() - before)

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
