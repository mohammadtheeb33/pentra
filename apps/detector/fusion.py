"""Compose the three public runtime contracts without training or per-event model reloads."""

import asyncio
import dataclasses
import logging
import time
from collections.abc import Mapping, Sequence
from uuid import UUID

from apps.detector.fusion_context import CachedContextSource
from apps.detector.fusion_metrics import FusionMetrics
from apps.detector.interfaces import DetectorRuntime, ModelRuntime
from apps.detector.network_detectors import NetworkDetectorProvider
from apps.detector.seasonal import SeasonalRuntime
from packages.autoencoder.errors import DeviceError
from packages.autoencoder.result import AEInferenceResult
from packages.detection.errors import InvalidFeatureError, InvalidScoreError
from packages.detection.preprocessing import validate_record
from packages.detection.result import InferenceResult
from packages.features import EventFeatureVector
from packages.features.window_record import AnyFeatureVector, EntityWindowVector
from packages.fusion.context import suppressed_classes
from packages.fusion.contracts import (
    EXPECTED_ABSTENTIONS,
    Contribution,
    FusionResult,
    MissingReason,
    contribution,
)
from packages.fusion.corroboration import Window
from packages.fusion.engine import fuse, fuse_network
from packages.fusion.errors import DetectorUnavailableError, InvalidDetectorResultError
from packages.fusion.history import (
    CorroborationHistorySource,
    ScoreHistorySource,
    WindowCorroboration,
    WindowScoreHistory,
)
from packages.fusion.levels import ScoreSample
from packages.fusion.network import DecisionContext
from packages.fusion.novelty import NoveltyBaseline
from packages.fusion.policy import DETECTORS, DetectorName, FusionPolicy
from packages.fusion.storage import FusionStore, VectorScope
from packages.statistical.errors import BaselineUnavailableError
from packages.statistical.result import StatisticalResult

logger = logging.getLogger(__name__)


async def _nothing() -> None:
    """No contribution: an incomplete window's detectors abstain in the engine."""
    return None


@dataclasses.dataclass(frozen=True, slots=True)
class WindowSources:
    """What a runtime of entity windows reads (``FUSION_INPUT=windows``, Step 2.21)."""

    seasonal: SeasonalRuntime
    history: WindowScoreHistory
    corroboration: WindowCorroboration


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
        networks: NetworkDetectorProvider | None = None,
        corroboration: CorroborationHistorySource | None = None,
        windows: WindowSources | None = None,
        context: CachedContextSource | None = None,
    ) -> None:
        self.policy = FusionPolicy.model_validate(policy.model_dump())
        self._windows = windows
        self._context = context
        if windows is not None and self.policy.corroboration is None:
            raise ValueError("entity windows are decided by weighted-mean-v7 only")
        if (self.policy.novelty is None) != (novelty_baseline is None) or (
            novelty_baseline is not None
            and self.policy.novelty is not None
            and novelty_baseline.sha256 != self.policy.novelty.baseline_sha256
        ):
            raise ValueError("a novelty policy needs exactly the baseline it pins")
        self._novelty_baseline = novelty_baseline
        if set(detectors) != set(DETECTORS):
            raise ValueError("fusion requires an explicit runtime slot for each detector")
        if self.policy.levels is not None and history is None and windows is None:
            raise ValueError("a levelled fusion policy needs the host score history source")
        self._detectors = dict(detectors)
        self._history = history
        self._store = store
        self._metrics = metrics
        self._log_events = log_events
        self._networks = networks
        if self.policy.corroboration is not None and corroboration is None and windows is None:
            raise ValueError("weighted-mean-v7 needs the corroboration history source")
        self._corroboration = corroboration
        if self.policy.network is not None:
            if windows is not None:
                # Entity windows: the seasonal detector is their statistics; the models
                # are a network's feature set 5.0 bundle (2.21-a), when ``networks`` is set.
                return
            # weighted-mean-v6: every network decides with its own bundle; the lab has none
            # (it learns), so no lab model is required here.
            if networks is None or detectors["statistical"] is None:
                raise DetectorUnavailableError(
                    "weighted-mean-v6 needs the network detector provider and statistics"
                )
            return
        if policy.mode == "strict" and any(detector is None for detector in detectors.values()):
            raise DetectorUnavailableError("strict fusion requires every detector at startup")
        if not any(detectors[name] is not None and policy.weights[name] > 0 for name in DETECTORS):
            raise DetectorUnavailableError("no positively weighted detector is available")

    @property
    def model_version(self) -> str:
        """The immutable fusion behavior identifier exposed by worker readiness."""
        return self.policy.version

    @property
    def decides_windows(self) -> bool:
        """Whether this runtime decides entity windows (``FUSION_INPUT=windows``)."""
        return self._windows is not None

    async def detect_async(
        self, record: AnyFeatureVector, *, scope: VectorScope | None = None
    ) -> FusionResult:
        """Infer through public APIs; capture unavailable components explicitly.

        Statistical warm-up is an expected abstention. An unreachable baseline or score
        history (``BaselineUnavailableError``, ``ScoreHistoryUnavailableError``) is a
        transient outage: it propagates so the caller retries before any result exists,
        never becoming a degraded result or base thresholds.

        The three detectors and the score-history read run concurrently (inference in
        threads, history reads on their own connections); every one completes before an
        error is raised, in detector order, so failures are classified as when they ran
        one after another.

        Entity windows (feature set 5.0) take :meth:`_detect_window`; a runtime decides
        either windows or per-event vectors, never both.

        Raises:
            InvalidDetectorResultError: A vector of the kind this runtime does not decide.
        """
        if isinstance(record, EntityWindowVector):
            if not self.decides_windows:
                raise InvalidDetectorResultError("this fusion runtime decides per-event vectors")
            return await self._detect_window(record, scope or VectorScope(network_id=None))
        if self.decides_windows:
            raise InvalidDetectorResultError("this fusion runtime decides entity windows")
        vector = validate_record(record)
        started = time.perf_counter()
        if self.policy.network is not None:
            return await self._detect_network(vector, scope or VectorScope(network_id=None))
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

    async def _detect_network(self, vector: EventFeatureVector, scope: VectorScope) -> FusionResult:
        """``weighted-mean-v6``: one immutable snapshot of the network's bundle per vector."""
        started = time.perf_counter()
        networks = self._networks
        if networks is None:  # pragma: no cover - refused at construction
            raise DetectorUnavailableError("weighted-mean-v6 needs the network detector provider")
        snapshot = None if scope.network_id is None else await networks.snapshot(scope.network_id)
        if snapshot is not None and snapshot.decides_windows:
            snapshot = None  # a feature set 5.0 bundle decides entity windows only
        run_models = snapshot is not None and snapshot.mode != "learning" and scope.state_complete
        known = (
            snapshot.known.view(vector)
            if run_models and snapshot is not None and snapshot.known is not None
            else None
        )
        context = DecisionContext(
            network_id=scope.network_id,
            requested_mode="learning" if snapshot is None else snapshot.mode,  # type: ignore[arg-type]
            bundle_id=None if snapshot is None else snapshot.bundle_id,
            calibration_id=None if snapshot is None else snapshot.calibration_id,
            operating_point=None if snapshot is None else snapshot.operating_point,
            critical_verified=snapshot is not None and snapshot.critical_verified,
            state_complete=scope.state_complete,
            ingest=scope.ingest,
            novelty_baseline=None if snapshot is None else snapshot.novelty_baseline,
            known=known,
        )
        absent = Contribution(
            score=None, missing_reason="not_loaded", model=None, result_id=None, result=None
        )
        models = {} if snapshot is None or not run_models else snapshot.detectors
        forest, autoencoder, statistical, history, previous = await asyncio.gather(
            self._component("isolation_forest", vector, models.get("isolation_forest")),
            self._component("autoencoder", vector, models.get("autoencoder")),
            self._component("statistical", vector),
            self._score_history(vector),
            self._previous_windows(vector),
            return_exceptions=True,
        )
        signals: dict[DetectorName, Contribution] = {}
        for name, outcome in zip(DETECTORS, (forest, autoencoder, statistical), strict=True):
            if isinstance(outcome, BaseException):
                raise outcome
            signal, reason = outcome
            if signal is not None:
                signals[name] = signal
            elif reason is not None:
                signals[name] = Contribution(
                    score=None, missing_reason=reason, model=None, result_id=None, result=None
                )
            else:
                signals[name] = absent
        if isinstance(history, BaseException):
            raise history
        if isinstance(previous, BaseException):
            raise previous
        if previous:
            context = dataclasses.replace(context, previous=tuple(previous))
        suppressed = await self._suppressed(vector, scope.network_id)
        if suppressed:
            context = dataclasses.replace(context, suppressed=suppressed)
        final = fuse_network(vector, signals, self.policy, context=context, score_history=history)
        self._count_suppressed(final)
        self._metrics.latency.observe(time.perf_counter() - started)
        self._metrics.scores.observe(final.final_anomaly_score)
        if final.degraded:
            self._metrics.degraded.inc()
        return final

    async def _detect_window(self, record: EntityWindowVector, scope: VectorScope) -> FusionResult:
        """One entity window under ``weighted-mean-v7`` (Step 2.21).

        Statistics are the seasonal detector's; danger rules are those of set 5.0, then
        corroboration, accumulated risk and context entries. The models are the network's
        feature set 5.0 bundle (Step 2.21-a): outside ``learning``, the Isolation Forest
        and Autoencoder of the window's role (or the network's, for an address without a
        trained role) score it, at the bundle's calibrated operating point (Step 2.23;
        uncalibrated, ``enforcing`` decides as shadow). Without such a bundle the network
        is ``learning`` for windows and the models abstain. A bundle trained for other
        ranges or roles never enforces (``SCOPE_DEFINITION_CHANGED``). An incomplete window (overflow) keeps
        only its danger evidence, as an incomplete per-event vector does.
        """
        started = time.perf_counter()
        try:
            vector = EntityWindowVector.model_validate(record.model_dump())
        except ValueError:
            raise InvalidDetectorResultError("invalid entity window") from None
        if scope.network_id != vector.network_id:
            raise InvalidDetectorResultError("the stored window belongs to another network")
        sources = self._windows
        if sources is None:  # pragma: no cover - detect_async routes windows here only then
            raise DetectorUnavailableError("this fusion runtime decides per-event vectors")
        complete = vector.complete and scope.state_complete
        absent = Contribution(
            score=None, missing_reason="not_loaded", model=None, result_id=None, result=None
        )
        snapshot = None
        if self._networks is not None and scope.network_id is not None:
            current = await self._networks.snapshot(scope.network_id)
            if current is not None and current.decides_windows:
                snapshot = current
        models: Mapping[str, ModelRuntime] = {}
        if (
            snapshot is not None
            and snapshot.windows is not None
            and snapshot.mode != "learning"
            and complete
        ):
            _role, models = snapshot.windows.for_entity(vector.host_id)
        statistical, history, previous, forest, autoencoder = await asyncio.gather(
            self._seasonal_component(sources.seasonal, vector) if complete else _nothing(),
            self._window_history(sources, vector),
            self._window_previous(sources, vector),
            self._window_model("isolation_forest", models.get("isolation_forest"), vector),
            self._window_model("autoencoder", models.get("autoencoder"), vector),
            return_exceptions=True,
        )
        if isinstance(statistical, BaseException):
            raise statistical
        if isinstance(history, BaseException):
            raise history
        if isinstance(previous, BaseException):
            raise previous
        signals: dict[DetectorName, Contribution] = {"statistical": statistical or absent}
        pairs: tuple[
            tuple[DetectorName, tuple[Contribution | None, MissingReason | None] | BaseException],
            ...,
        ] = (
            ("isolation_forest", forest),
            ("autoencoder", autoencoder),
        )
        for name, outcome in pairs:
            if isinstance(outcome, BaseException):
                raise outcome
            signal, reason = outcome
            signals[name] = (
                signal
                if signal is not None
                else absent
                if reason is None
                else Contribution(
                    score=None, missing_reason=reason, model=None, result_id=None, result=None
                )
            )
        context = DecisionContext(
            network_id=scope.network_id,
            requested_mode="learning" if snapshot is None else snapshot.mode,  # type: ignore[arg-type]
            bundle_id=None if snapshot is None else snapshot.bundle_id,
            calibration_id=None if snapshot is None else snapshot.calibration_id,
            operating_point=None if snapshot is None else snapshot.operating_point,
            critical_verified=snapshot is not None and snapshot.critical_verified,
            scope_changed=snapshot is not None and snapshot.scope_changed,
            state_complete=complete,
            ingest=None if complete else dict(scope.ingest or {}),
            previous=tuple(previous),
            suppressed=await self._suppressed(vector, scope.network_id),
        )
        final = fuse_network(vector, signals, self.policy, context=context, score_history=history)
        self._count_suppressed(final)
        self._metrics.latency.observe(time.perf_counter() - started)
        self._metrics.scores.observe(final.final_anomaly_score)
        return final

    async def _window_model(
        self, name: DetectorName, runtime: ModelRuntime | None, vector: EntityWindowVector
    ) -> tuple[Contribution | None, MissingReason | None]:
        """A role (or network) model's contribution for an entity window (Step 2.21-a)."""
        if runtime is None:
            return None, None
        before = time.perf_counter()
        try:
            result = await runtime.detect_async(vector)
            if not isinstance(result, InferenceResult | AEInferenceResult):
                raise InvalidDetectorResultError("unexpected detector output contract")
            signal = contribution(name, result, vector, expected_version=runtime.model_version)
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

    def _count_suppressed(self, final: FusionResult) -> None:
        if final.corroboration is not None and final.corroboration.suppressed:
            self._metrics.context_suppressed.inc()

    async def _window_history(
        self, sources: WindowSources, vector: EntityWindowVector
    ) -> Sequence[ScoreSample]:
        levels = self.policy.levels
        if levels is None:  # pragma: no cover - v7 is levelled
            return ()
        before = time.perf_counter()
        try:
            return await sources.history.load(
                vector, fusion_version=self.policy.version, policy=levels
            )
        finally:
            self._metrics.stages.labels("score_history").observe(time.perf_counter() - before)

    async def _window_previous(
        self, sources: WindowSources, vector: EntityWindowVector
    ) -> Sequence[Window]:
        settings = self.policy.corroboration
        if settings is None:  # pragma: no cover - refused at construction
            return ()
        before = time.perf_counter()
        try:
            return await sources.corroboration.windows(
                vector, fusion_version=self.policy.version, limit=settings.history_limit
            )
        finally:
            self._metrics.stages.labels("corroboration_history").observe(
                time.perf_counter() - before
            )

    async def _seasonal_component(
        self, seasonal: SeasonalRuntime, vector: EntityWindowVector
    ) -> Contribution:
        """The seasonal detector's contribution (warm-up is an expected abstention)."""
        before = time.perf_counter()
        try:
            result = await seasonal.detect_async(vector)
            return contribution(
                "statistical", result, vector, expected_version=seasonal.model_version
            )
        except BaselineUnavailableError:
            self._metrics.failures.labels("statistical", "history_retry").inc()
            raise
        finally:
            self._metrics.model_latency.labels("statistical").observe(time.perf_counter() - before)

    async def _suppressed(
        self, vector: AnyFeatureVector, network_id: UUID | None
    ) -> dict[str, UUID] | None:
        """Classes muted for the vector's entity by the network's context entries (v7)."""
        if self._context is None or network_id is None or self.policy.corroboration is None:
            return None
        entries = await self._context.entries(network_id)
        muted = suppressed_classes(entries, vector.host_id, vector.window_end, vector.features)
        return muted or None

    async def _component(
        self,
        name: DetectorName,
        vector: EventFeatureVector,
        override: DetectorRuntime | None = None,
    ) -> tuple[Contribution | None, MissingReason | None]:
        """One detector's validated contribution, or why it is missing (explicit failures).

        ``override`` is a network bundle's runtime (``weighted-mean-v6``).
        """
        detector = override if override is not None else self._detectors[name]
        if self.policy.network is not None and name != "statistical" and override is None:
            detector = None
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

    async def _previous_windows(self, vector: EventFeatureVector) -> Sequence[Window]:
        """The entity's earlier windows, read only under a corroboration policy (``v7``)."""
        settings = self.policy.corroboration
        if settings is None or self._corroboration is None:
            return ()
        before = time.perf_counter()
        try:
            return await self._corroboration.windows(
                vector, fusion_version=self.policy.version, limit=settings.history_limit
            )
        finally:
            self._metrics.stages.labels("corroboration_history").observe(
                time.perf_counter() - before
            )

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
