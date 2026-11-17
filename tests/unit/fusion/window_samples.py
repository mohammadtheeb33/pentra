"""Entity window vectors and window-runtime fakes for the Step 2.21 fusion tests."""

from collections.abc import Mapping, Sequence
from datetime import UTC, datetime, timedelta
from uuid import UUID, uuid4

from apps.detector.fusion import FusionRuntime, WindowSources
from apps.detector.fusion_context import CachedContextSource
from apps.detector.fusion_metrics import FusionMetrics
from apps.detector.interfaces import ModelRuntime
from apps.detector.network_detectors import NetworkDetectorSet, WindowModels
from apps.detector.seasonal import SeasonalRuntime
from packages.autoencoder.result import AEInferenceResult
from packages.config import Environment, FusionSettings, SeasonalSettings
from packages.detection.result import InferenceResult
from packages.features.observation import ObservationPoint
from packages.features.roles import RoleMap
from packages.features.window_record import AnyFeatureVector, EntityWindowVector
from packages.features.windows import FEATURE_CATALOG_V5
from packages.fusion.context import ContextEntry
from packages.fusion.contracts import FusionResult
from packages.fusion.corroboration import Window
from packages.fusion.levels import LevelPolicy, ScoreSample
from packages.fusion.policy import FusionPolicy
from packages.statistical.seasonal import SeasonalSample
from tests.unit.fusion.helpers import MemoryFusionStore

NETWORK = UUID("6a1f2c3d-4e5b-4a69-8c7d-0e1f2a3b4c5d")
ENTITY = "ip:10.20.0.5"
START = datetime(2026, 11, 16, 9, 0, tzinfo=UTC)
LATENESS = timedelta(seconds=5)


def window_features(**values: int | float) -> dict[str, int | float]:
    """A quiet, complete window: zeros, complete flags, the tick's calendar."""
    features: dict[str, int | float] = {
        spec.name: spec.type.value_type(0) for spec in FEATURE_CATALOG_V5
    }
    features["window_state_complete"] = 1
    features["profile_complete"] = 1
    features.update(values)
    return features


def window(
    minute: int = 0,
    shape: Mapping[str, int | float] | None = None,
    *,
    entity: str = ENTITY,
    network: UUID | None = NETWORK,
    start: datetime = START,
    **values: int | float,
) -> EntityWindowVector:
    """The entity's window at ``start + minute`` minutes: ``shape``, then ``values``."""
    as_of = start + timedelta(minutes=minute)
    features = window_features(hour_of_day=as_of.hour, day_of_week=as_of.weekday())
    features.update(shape or {})
    features.update(values)
    return EntityWindowVector.build(
        network_id=network,
        at=ObservationPoint(host_id=entity, as_of=as_of, known_at=as_of + LATENESS),
        anchor_event_id=uuid4(),
        features=features,
        profile_day=None,
    )


SCAN = {
    "out_flows_5m": 400,
    "out_peers_5m": 1,
    "out_ports_5m": 400,
    "out_failed_5m": 380,
    "out_max_ports_per_peer_5m": 400,
    "out_failed_ratio_5m": 0.95,
    "out_small_flows_5m": 390,
}
"""A vertical scan of one internal peer: 400 services in five minutes, mostly unanswered."""


def window_policy(**changes: object) -> FusionPolicy:
    """``weighted-mean-v7`` for entity windows with the default 5.0 danger rules."""
    settings = FusionSettings.model_validate(
        {
            "app_env": Environment.TEST,
            "fusion_algorithm": "weighted-mean-v7",
            "fusion_input": "windows",
            **changes,
        }
    )
    return FusionPolicy.from_settings(settings)


class MemorySeasonalSource:
    """Reference windows given by the test."""

    def __init__(self, samples: Sequence[SeasonalSample] = ()) -> None:
        self.reference = list(samples)
        self.calls = 0

    async def samples(
        self,
        vector: EntityWindowVector,
        slots: tuple[tuple[datetime, datetime], ...],
        *,
        per_slot: int,
    ) -> list[SeasonalSample]:
        self.calls += 1
        return [
            sample
            for sample in self.reference
            if any(start < sample.as_of <= end for start, end in slots)
            and sample.as_of < vector.window_end
        ]

    async def healthy(self) -> bool:
        return True


class MemoryWindowHistory:
    """Earlier results of the run, read back as score samples and corroboration windows."""

    def __init__(self) -> None:
        self.results: list[tuple[datetime, FusionResult]] = []

    def record(self, vector: AnyFeatureVector, result: FusionResult) -> None:
        self.results.append((vector.window_end, result))

    async def load(
        self, vector: AnyFeatureVector, *, fusion_version: str, policy: LevelPolicy
    ) -> list[ScoreSample]:
        return [
            ScoreSample(anomaly_id=result.id, observed_at=at, score=result.final_anomaly_score)
            for at, result in self.results
            if at < vector.window_end
            and result.host_id == vector.host_id
            and at >= vector.window_end - timedelta(hours=policy.host_hours)
        ][-policy.max_samples // 2 :]

    async def windows(
        self, vector: AnyFeatureVector, *, fusion_version: str, limit: int
    ) -> list[Window]:
        found = [
            result.corroboration.current.window(
                at, alerted=result.detection_level in ("medium", "high", "critical")
            )
            for at, result in self.results
            if result.corroboration is not None
            and result.host_id == vector.host_id
            and vector.window_end - timedelta(days=1) <= at < vector.window_end
        ]
        return found[-limit:]


class MemoryContext:
    """Context entries of one network given by the test."""

    def __init__(self, entries: Sequence[ContextEntry] = ()) -> None:
        self.entries_list = list(entries)

    async def entries(self, network_id: UUID) -> Sequence[ContextEntry]:
        return [entry for entry in self.entries_list if network_id == NETWORK]


def window_runtime(
    *,
    samples: Sequence[SeasonalSample] = (),
    entries: Sequence[ContextEntry] = (),
    history: MemoryWindowHistory | None = None,
    policy: FusionPolicy | None = None,
    networks: "FixedNetworks | None" = None,
) -> tuple[FusionRuntime, MemoryWindowHistory, MemorySeasonalSource]:
    """A window runtime over in-memory sources (context cached for an hour)."""
    history = history or MemoryWindowHistory()
    source = MemorySeasonalSource(samples)
    seasonal = SeasonalRuntime(
        source, SeasonalSettings.model_validate({"app_env": Environment.TEST})
    )
    runtime = FusionRuntime(
        policy or window_policy(),
        {"isolation_forest": None, "autoencoder": None, "statistical": None},
        store=MemoryFusionStore(),
        metrics=FusionMetrics(),
        log_events=False,
        networks=networks,  # type: ignore[arg-type]
        windows=WindowSources(seasonal=seasonal, history=history, corroboration=history),
        context=CachedContextSource(MemoryContext(entries), refresh_seconds=3600, cache_size=4),
    )
    return runtime, history, source


def entry(
    evidence_class: str = "scan_sweep",
    *,
    entity: str = ENTITY,
    scope: str = "internal_only",
    created: datetime = START - timedelta(days=1),
    days: int = 30,
    revoked: datetime | None = None,
) -> ContextEntry:
    """A context entry muting ``evidence_class`` of ``entity``."""
    return ContextEntry(
        id=uuid4(),
        entity=entity,
        evidence_class=evidence_class,  # type: ignore[arg-type]
        target_scope=scope,  # type: ignore[arg-type]
        created_at=created,
        expires_at=created + timedelta(days=days),
        revoked_at=revoked,
    )


def reference(
    at: datetime, weeks: int = 4, per_week: int = 20, **values: int | float
) -> list[SeasonalSample]:
    """Complete earlier windows around the same time of week, with ``values``."""
    found = []
    for week in range(1, weeks + 1):
        centre = at - timedelta(days=7 * week)
        for index in range(per_week):
            moment = centre - timedelta(minutes=30) + timedelta(minutes=3 * index)
            found.append(SeasonalSample(moment, window_features(**values)))
    return found


class ScoringModel:
    """A model runtime that scores every window ``score`` (Isolation Forest or Autoencoder)."""

    def __init__(self, family: str, name: str, score: float) -> None:
        self.family, self.name, self.score = family, name, score
        self.calls: list[str] = []
        self.version_id = uuid4()

    @property
    def model_version(self) -> str:
        return "w1"

    async def detect_async(self, record: AnyFeatureVector) -> InferenceResult | AEInferenceResult:
        self.calls.append(record.host_id)
        now = datetime.now(UTC)
        if self.family == "isolation_forest":
            return InferenceResult(
                feature_vector_id=record.id,
                event_id=record.event_id,
                host_id=record.host_id,
                model_version="w1",
                feature_schema_version=record.feature_schema_version,
                raw_score=-0.5,
                anomaly_score=self.score,
                anomaly_threshold=0.5,
                inference_timestamp=now,
                registry_version_id=self.version_id,
                registry_model_name=self.name,
            )
        error = self.score / (1 - self.score) if self.score < 1 else 1e6
        return AEInferenceResult(
            feature_vector_id=record.id,
            event_id=record.event_id,
            host_id=record.host_id,
            model_name=self.name,
            model_version="w1",
            registry_version_id=self.version_id,
            feature_schema_version=record.feature_schema_version,
            reconstruction_error=error,
            reconstruction_threshold=1.0,
            autoencoder_anomaly_score=self.score,
            inference_timestamp=now,
        )

    async def healthy(self) -> bool:
        return True


def models(role: str, score: float) -> dict[str, ModelRuntime]:
    """An Isolation Forest and Autoencoder pair named for ``role``."""
    return {
        family: ScoringModel(family, f"{family[:2]}-{role}", score)
        for family in ("isolation_forest", "autoencoder")
    }


ROLE_SCOPE = RoleMap.of(["10.20.0.0/16"], [{"cidr": "10.20.0.0/24", "role": "lab"}])
"""``ENTITY`` (10.20.0.5) is in the lab; 10.20.9.9 has no role."""


def window_set(
    *,
    mode: str = "shadow",
    network_score: float = 0.1,
    lab_score: float = 0.9,
    scope_changed: bool = False,
    feature_set: str = "5.0",
) -> NetworkDetectorSet:
    """A feature set 5.0 bundle's set: the network's pair and the lab's pair."""
    network = models("network", network_score)
    return NetworkDetectorSet(
        network_id=NETWORK,
        bundle_id=uuid4(),
        mode=mode,
        calibrated=False,
        detectors=dict(network),
        feature_set=feature_set,
        windows=WindowModels(
            network=network, roles={"lab": models("lab", lab_score)}, role_map=ROLE_SCOPE
        ),
        scope_changed=scope_changed,
    )


class FixedNetworks:
    """A detector provider returning one set for every network."""

    def __init__(self, current: NetworkDetectorSet | None) -> None:
        self.current = current

    async def snapshot(self, network_id: UUID) -> NetworkDetectorSet | None:
        return self.current
