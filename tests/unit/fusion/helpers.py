"""Stable detector contract fixtures and an explicit in-memory durable store."""

from collections.abc import Sequence
from dataclasses import replace
from datetime import UTC, datetime
from uuid import UUID, uuid4

from packages.autoencoder.result import AEInferenceResult
from packages.config import Environment, FusionSettings, StatisticalSettings
from packages.database.repositories.incidents import IncidentInput
from packages.detection.result import InferenceResult
from packages.features import EventFeatureVector
from packages.features.window_record import AnyFeatureVector
from packages.fusion.contracts import Contribution, DetectorResult, FusionResult, contribution
from packages.fusion.errors import FusionPersistenceError
from packages.fusion.levels import LevelPolicy, ScoreSample
from packages.fusion.policy import DetectorName, FusionPolicy
from packages.fusion.storage import StoredAnomaly, VectorScope
from packages.statistical.result import StatisticalPolicy, StatisticalResult
from tests.unit.detection.samples import sample

STATISTICAL_POLICY = StatisticalPolicy.from_settings(StatisticalSettings(_env_file=None))


def policy(**changes: object) -> FusionPolicy:
    """Central defaults with explicit test overrides, never developer environment values.

    The weighted-mean tests pin ``weighted-mean-v3``: the sample vectors' arbitrary
    counts would otherwise fire danger rules (``weighted-mean-v4`` has its own tests).
    """
    changes = {"fusion_algorithm": "weighted-mean-v3", **changes}
    settings = FusionSettings.model_validate({"app_env": Environment.TEST, **changes})
    return FusionPolicy.from_settings(settings)


def results(
    vector: EventFeatureVector | None = None,
    scores: tuple[float, float, float] = (0.2, 0.6, 0.9),
    *,
    warmup: bool = False,
) -> dict[DetectorName, DetectorResult]:
    """All three public result shapes with distinct version/registry identities."""
    vector = vector or sample(1)
    common = {
        "feature_vector_id": vector.id,
        "event_id": vector.event_id,
        "host_id": vector.host_id,
        "feature_schema_version": vector.feature_schema_version,
        "inference_timestamp": datetime.now(UTC),
    }
    return {
        "isolation_forest": InferenceResult.model_validate(
            {
                **common,
                "model_version": "if-v1",
                "raw_score": -scores[0],
                "anomaly_score": scores[0],
                "anomaly_threshold": 0.6,
                "registry_version_id": uuid4(),
                "registry_model_name": "isolation_forest",
            }
        ),
        "autoencoder": AEInferenceResult.model_validate(
            {
                **common,
                "model_version": "ae-v1",
                "model_name": "autoencoder",
                "reconstruction_error": 1.5,
                "reconstruction_threshold": 1.0,
                "autoencoder_anomaly_score": scores[1],
                "registry_version_id": uuid4(),
            }
        ),
        "statistical": StatisticalResult.model_validate(
            {
                **common,
                "observation_time": vector.window_end,
                "known_at": vector.known_at,
                "policy_fingerprint": STATISTICAL_POLICY.fingerprint(),
                "policy": STATISTICAL_POLICY,
                "baseline_fingerprint": "b" * 64,
                "statistical_anomaly_score": 0.0 if warmup else scores[2],
                "history_size": 0 if warmup else 20,
                "insufficient_history": warmup,
                "reason": "insufficient_history" if warmup else "deviation",
                "baseline_start": None,
                "baseline_end": None,
                "top_features": (),
                "deviations": (),
            }
        ),
    }


def signals(
    scores: tuple[float, float, float] = (0.2, 0.6, 0.9),
) -> dict[DetectorName, Contribution]:
    """Adapt public results with the same checks as the runtime."""
    return {
        name: contribution(name, result, sample(1), expected_version=version(result))
        for name, result in results(scores=scores).items()
    }


def version(result: DetectorResult) -> str:
    """Public version field of either trained or statistical results."""
    return (
        result.algorithm_version if isinstance(result, StatisticalResult) else result.model_version
    )


class MemoryScoreHistory:
    """In-memory host score history; ``error`` simulates an outage or a corrupt row."""

    def __init__(self, samples: Sequence[ScoreSample] = (), error: Exception | None = None) -> None:
        self.samples, self.error = list(samples), error
        self.calls: list[tuple[UUID, str]] = []

    async def load(
        self, vector: EventFeatureVector, *, fusion_version: str, policy: LevelPolicy
    ) -> list[ScoreSample]:
        self.calls.append((vector.id, fusion_version))
        if self.error:
            raise self.error
        return list(self.samples)


class StubDetector:
    """Public runtime fake; exceptions simulate explicit inference unavailability."""

    def __init__(self, result: DetectorResult, error: Exception | None = None) -> None:
        self.result, self.error = result, error
        self.model_version = version(result)
        self.calls = 0

    async def detect_async(self, record: EventFeatureVector) -> DetectorResult:
        self.calls += 1
        if self.error:
            raise self.error
        return self.result

    async def healthy(self) -> bool:
        return self.error is None


class MemoryFusionStore:
    """First-write storage fake with controllable crash boundaries and original envelope."""

    def __init__(self) -> None:
        self.incidents: list[IncidentInput] = []
        self.scopes: dict[UUID, VectorScope] = {}
        self.saved: StoredAnomaly | None = None
        self.operations: list[str] = []
        self.fail_find: Exception | None = None
        self.fail_mark: Exception | None = None

    async def find(self, vector: AnyFeatureVector, version: str) -> StoredAnomaly | None:
        self.operations.append("find")
        if self.fail_find:
            error, self.fail_find = self.fail_find, None
            raise error
        return self.saved

    async def scope(self, vector: AnyFeatureVector) -> VectorScope:
        self.operations.append("scope")
        return self.scopes.get(vector.id, VectorScope(network_id=None))

    async def save(
        self,
        vector: AnyFeatureVector,
        result: FusionResult,
        *,
        producer: str,
        trace_id: str,
        incident: IncidentInput | None = None,
    ) -> StoredAnomaly:
        self.operations.append("save")
        if incident is not None:
            self.incidents.append(incident)
        if self.saved is None:
            self.saved = StoredAnomaly(
                result, result.to_envelope(producer=producer, trace_id=trace_id), False
            )
        return self.saved

    async def mark_published(self, result_id: UUID) -> None:
        self.operations.append("mark")
        if self.fail_mark:
            error, self.fail_mark = self.fail_mark, None
            raise error
        if self.saved is None:
            raise FusionPersistenceError("no saved result")
        self.saved = replace(self.saved, published=True)

    async def find_many(
        self, vectors: Sequence[AnyFeatureVector], version: str
    ) -> dict[UUID, StoredAnomaly | None]:
        """Leaves every vector to the per-vector ``find`` (scripted failures stay per call).

        ``tests/unit/fusion/test_batch.py`` covers the batch lookup with a store that answers.
        """
        return {}

    async def mark_published_many(self, result_ids: Sequence[UUID]) -> None:
        for result_id in result_ids:
            await self.mark_published(result_id)

    async def healthy(self) -> bool:
        return self.fail_find is None

    async def pending(self) -> tuple[StoredAnomaly, ...]:
        return (self.saved,) if self.saved is not None and not self.saved.published else ()
