"""Fusion failure classification: warm-up abstention, transient retries and quarantine.

Regression tests for ADIS-P2-001 (strict warm-up stall), ADIS-P2-002 (baseline outage
crash / permanent degradation) and ADIS-P2-004 (inputs that can never be scored).
"""

import asyncio
import math

import pytest

from apps.detector.fusion import FusionRuntime
from apps.detector.fusion_metrics import FusionMetrics
from apps.detector.fusion_pipeline import FusionPipeline
from apps.detector.interfaces import DetectorRuntime
from packages.database.repositories.incidents import IncidentInput
from packages.features import EventFeatureVector
from packages.features.window_record import AnyFeatureVector
from packages.fusion.contracts import Contribution, FusionResult, contribution
from packages.fusion.engine import fuse
from packages.fusion.errors import (
    DetectorUnavailableError,
    FeatureNotCommittedError,
    FusionPersistenceError,
    TransientRetryExhaustedError,
)
from packages.fusion.policy import DETECTORS, DetectorName, FusionPolicy
from packages.fusion.storage import StoredAnomaly
from packages.kafka import KafkaBatchConsumer, Topic, deserialize_envelope
from packages.kafka.dead_letter import DeadLetterHeader
from packages.statistical.errors import BaselineIntegrityError, BaselineUnavailableError
from tests.unit.detection.samples import sample
from tests.unit.detection.test_service import FAST_RETRY, PARTITION, record_of
from tests.unit.fusion.helpers import (
    MemoryFusionStore,
    MemoryScoreHistory,
    policy,
    results,
    signals,
    version,
)
from tests.unit.kafka.fakes import FakeConsumerClient, FakeProducerClient, fake_producer


def warmup_signals(scores: tuple[float, float] = (0.8, 0.6)) -> dict[DetectorName, Contribution]:
    """IF and AE scored; statistical abstaining because the host has no history yet."""
    values = signals((*scores, 0.0))
    warm = results(warmup=True)["statistical"]
    values["statistical"] = contribution(
        "statistical", warm, sample(1), expected_version=version(warm)
    )
    return values


# ------------------------------------------------------------------------------ engine


def test_default_strict_policy_fuses_statistical_warmup() -> None:
    """ADIS-P2-001: warm-up is an expected abstention, not a strict failure."""
    result = fuse(sample(1), warmup_signals((0.8, 0.6)), policy())

    assert result.policy.mode == "strict"
    assert result.policy.algorithm == "weighted-mean-v3"
    assert result.stat_score is None
    assert result.degraded is True
    assert result.missing_detectors == ("statistical",)
    assert result.effective_weights == {
        "isolation_forest": 0.5,
        "autoencoder": 0.5,
        "statistical": 0.0,
    }
    assert math.isclose(result.final_anomaly_score, 0.5 * 0.8 + 0.5 * 0.6)
    assert "STATISTICAL_WARMUP" in result.reason_codes
    assert "DEGRADED_MODEL_SET" in result.reason_codes
    assert result.detector_results["statistical"].missing_reason == "insufficient_history"
    # Saved evidence round-trips through the strict validator.
    assert FusionResult.model_validate(result.model_dump(mode="json")) == result


@pytest.mark.parametrize("reason", ["inference_failed", "not_loaded", "history_unavailable"])
def test_strict_policy_still_refuses_genuine_detector_failures(reason: str) -> None:
    values = signals((0.8, 0.6, 0.4))
    values["autoencoder"] = Contribution(
        score=None,
        missing_reason=reason,  # type: ignore[arg-type]
        model=None,
        result_id=None,
        result=None,
    )
    with pytest.raises(DetectorUnavailableError):
        fuse(sample(1), values, policy())


def test_historical_v1_policy_keeps_its_original_semantics() -> None:
    """Stored v1 evidence stays valid; v1 strict still refused warm-up."""
    v1 = FusionPolicy.model_validate(
        {**policy().model_dump(), "algorithm": "weighted-mean-v1", "levels": None}
    )
    with pytest.raises(DetectorUnavailableError):
        fuse(sample(1), warmup_signals(), v1)
    v1_degraded = FusionPolicy.model_validate(
        {
            **policy(fusion_mode="degraded").model_dump(),
            "algorithm": "weighted-mean-v1",
            "levels": None,
        }
    )
    stored = fuse(sample(1), warmup_signals(), v1_degraded)
    assert "STATISTICAL_WARMUP" not in stored.reason_codes
    assert FusionResult.model_validate(stored.model_dump(mode="json")) == stored
    assert v1.version != policy().version


# ------------------------------------------------------------------------------ runtime


class PerVectorDetector:
    """Answers for whatever vector it receives; optional scripted failures first."""

    def __init__(self, name: DetectorName, *errors: Exception, warmup: bool = False) -> None:
        self.name, self.errors, self.warmup = name, list(errors), warmup
        self.model_version = version(results()[name])
        self.calls = 0

    async def detect_async(self, record: EventFeatureVector) -> object:
        self.calls += 1
        if self.errors:
            raise self.errors.pop(0)
        return results(record, warmup=self.warmup)[self.name]

    async def healthy(self) -> bool:
        return True


def fusion_runtime(
    metrics: FusionMetrics, store: MemoryFusionStore, **statistical: object
) -> tuple[FusionRuntime, PerVectorDetector]:
    stat = PerVectorDetector("statistical", **statistical)  # type: ignore[arg-type]
    detectors: dict[DetectorName, DetectorRuntime | None] = {
        "isolation_forest": PerVectorDetector("isolation_forest"),  # type: ignore[dict-item]
        "autoencoder": PerVectorDetector("autoencoder"),  # type: ignore[dict-item]
        "statistical": stat,  # type: ignore[dict-item]
    }
    return FusionRuntime(
        policy(), detectors, store=store, metrics=metrics, history=MemoryScoreHistory()
    ), stat


async def test_strict_runtime_counts_warmup_separately_from_failures() -> None:
    metrics, store = FusionMetrics(), MemoryFusionStore()
    runtime, _ = fusion_runtime(metrics, store, warmup=True)

    output = await runtime.detect_async(sample(1))

    assert output.degraded
    assert output.missing_detectors == ("statistical",)
    registry = metrics.registry
    assert registry.get_sample_value("adis_fusion_statistical_warmup_total") == 1
    assert registry.get_sample_value("adis_fusion_degraded_total") == 1
    assert (
        registry.get_sample_value(
            "adis_fusion_detector_failures_total",
            {"detector": "statistical", "reason": "insufficient_history"},
        )
        is None
    )


# ------------------------------------------------------------------------------ pipeline


class ScriptedStore(MemoryFusionStore):
    """Memory store whose find/save can fail repeatedly, and that tracks several vectors."""

    def __init__(self) -> None:
        super().__init__()
        self.find_errors: list[Exception] = []
        self.save_error: Exception | None = None
        self.results: dict[object, StoredAnomaly] = {}

    async def find(self, vector: AnyFeatureVector, version: str) -> StoredAnomaly | None:
        self.operations.append("find")
        if self.find_errors:
            error = self.find_errors[0]
            if not isinstance(error, FeatureNotCommittedError) or len(self.find_errors) > 1:
                self.find_errors.pop(0)
            raise error
        return self.results.get(vector.id)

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
        if self.save_error is not None:
            raise self.save_error
        saved = StoredAnomaly(
            result, result.to_envelope(producer=producer, trace_id=trace_id), False
        )
        self.results.setdefault(vector.id, saved)
        self.saved = self.results[vector.id]
        return self.results[vector.id]

    async def mark_published(self, result_id: object) -> None:
        self.operations.append("mark")
        for key, saved in self.results.items():
            if saved.result.id == result_id:
                self.results[key] = StoredAnomaly(saved.result, saved.envelope, True)

    async def pending(self) -> tuple[StoredAnomaly, ...]:
        return ()


class Clock:
    """Monotonic clock that advances one minute per reading."""

    def __init__(self) -> None:
        self.now = 0.0

    def __call__(self) -> float:
        self.now += 60.0  # each retry observes one more minute
        return self.now


def pipeline(
    runtime: FusionRuntime,
    store: MemoryFusionStore,
    producer: object,
    metrics: FusionMetrics,
    **options: object,
) -> FusionPipeline:
    return FusionPipeline(
        detector=runtime,
        store=store,
        producer=producer,  # type: ignore[arg-type]
        producer_name="fusion",
        consumer_group="fusion-test",
        stopping=asyncio.Event(),
        retry_policy=FAST_RETRY,
        publish_timeout_seconds=1,
        metrics=metrics,
        **options,  # type: ignore[arg-type]
    )


async def test_history_outage_is_retried_before_any_result_is_saved() -> None:
    """ADIS-P2-002: retry, then one complete (not degraded) result."""
    metrics, store, sent = FusionMetrics(), ScriptedStore(), FakeProducerClient()
    runtime, stat = fusion_runtime(
        metrics,
        store,
    )
    stat.errors = [BaselineUnavailableError("down"), BaselineUnavailableError("down")]
    async with fake_producer(sent) as producer:
        await pipeline(runtime, store, producer, metrics)([record_of()])

    assert stat.calls == 3
    assert store.operations.count("save") == 1
    saved = store.results[sample(1).id]
    assert not saved.result.degraded
    assert saved.result.stat_score is not None
    assert len(sent.sent) == 1
    assert metrics.registry.get_sample_value("adis_fusion_database_retries_total") == 2
    assert metrics.registry.get_sample_value("adis_fusion_degraded_total") is None or (
        metrics.registry.get_sample_value("adis_fusion_degraded_total") == 0
    )


async def test_exhausted_transient_budget_stops_without_saving_or_committing() -> None:
    metrics, store, sent = FusionMetrics(), ScriptedStore(), FakeProducerClient()
    runtime, stat = fusion_runtime(metrics, store)
    stat.errors = [BaselineUnavailableError("down")] * 10
    client = FakeConsumerClient(batches=[{PARTITION: [record_of()]}], assigned={PARTITION})
    consumer = KafkaBatchConsumer(lambda: client, topics=[Topic.FEATURES], group_id="fusion-test")
    async with fake_producer(sent) as producer:
        handler = pipeline(runtime, store, producer, metrics, max_transient_attempts=3)
        with pytest.raises(TransientRetryExhaustedError):
            await consumer.run(handler)

    assert stat.calls == 3
    assert "save" not in store.operations
    assert not client.commits
    assert not sent.sent
    assert (
        metrics.registry.get_sample_value(
            "adis_fusion_retry_exhausted_total", {"dependency": "database"}
        )
        == 1
    )


async def test_never_committed_source_is_quarantined_and_the_partition_continues() -> None:
    """ADIS-P2-004: a source that never appears is dead-lettered after the bound."""
    metrics, store, sent = FusionMetrics(), ScriptedStore(), FakeProducerClient()
    runtime, _ = fusion_runtime(metrics, store)
    store.find_errors = [FeatureNotCommittedError("never committed")]
    client = FakeConsumerClient(
        batches=[{PARTITION: [record_of(1), record_of(2, offset=1)]}], assigned={PARTITION}
    )
    consumer = KafkaBatchConsumer(lambda: client, topics=[Topic.FEATURES], group_id="fusion-test")
    client.on_drained = consumer.request_stop
    async with fake_producer(sent) as producer:
        handler = pipeline(
            runtime, store, producer, metrics, source_commit_timeout_seconds=120, clock=Clock()
        )
        # The first record's source never commits; the second is scored normally.
        original_find = store.find

        async def find(vector: AnyFeatureVector, version: str) -> StoredAnomaly | None:
            if vector.id != sample(1).id:
                store.find_errors = []
            return await original_find(vector, version)

        store.find = find  # type: ignore[method-assign]
        await consumer.run(handler)

    topics = [record.topic for record in sent.sent]
    assert topics == ["adis.deadletter", "adis.anomalies"]
    headers = dict(sent.sent[0].headers)
    assert headers[DeadLetterHeader.ERROR_TYPE] == b"SourceNotCommittedError"
    assert sent.sent[0].value == record_of(1).value  # original bytes, replayable
    assert deserialize_envelope(sent.sent[1].value).payload["feature_vector_id"] == str(
        sample(2).id
    )
    assert client.commits == [{PARTITION: 2}]
    assert (
        metrics.registry.get_sample_value(
            "adis_fusion_quarantined_total", {"reason": "source_not_committed"}
        )
        == 1
    )


@pytest.mark.parametrize(
    ("where", "error", "reason"),
    [
        ("find", FusionPersistenceError("input disagrees"), "input_integrity_failure"),
        ("detect", BaselineIntegrityError("bad history"), "history_integrity_failure"),
    ],
)
async def test_input_scoped_integrity_failures_are_quarantined(
    where: str, error: Exception, reason: str
) -> None:
    metrics, store, sent = FusionMetrics(), ScriptedStore(), FakeProducerClient()
    runtime, stat = fusion_runtime(metrics, store)
    if where == "find":
        store.find_errors = [error]
    else:
        stat.errors = [error]
    async with fake_producer(sent) as producer:
        await pipeline(runtime, store, producer, metrics)([record_of(1), record_of(2, offset=1)])

    assert [record.topic for record in sent.sent] == ["adis.deadletter", "adis.anomalies"]
    assert "save" in store.operations
    assert sample(1).id not in store.results
    assert (
        metrics.registry.get_sample_value("adis_fusion_quarantined_total", {"reason": reason}) == 1
    )


async def test_storage_rejecting_a_valid_result_stops_the_worker() -> None:
    """System-scoped failures are never quarantined: they would drop every input."""
    metrics, store, sent = FusionMetrics(), ScriptedStore(), FakeProducerClient()
    runtime, _ = fusion_runtime(metrics, store)
    store.save_error = FusionPersistenceError("anomaly database operation failed")
    async with fake_producer(sent) as producer:
        with pytest.raises(FusionPersistenceError):
            await pipeline(runtime, store, producer, metrics)([record_of()])
    assert not sent.sent


def test_detectors_tuple_is_complete() -> None:
    assert set(DETECTORS) == {"isolation_forest", "autoencoder", "statistical"}
