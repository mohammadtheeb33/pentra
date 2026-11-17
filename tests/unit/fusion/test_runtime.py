"""Runtime degradation, lineage rejection, bounded observability and durable Kafka ordering."""

import asyncio
from unittest.mock import patch

import pytest

from apps.detector.fusion import FusionRuntime
from apps.detector.fusion_metrics import FusionMetrics
from apps.detector.fusion_pipeline import FusionPipeline
from apps.detector.interfaces import DetectorRuntime
from packages.detection.errors import InvalidScoreError
from packages.features import EventFeatureVector
from packages.fusion.contracts import DetectorResult
from packages.fusion.errors import (
    DetectorUnavailableError,
    FusionPersistenceError,
    InvalidDetectorResultError,
)
from packages.fusion.levels import LevelPolicy, ScoreSample
from packages.fusion.policy import DETECTORS, DetectorName
from packages.kafka import KafkaBatchConsumer, Topic, deserialize_envelope
from packages.statistical.errors import BaselineIntegrityError, BaselineUnavailableError
from tests.unit.detection.samples import sample
from tests.unit.detection.test_service import FAST_RETRY, PARTITION, record_of
from tests.unit.fusion.helpers import (
    MemoryFusionStore,
    MemoryScoreHistory,
    StubDetector,
    policy,
    results,
)
from tests.unit.kafka.fakes import (
    ConsumerRecord,
    FakeConsumerClient,
    FakeProducerClient,
    fake_producer,
)


def runtime(
    store: MemoryFusionStore,
    metrics: FusionMetrics,
    *,
    degraded: bool = False,
    missing: tuple[DetectorName, ...] = (),
) -> FusionRuntime:
    """Runtime over typed result fakes, with explicit unavailable slots."""
    detectors: dict[DetectorName, DetectorRuntime | None] = {
        name: None if name in missing else StubDetector(result)
        for name, result in results().items()
    }
    return FusionRuntime(
        policy(fusion_mode="degraded" if degraded else "strict"),
        detectors,
        store=store,
        metrics=metrics,
        history=MemoryScoreHistory(),
    )


@pytest.mark.parametrize("name", DETECTORS)
@pytest.mark.parametrize("error", [InvalidScoreError("invalid model execution")])
async def test_component_failure_is_explicit_in_degraded_mode(
    name: DetectorName, error: Exception
) -> None:
    metrics, store = FusionMetrics(), MemoryFusionStore()
    detectors = {
        key: StubDetector(value, error if key == name else None) for key, value in results().items()
    }
    detector = FusionRuntime(
        policy(fusion_mode="degraded"),
        detectors,
        store=store,
        metrics=metrics,
        history=MemoryScoreHistory(),
    )
    output = await detector.detect_async(sample(1))
    assert output.degraded
    assert output.missing_detectors == (name,)
    assert output.detector_results[name].score is None
    assert metrics.registry.get_sample_value("adis_fusion_degraded_total") == 1
    strict = FusionRuntime(
        policy(), detectors, store=store, metrics=FusionMetrics(), history=MemoryScoreHistory()
    )
    with pytest.raises(DetectorUnavailableError):
        await strict.detect_async(sample(1))


@pytest.mark.parametrize("mode", ["strict", "degraded"])
async def test_baseline_outage_is_transient_and_never_a_degraded_result(mode: str) -> None:
    """ADIS-P2-002: an unreachable history database must be retried, not degraded."""
    metrics = FusionMetrics()
    detectors = {
        name: StubDetector(
            value,
            BaselineUnavailableError("history unavailable") if name == "statistical" else None,
        )
        for name, value in results().items()
    }
    runtime = FusionRuntime(
        policy(fusion_mode=mode),
        detectors,
        store=MemoryFusionStore(),
        metrics=metrics,
        history=MemoryScoreHistory(),
    )
    with pytest.raises(BaselineUnavailableError):
        await runtime.detect_async(sample(1))
    assert metrics.registry.get_sample_value("adis_fusion_degraded_total") == 0
    assert (
        metrics.registry.get_sample_value(
            "adis_fusion_detector_failures_total",
            {"detector": "statistical", "reason": "history_retry"},
        )
        == 1
    )


async def test_corrupt_history_and_invalid_results_are_fatal_even_when_degraded() -> None:
    values = results()
    for error in (BaselineIntegrityError("bad history"),):
        detectors = {
            name: StubDetector(value, error if name == "statistical" else None)
            for name, value in values.items()
        }
        with pytest.raises(BaselineIntegrityError):
            await FusionRuntime(
                policy(fusion_mode="degraded"),
                detectors,
                store=MemoryFusionStore(),
                metrics=FusionMetrics(),
                history=MemoryScoreHistory(),
            ).detect_async(sample(1))
    values["autoencoder"] = values["autoencoder"].model_copy(update={"host_id": "foreign-host"})
    with pytest.raises(InvalidDetectorResultError):
        await FusionRuntime(
            policy(fusion_mode="degraded"),
            {name: StubDetector(value) for name, value in values.items()},
            store=MemoryFusionStore(),
            metrics=FusionMetrics(),
            history=MemoryScoreHistory(),
        ).detect_async(sample(1))


async def test_startup_policy_and_database_readiness() -> None:
    store, metrics = MemoryFusionStore(), FusionMetrics()
    with pytest.raises(DetectorUnavailableError):
        runtime(store, metrics, missing=("autoencoder",))
    with pytest.raises(DetectorUnavailableError):
        runtime(store, metrics, degraded=True, missing=DETECTORS)
    detector = runtime(store, metrics, degraded=True, missing=("autoencoder", "statistical"))
    assert await detector.healthy()
    store.fail_find = OSError("db outage")
    assert not await detector.healthy()


async def test_durable_order_trace_and_completed_duplicate_skip() -> None:
    store, metrics = MemoryFusionStore(), FusionMetrics()
    detector = runtime(store, metrics)
    sent = FakeProducerClient()
    client = FakeConsumerClient(
        batches=[{PARTITION: [record_of(), record_of(offset=1)]}], assigned={PARTITION}
    )
    consumer = KafkaBatchConsumer(lambda: client, topics=[Topic.FEATURES], group_id="fusion-test")
    client.on_drained = consumer.request_stop
    async with fake_producer(sent) as producer:
        original = producer.publish

        async def publish(*args: object, **kwargs: object) -> object:
            assert store.saved is not None
            assert not store.saved.published
            assert not client.commits
            return await original(*args, **kwargs)  # type: ignore[arg-type]

        pipeline = FusionPipeline(
            detector=detector,
            store=store,
            producer=producer,
            producer_name="fusion",
            consumer_group="fusion-test",
            stopping=asyncio.Event(),
            retry_policy=FAST_RETRY,
            publish_timeout_seconds=1,
            metrics=metrics,
        )
        with patch.object(producer, "publish", side_effect=publish):
            await consumer.run(pipeline)
    assert client.commits == [{PARTITION: 2}]
    # Receipts are committed once per batch (Step 2.14): the repeat within the batch is
    # found already sent and skipped, never published twice.
    assert store.operations == ["find", "save", "find", "mark"]
    assert len(sent.sent) == 1
    envelope = deserialize_envelope(sent.sent[0].value)
    assert envelope.event_type == "detector.anomaly_fused"
    assert envelope.event_version == 2  # levelled result (weighted-mean-v3)
    assert envelope.trace_id == "a" * 32
    assert sent.sent[0].key == b"test-host"
    assert envelope.payload["feature_vector_id"] == str(sample(1).id)
    assert store.saved is not None
    assert envelope == store.saved.envelope
    assert metrics.registry.get_sample_value("adis_anomalies_total", {"outcome": "duplicate"}) == 1


@pytest.mark.parametrize("crash_after_publish", [False, True])
async def test_restart_replays_identical_saved_envelope_without_inference(
    crash_after_publish: bool,
) -> None:
    store, metrics = MemoryFusionStore(), FusionMetrics()
    detector = runtime(store, metrics)
    sent = FakeProducerClient()
    client = FakeConsumerClient(batches=[{PARTITION: [record_of()]}], assigned={PARTITION})
    consumer = KafkaBatchConsumer(lambda: client, topics=[Topic.FEATURES], group_id="fusion-test")
    async with fake_producer(sent) as producer:
        pipeline = FusionPipeline(
            detector=detector,
            store=store,
            producer=producer,
            producer_name="fusion",
            consumer_group="fusion-test",
            stopping=asyncio.Event(),
            retry_policy=FAST_RETRY,
            publish_timeout_seconds=1,
            metrics=metrics,
        )
        if crash_after_publish:
            store.fail_mark = FusionPersistenceError("crash after acknowledgement")
            with pytest.raises(FusionPersistenceError):
                await consumer.run(pipeline)
        else:
            with (
                patch.object(
                    producer, "publish", side_effect=RuntimeError("crash before publishing")
                ),
                pytest.raises(RuntimeError),
            ):
                await consumer.run(pipeline)
        assert not client.commits
        assert store.saved is not None
        assert not store.saved.published
        before = store.saved.envelope
        with patch.object(
            detector, "detect_async", side_effect=AssertionError("must not re-infer")
        ):
            await pipeline([record_of()])
        delivered = await store.find(sample(1), detector.model_version)
        assert delivered is not None
        assert delivered.published
        assert all(deserialize_envelope(item.value) == before for item in sent.sent)
        assert len(sent.sent) == (2 if crash_after_publish else 1)


async def test_database_outage_retries_before_inference_and_publication() -> None:
    store, metrics = MemoryFusionStore(), FusionMetrics()
    store.fail_find = OSError("private database details")
    detector, sent = runtime(store, metrics), FakeProducerClient()
    async with fake_producer(sent) as producer:
        pipeline = FusionPipeline(
            detector=detector,
            store=store,
            producer=producer,
            producer_name="fusion",
            consumer_group="fusion-test",
            stopping=asyncio.Event(),
            retry_policy=FAST_RETRY,
            publish_timeout_seconds=1,
            metrics=metrics,
        )
        await pipeline([record_of()])
    assert store.operations[:2] == ["find", "find"]
    assert metrics.registry.get_sample_value("adis_fusion_database_retries_total") == 1
    assert len(sent.sent) == 1


async def test_broker_outage_shutdown_keeps_durable_pending_result_and_offset() -> None:
    store, metrics, stopping = MemoryFusionStore(), FusionMetrics(), asyncio.Event()
    detector, sent = runtime(store, metrics), FakeProducerClient()
    client = FakeConsumerClient(batches=[{PARTITION: [record_of()]}], assigned={PARTITION})
    consumer = KafkaBatchConsumer(lambda: client, topics=[Topic.FEATURES], group_id="fusion-test")
    async with fake_producer(sent) as producer:

        async def unavailable(*args: object, **kwargs: object) -> object:
            stopping.set()
            raise OSError("broker unavailable")

        pipeline = FusionPipeline(
            detector=detector,
            store=store,
            producer=producer,
            producer_name="fusion",
            consumer_group="fusion-test",
            stopping=stopping,
            retry_policy=FAST_RETRY,
            publish_timeout_seconds=1,
            metrics=metrics,
        )
        with patch.object(producer, "publish", side_effect=unavailable):
            await consumer.run(pipeline)
    assert store.saved is not None
    assert not store.saved.published
    assert not client.commits
    assert not sent.sent


async def test_malformed_input_dlq_and_model_failure_not_dlq() -> None:
    store, metrics, sent = MemoryFusionStore(), FusionMetrics(), FakeProducerClient()
    detector = runtime(store, metrics)
    async with fake_producer(sent) as producer:
        pipeline = FusionPipeline(
            detector=detector,
            store=store,
            producer=producer,
            producer_name="fusion",
            consumer_group="fusion-test",
            stopping=asyncio.Event(),
            retry_policy=FAST_RETRY,
            publish_timeout_seconds=1,
            metrics=metrics,
        )
        await pipeline([ConsumerRecord(*PARTITION, offset=0, value=b"bad json")])
        assert sent.sent[0].topic == "adis.deadletter"
        assert not store.operations
        with (
            patch.object(
                detector, "detect_async", side_effect=DetectorUnavailableError("strict abstention")
            ),
            pytest.raises(DetectorUnavailableError),
        ):
            await pipeline([record_of()])
        assert len(sent.sent) == 1
        assert store.saved is None


async def test_idle_recovery_delivers_old_policy_without_input_or_rescoring() -> None:
    store, metrics, sent = MemoryFusionStore(), FusionMetrics(), FakeProducerClient()
    detector = runtime(store, metrics)
    old = await detector.detect_async(sample(1))
    await store.save(sample(1), old, producer="old-producer", trace_id="b" * 32)
    newer = FusionRuntime(
        policy(fusion_policy_revision="v2"),
        {name: StubDetector(value) for name, value in results().items()},
        store=store,
        metrics=metrics,
        history=MemoryScoreHistory(),
    )
    async with fake_producer(sent) as producer:
        pipeline = FusionPipeline(
            detector=newer,
            store=store,
            producer=producer,
            producer_name="new-producer",
            consumer_group="fusion-test",
            stopping=asyncio.Event(),
            retry_policy=FAST_RETRY,
            publish_timeout_seconds=1,
            metrics=metrics,
        )
        with patch.object(
            newer, "detect_async", side_effect=AssertionError("recovery must not infer")
        ):
            await pipeline([])
    output = deserialize_envelope(sent.sent[0].value)
    assert output.trace_id == "b" * 32
    assert output.producer == "old-producer"
    assert output.payload["fusion_version"] == old.fusion_version
    assert metrics.registry.get_sample_value("adis_anomalies_total", {"outcome": "complete"}) == 1


async def test_delivery_receipt_database_outage_does_not_republish_in_same_attempt() -> None:
    store, metrics, sent = MemoryFusionStore(), FusionMetrics(), FakeProducerClient()
    store.fail_mark = OSError("database unavailable after Kafka acknowledgement")
    detector = runtime(store, metrics)
    async with fake_producer(sent) as producer:
        pipeline = FusionPipeline(
            detector=detector,
            store=store,
            producer=producer,
            producer_name="fusion",
            consumer_group="fusion-test",
            stopping=asyncio.Event(),
            retry_policy=FAST_RETRY,
            publish_timeout_seconds=1,
            metrics=metrics,
        )
        await pipeline([record_of()])
    assert store.operations[-2:] == ["mark", "mark"]
    assert len(sent.sent) == 1


async def test_kafka_recovers_without_rescoring_or_early_input_commit() -> None:
    store, metrics, sent = MemoryFusionStore(), FusionMetrics(), FakeProducerClient()
    detector = runtime(store, metrics)
    client = FakeConsumerClient(batches=[{PARTITION: [record_of()]}], assigned={PARTITION})
    consumer = KafkaBatchConsumer(lambda: client, topics=[Topic.FEATURES], group_id="fusion-test")
    client.on_drained = consumer.request_stop
    async with fake_producer(sent) as producer:
        original = producer.publish
        calls = 0

        async def publish(*args: object, **kwargs: object) -> object:
            nonlocal calls
            calls += 1
            assert not client.commits
            if calls == 1:
                raise OSError("broker unavailable")
            return await original(*args, **kwargs)  # type: ignore[arg-type]

        pipeline = FusionPipeline(
            detector=detector,
            store=store,
            producer=producer,
            producer_name="fusion",
            consumer_group="fusion-test",
            stopping=asyncio.Event(),
            retry_policy=FAST_RETRY,
            publish_timeout_seconds=1,
            metrics=metrics,
        )
        with patch.object(producer, "publish", side_effect=publish):
            await consumer.run(pipeline)
    assert client.commits == [{PARTITION: 1}]
    assert store.operations.count("save") == 1
    assert len(sent.sent) == 1
    assert metrics.registry.get_sample_value("adis_fusion_publish_retries_total") == 1


class BarrierDetector(StubDetector):
    """Returns only once every detector and the history read have started (concurrency)."""

    def __init__(self, result: DetectorResult, barrier: asyncio.Barrier) -> None:
        super().__init__(result)
        self.barrier = barrier

    async def detect_async(self, record: EventFeatureVector) -> DetectorResult:
        async with asyncio.timeout(2):
            await self.barrier.wait()
        return self.result


class BarrierHistory(MemoryScoreHistory):
    """The score-history read joins the same barrier."""

    def __init__(self, barrier: asyncio.Barrier) -> None:
        super().__init__()
        self.barrier = barrier

    async def load(
        self, vector: EventFeatureVector, *, fusion_version: str, policy: LevelPolicy
    ) -> list[ScoreSample]:
        async with asyncio.timeout(2):
            await self.barrier.wait()
        return []


async def test_detectors_and_history_run_concurrently() -> None:
    """Run one after another, the first detector would wait for the others forever."""
    barrier = asyncio.Barrier(4)
    detectors: dict[DetectorName, DetectorRuntime | None] = {
        name: BarrierDetector(value, barrier) for name, value in results().items()
    }
    runtime = FusionRuntime(
        policy(),
        detectors,
        store=MemoryFusionStore(),
        metrics=FusionMetrics(),
        history=BarrierHistory(barrier),
    )
    result = await runtime.detect_async(sample(1))
    assert result.detection_level is not None


async def test_concurrent_failures_are_raised_in_detector_order() -> None:
    """The first failing detector in order wins, as when they ran sequentially."""
    values = results()
    stubs: dict[DetectorName, StubDetector] = {
        "isolation_forest": StubDetector(
            values["isolation_forest"], InvalidDetectorResultError("bad output")
        ),
        "autoencoder": StubDetector(values["autoencoder"]),
        "statistical": StubDetector(
            values["statistical"], BaselineUnavailableError("history unavailable")
        ),
    }
    detectors: dict[DetectorName, DetectorRuntime | None] = dict(stubs.items())
    history = MemoryScoreHistory()
    runtime = FusionRuntime(
        policy(), detectors, store=MemoryFusionStore(), metrics=FusionMetrics(), history=history
    )
    with pytest.raises(InvalidDetectorResultError):
        await runtime.detect_async(sample(1))
    assert all(detector.calls == 1 for detector in stubs.values())
    assert len(history.calls) == 1
