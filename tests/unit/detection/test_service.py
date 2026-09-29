"""Worker integration with existing Kafka fakes: commits, failures, lifecycle and health."""

import asyncio
from pathlib import Path
from unittest.mock import patch

import pytest

from apps.detector.metrics import DetectorMetrics
from apps.detector.pipeline import DetectorPipeline
from apps.detector.runtime import RuntimeDetector
from apps.detector.service import DetectorService
from apps.detector.settings import DetectorServiceSettings
from ml.training.isolation_forest import TrainingResult
from packages.config import Environment
from packages.detection.artifacts import LocalArtifactStore, serialize_model
from packages.detection.errors import ArtifactMissingError, InvalidScoreError, ModelVersionError
from packages.events import EventEnvelope
from packages.kafka import (
    KafkaBatchConsumer,
    RetryPolicy,
    Topic,
    deserialize_envelope,
    serialize_envelope,
)
from tests.unit.detection.samples import sample
from tests.unit.kafka.fakes import (
    ConsumerRecord,
    FakeConsumerClient,
    FakeProducerClient,
    fake_producer,
)

PARTITION = (Topic.FEATURES.value, 0)
FAST_RETRY = RetryPolicy(max_attempts=1, initial_backoff_seconds=0.001, max_backoff_seconds=0.005)


def record_of(
    index: int = 1, *, offset: int = 0, envelope: EventEnvelope | None = None
) -> ConsumerRecord:
    """A streamed feature record, using the real Step 2.2 envelope contract."""
    value = envelope or sample(index).to_envelope(producer="feature-generator", trace_id="a" * 32)
    return ConsumerRecord(
        topic=Topic.FEATURES.value, partition=0, offset=offset, value=serialize_envelope(value)
    )


def settings(tmp_path: Path) -> DetectorServiceSettings:
    """Explicit isolated settings; no database or Supabase service role key."""
    return DetectorServiceSettings(
        _env_file=None,
        app_env=Environment.TEST,
        detector_model_version="test-v1",
        detector_health_port=0,
        model_local_cache=tmp_path,
    )


async def test_valid_invalid_and_duplicate_records_use_correct_topics_and_commit(
    trained: TrainingResult,
) -> None:
    wrong = record_of().value
    assert wrong is not None
    malformed = ConsumerRecord(*PARTITION, offset=1, value=b"invalid json")
    client = FakeConsumerClient(
        batches=[{PARTITION: [record_of(), malformed, record_of(offset=2)]}], assigned={PARTITION}
    )
    consumer = KafkaBatchConsumer(lambda: client, topics=[Topic.FEATURES], group_id="detector-test")
    client.on_drained = consumer.request_stop
    sent = FakeProducerClient()
    metrics = DetectorMetrics()
    async with fake_producer(sent) as producer:
        pipeline = DetectorPipeline(
            detector=RuntimeDetector(trained.model),
            producer=producer,
            producer_name="detector",
            consumer_group="detector-test",
            stopping=asyncio.Event(),
            retry_policy=FAST_RETRY,
            publish_timeout_seconds=1,
            metrics=metrics,
        )
        await consumer.run(pipeline)
    assert client.commits == [{PARTITION: 3}]
    # Component scores never share the final-anomaly topic (ADIS-P2-012).
    assert [r.topic for r in sent.sent] == [
        "adis.detector.scores",
        "adis.deadletter",
        "adis.detector.scores",
    ]
    first, again = [deserialize_envelope(r.value) for r in (sent.sent[0], sent.sent[2])]
    assert first.event_id == again.event_id
    assert first.payload["anomaly_score"] == again.payload["anomaly_score"]
    assert first.payload["event_id"] == str(sample(1).event_id)
    assert first.trace_id == "a" * 32
    assert sent.sent[0].key == b"test-host"
    assert metrics.registry.get_sample_value("adis_detector_invalid_vectors_total") == 1


@pytest.mark.parametrize(
    "change",
    [
        {"feature_schema_version": "9.0"},
        {"features": {}},
        {"features": {"failed_logins_1m": "secret"}},
    ],
)
async def test_incompatible_features_are_dead_lettered_without_predictions(
    trained: TrainingResult, change: dict[str, object]
) -> None:
    envelope = sample(1).to_envelope(producer="features", trace_id="a" * 32)
    envelope = envelope.model_copy(update={"payload": {**envelope.payload, **change}})
    sent = FakeProducerClient()
    async with fake_producer(sent) as producer:
        pipeline = DetectorPipeline(
            detector=RuntimeDetector(trained.model),
            producer=producer,
            producer_name="detector",
            consumer_group="detector-test",
            stopping=asyncio.Event(),
            retry_policy=FAST_RETRY,
            publish_timeout_seconds=1,
            metrics=DetectorMetrics(),
        )
        await pipeline([record_of(envelope=envelope)])
    assert [r.topic for r in sent.sent] == ["adis.deadletter"]
    assert all(b"secret" not in value for _, value in sent.sent[0].headers)


async def test_model_failure_leaves_offsets_uncommitted(trained: TrainingResult) -> None:
    client = FakeConsumerClient(batches=[{PARTITION: [record_of()]}], assigned={PARTITION})
    consumer = KafkaBatchConsumer(lambda: client, topics=[Topic.FEATURES], group_id="detector-test")
    sent = FakeProducerClient()
    async with fake_producer(sent) as producer:
        runtime = RuntimeDetector(trained.model)
        pipeline = DetectorPipeline(
            detector=runtime,
            producer=producer,
            producer_name="detector",
            consumer_group="detector-test",
            stopping=asyncio.Event(),
            retry_policy=FAST_RETRY,
            publish_timeout_seconds=1,
            metrics=DetectorMetrics(),
        )
        with (
            patch.object(runtime, "detect", side_effect=InvalidScoreError("model failed")),
            pytest.raises(InvalidScoreError),
        ):
            await consumer.run(pipeline)
    assert client.commits == []
    assert sent.sent == []
    assert client.stopped == 1


async def test_broker_outage_is_retried_without_early_commit(trained: TrainingResult) -> None:
    client = FakeConsumerClient(batches=[{PARTITION: [record_of()]}], assigned={PARTITION})
    consumer = KafkaBatchConsumer(lambda: client, topics=[Topic.FEATURES], group_id="detector-test")
    client.on_drained = consumer.request_stop
    sent = FakeProducerClient()
    metrics = DetectorMetrics()
    async with fake_producer(sent) as producer:
        pipeline = DetectorPipeline(
            detector=RuntimeDetector(trained.model),
            producer=producer,
            producer_name="detector",
            consumer_group="detector-test",
            stopping=asyncio.Event(),
            retry_policy=FAST_RETRY,
            publish_timeout_seconds=1,
            metrics=metrics,
        )
        original = producer.publish
        attempts = 0

        async def intermittent(*args: object, **kwargs: object) -> object:
            nonlocal attempts
            attempts += 1
            if attempts == 1:
                assert client.commits == []
                raise OSError("broker down")
            return await original(*args, **kwargs)  # type: ignore[arg-type]

        with patch.object(producer, "publish", side_effect=intermittent):
            await consumer.run(pipeline)
    assert attempts == 2
    assert client.commits == [{PARTITION: 1}]
    assert len(sent.sent) == 1
    assert metrics.registry.get_sample_value("adis_detector_publish_retries_total") == 1


async def test_service_loads_once_runs_and_cleans_up(
    tmp_path: Path, trained: TrainingResult
) -> None:
    store = LocalArtifactStore(tmp_path)
    await store.write("test-v1", serialize_model(trained.model))
    client = FakeConsumerClient(
        batches=[{PARTITION: [record_of(), record_of(2, offset=1)]}], assigned={PARTITION}
    )
    consumer = KafkaBatchConsumer(lambda: client, topics=[Topic.FEATURES], group_id="detector-test")
    client.on_drained = consumer.request_stop
    sent = FakeProducerClient()
    service = DetectorService(
        settings=settings(tmp_path), store=store, consumer=consumer, producer=fake_producer(sent)
    )
    with patch.object(store, "read", wraps=store.read) as read:
        await service.run(asyncio.Event())
    assert read.call_count == 1
    assert len(sent.sent) == 2
    assert client.commits == [{PARTITION: 2}]
    assert sent.stopped == 1
    assert client.stopped == 1
    assert (await service._ready()).status == 503


async def test_missing_model_fails_before_consumption(tmp_path: Path) -> None:
    client = FakeConsumerClient(batches=[])
    sent = FakeProducerClient()
    service = DetectorService(
        settings=settings(tmp_path),
        store=LocalArtifactStore(tmp_path),
        consumer=KafkaBatchConsumer(
            lambda: client, topics=[Topic.FEATURES], group_id="detector-test"
        ),
        producer=fake_producer(sent),
    )
    with pytest.raises(ArtifactMissingError):
        await service.run(asyncio.Event())
    assert client.started == 0
    assert sent.started == 0


@pytest.mark.parametrize("cancel", [False, True])
async def test_shutdown_during_publication_outage_cleans_up_without_commit(
    tmp_path: Path, trained: TrainingResult, cancel: bool
) -> None:
    store = LocalArtifactStore(tmp_path)
    await store.write("test-v1", serialize_model(trained.model))
    client = FakeConsumerClient(batches=[{PARTITION: [record_of()]}], assigned={PARTITION})
    consumer = KafkaBatchConsumer(lambda: client, topics=[Topic.FEATURES], group_id="test-shutdown")
    sent = FakeProducerClient()
    producer = fake_producer(sent)
    service = DetectorService(
        settings=settings(tmp_path), store=store, consumer=consumer, producer=producer
    )
    attempted = asyncio.Event()
    stop = asyncio.Event()

    async def unavailable(*args: object, **kwargs: object) -> object:
        attempted.set()
        raise OSError("broker unavailable")

    with patch.object(producer, "publish", side_effect=unavailable):
        task = asyncio.create_task(service.run(stop))
        try:
            await asyncio.wait_for(attempted.wait(), timeout=5)
            assert (await service._ready()).status == 200
            sent.client.failures.append(OSError("broker unavailable"))
            assert (await service._ready()).status == 503
            if cancel:
                task.cancel()
                with pytest.raises(asyncio.CancelledError):
                    await task
            else:
                stop.set()
                await asyncio.wait_for(task, timeout=5)
        finally:
            if not task.done():
                task.cancel()
            await asyncio.gather(task, return_exceptions=True)
    assert client.commits == []
    assert sent.sent == []
    assert client.stopped == 1
    assert sent.stopped == 1
    assert (await service._ready()).status == 503


def test_an_explicit_model_version_is_required(tmp_path: Path) -> None:
    with pytest.raises(ModelVersionError, match="DETECTOR_MODEL_VERSION"):
        DetectorService.from_settings(
            settings(tmp_path).model_copy(update={"detector_model_version": None})
        )
