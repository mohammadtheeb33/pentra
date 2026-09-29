"""Independent statistical Kafka output, retries, readiness and bounded observability."""

import asyncio
from unittest.mock import patch

import pytest
from pydantic import SecretStr, ValidationError

from apps.detector.metrics import DetectorMetrics
from apps.detector.pipeline import DetectorPipeline
from apps.detector.service import DetectorService
from apps.detector.settings import StatisticalServiceSettings
from apps.detector.statistical import StatisticalRuntime
from packages.config import StatisticalSettings
from packages.features import EventFeatureVector, FeatureVector
from packages.kafka import KafkaBatchConsumer, Topic, deserialize_envelope
from packages.statistical.errors import BaselineSourceNotCommittedError, BaselineUnavailableError
from tests.unit.detection.test_service import FAST_RETRY, PARTITION, record_of
from tests.unit.kafka.fakes import (
    ConsumerRecord,
    FakeConsumerClient,
    FakeProducerClient,
    fake_producer,
)
from tests.unit.log_capture import JsonLogCapture
from tests.unit.statistical.samples import history, point, record


class MemoryHistory:
    """History source with explicit availability injection; never substitutes missing data."""

    def __init__(self, points: list[FeatureVector] | None = None) -> None:
        self.points = history() if points is None else points
        self.unavailable = False
        self.calls = 0
        self.called = asyncio.Event()

    async def load(
        self, current: EventFeatureVector, *, history_seconds: int, max_samples: int
    ) -> list[FeatureVector]:
        self.calls += 1
        self.called.set()
        if self.unavailable:
            raise BaselineUnavailableError("history unavailable")
        return self.points

    async def healthy(self) -> bool:
        return not self.unavailable


async def test_independent_result_ids_explanations_and_observability(
    json_logs: JsonLogCapture,
) -> None:
    metrics = DetectorMetrics("statistical")
    source = MemoryHistory()
    runtime = StatisticalRuntime(source, StatisticalSettings(_env_file=None), metrics=metrics)
    current = record(point(value=80))
    first, replay = await runtime.detect_async(current), await runtime.detect_async(current)
    assert first.id == replay.id
    assert first.statistical_anomaly_score == 1
    assert first.host_id == current.host_id
    envelope = first.to_envelope(producer="statistics", trace_id="a" * 32)
    assert envelope.event_type == "detector.statistical_scored"
    assert "anomaly_score" not in envelope.payload
    assert "isolation_forest_score" not in envelope.payload
    assert len(first.model_dump_json()) < 10_000
    assert (
        metrics.registry.get_sample_value(
            "adis_statistical_inferences_total", {"outcome": "scored"}
        )
        == 2
    )
    assert metrics.registry.get_sample_value("adis_statistical_history_size_count") == 2
    logged = json_logs.with_message("statistical feature vector scored")[0]
    assert logged["detector"] == "statistical"
    assert logged["feature_vector_id"] == str(current.id)
    assert logged["host_id"] == current.host_id
    assert logged["score"] == 1
    assert logged["history_size"] == 25
    assert logged["insufficient_history"] is False
    assert "bytes_sent_5m" not in json_logs.text
    assert "baseline_mean" not in json_logs.text
    source.points = history(value=80)
    revised = await runtime.detect_async(current)
    assert revised.id != first.id
    assert revised.statistical_score == 0


async def test_cold_host_is_ready_but_output_says_insufficient_history() -> None:
    metrics = DetectorMetrics("statistical")
    runtime = StatisticalRuntime(
        MemoryHistory([]), StatisticalSettings(_env_file=None), metrics=metrics
    )
    result = await runtime.detect_async(record(point(value=80)))
    assert await runtime.healthy()
    assert result.insufficient_history
    assert result.statistical_score == 0
    assert (
        metrics.registry.get_sample_value(
            "adis_statistical_inferences_total", {"outcome": "insufficient_history"}
        )
        == 1
    )


async def test_database_unavailable_is_not_a_zero_prediction_and_readiness_recovers() -> None:
    source = MemoryHistory()
    runtime = StatisticalRuntime(source, StatisticalSettings(_env_file=None))
    source.unavailable = True
    with pytest.raises(BaselineUnavailableError):
        await runtime.detect_async(record(point()))
    assert not await runtime.healthy()
    source.unavailable = False
    await runtime.detect_async(record(point()))
    assert await runtime.healthy()


async def test_statistical_pipeline_retries_history_then_publishes_independently() -> None:
    vector = record(point(value=80))
    event = record_of(envelope=vector.to_envelope(producer="features", trace_id="a" * 32))
    client = FakeConsumerClient(
        batches=[
            {
                PARTITION: [
                    event,
                    record_of(
                        offset=1,
                        envelope=vector.to_envelope(producer="features", trace_id="a" * 32),
                    ),
                ]
            }
        ],
        assigned={PARTITION},
    )
    consumer = KafkaBatchConsumer(lambda: client, topics=[Topic.FEATURES], group_id="stat-test")
    client.on_drained = consumer.request_stop
    source = MemoryHistory()
    runtime = StatisticalRuntime(source, StatisticalSettings(_env_file=None))
    original = source.load
    attempts = 0

    async def intermittent(
        current: EventFeatureVector, *, history_seconds: int, max_samples: int
    ) -> list[FeatureVector]:
        nonlocal attempts
        attempts += 1
        if attempts == 1:
            assert client.commits == []
            raise BaselineUnavailableError("feature transaction not yet visible")
        return await original(current, history_seconds=history_seconds, max_samples=max_samples)

    sent = FakeProducerClient()
    metrics = DetectorMetrics("statistical")
    async with fake_producer(sent) as producer:
        pipeline = DetectorPipeline(
            detector=runtime,
            producer=producer,
            producer_name="stat-test",
            consumer_group="stat-test",
            stopping=asyncio.Event(),
            retry_policy=FAST_RETRY,
            publish_timeout_seconds=1,
            metrics=metrics,
        )
        with patch.object(source, "load", side_effect=intermittent):
            await consumer.run(pipeline)
    assert client.commits == [{PARTITION: 2}]
    outputs = [deserialize_envelope(item.value) for item in sent.sent]
    assert len(outputs) == 2
    assert outputs[0].event_id == outputs[1].event_id
    assert all(item.event_type == "detector.statistical_scored" for item in outputs)
    assert outputs[0].trace_id == "a" * 32
    assert metrics.registry.get_sample_value("adis_statistical_history_retries_total") == 1


@pytest.mark.parametrize("cancel", [False, True])
async def test_unavailable_history_shutdown_never_commits_or_deadletters(cancel: bool) -> None:
    source = MemoryHistory()
    source.unavailable = True
    settings = StatisticalServiceSettings(
        _env_file=None,
        supabase_db_url=SecretStr("postgresql://test:fake@127.0.0.1/test"),
        statistical_health_port=0,
        detector_health_port=0,
    )
    client = FakeConsumerClient(
        batches=[
            {
                PARTITION: [
                    record_of(
                        envelope=record(point()).to_envelope(producer="features", trace_id="a" * 32)
                    )
                ]
            }
        ],
        assigned={PARTITION},
    )
    consumer = KafkaBatchConsumer(lambda: client, topics=[Topic.FEATURES], group_id="stat-test")
    sent = FakeProducerClient()

    async def load() -> StatisticalRuntime:
        return StatisticalRuntime(source, settings)

    service = DetectorService(
        settings=settings, store=None, consumer=consumer, producer=fake_producer(sent), loader=load
    )
    service._retry = FAST_RETRY
    stop = asyncio.Event()
    task = asyncio.create_task(service.run(stop))
    try:
        await asyncio.wait_for(source.called.wait(), timeout=5)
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


def _feature_record(offset: int, *, minutes: float = 0, value: int = 2) -> ConsumerRecord:
    vector = record(point(minutes, value=value))
    return record_of(
        offset=offset, envelope=vector.to_envelope(producer="features", trace_id="a" * 32)
    )


async def test_corrupt_history_quarantines_without_misclassifying_valid_input() -> None:
    """ADIS-P2-004: invalid host history never crash-loops the worker or blocks others."""
    source = MemoryHistory([point(-200).model_copy(update={"event_rate": float("nan")})])
    runtime = StatisticalRuntime(source, StatisticalSettings(_env_file=None))
    sent = FakeProducerClient()
    metrics = DetectorMetrics("statistical")
    async with fake_producer(sent) as producer:
        pipeline = DetectorPipeline(
            detector=runtime,
            producer=producer,
            producer_name="stat-test",
            consumer_group="stat-test",
            stopping=asyncio.Event(),
            retry_policy=FAST_RETRY,
            publish_timeout_seconds=1,
            metrics=metrics,
        )
        await pipeline([_feature_record(0)])
    [quarantined] = sent.sent
    assert quarantined.topic == "adis.deadletter"
    headers = dict(quarantined.headers)
    assert headers["adis-dlq-error-type"] == b"BaselineIntegrityError"
    assert quarantined.value == _feature_record(0).value  # replayable original bytes
    assert metrics.invalid._value.get() == 0  # valid input is not called invalid
    assert (
        metrics.registry.get_sample_value(
            "adis_statistical_quarantined_total", {"reason": "history_integrity_failure"}
        )
        == 1
    )


class NeverCommitted(MemoryHistory):
    """The first vector never becomes visible; every other one is scored."""

    def __init__(self, orphan: EventFeatureVector) -> None:
        super().__init__()
        self.orphan = orphan
        self.orphan_attempts = 0

    async def load(
        self, current: EventFeatureVector, *, history_seconds: int, max_samples: int
    ) -> list[FeatureVector]:
        if current.id == self.orphan.id:
            self.orphan_attempts += 1
            raise BaselineSourceNotCommittedError("current feature vector is not committed")
        return await super().load(current, history_seconds=history_seconds, max_samples=max_samples)


async def test_a_vector_that_never_becomes_visible_is_quarantined_after_a_bounded_wait() -> None:
    orphan = EventFeatureVector.from_envelope(deserialize_envelope(_feature_record(0).value))
    source = NeverCommitted(orphan)
    runtime = StatisticalRuntime(source, StatisticalSettings(_env_file=None))
    ticks = iter(range(0, 10_000, 60))  # one minute per clock reading
    sent = FakeProducerClient()
    metrics = DetectorMetrics("statistical")
    async with fake_producer(sent) as producer:
        pipeline = DetectorPipeline(
            detector=runtime,
            producer=producer,
            producer_name="stat-test",
            consumer_group="stat-test",
            stopping=asyncio.Event(),
            retry_policy=FAST_RETRY,
            publish_timeout_seconds=1,
            metrics=metrics,
            source_commit_timeout_seconds=300,
            clock=lambda: float(next(ticks)),
        )
        await pipeline([_feature_record(0), _feature_record(1, minutes=1, value=80)])
    assert [item.topic for item in sent.sent] == ["adis.deadletter", "adis.detector.scores"]
    assert dict(sent.sent[0].headers)["adis-dlq-error-type"] == b"BaselineSourceNotCommittedError"
    assert source.orphan_attempts == 6  # waited 300 s (clock readings 0..300), then gave up
    assert metrics.registry.get_sample_value("adis_statistical_history_retries_total") == 5
    assert (
        metrics.registry.get_sample_value(
            "adis_statistical_quarantined_total", {"reason": "source_not_committed"}
        )
        == 1
    )
    scored = deserialize_envelope(sent.sent[1].value)
    assert scored.event_type == "detector.statistical_scored"


def test_statistical_group_cannot_compete_with_isolation_forest() -> None:
    with pytest.raises(ValidationError, match="must differ"):
        StatisticalServiceSettings(
            _env_file=None,
            supabase_db_url=SecretStr("postgresql://test:fake@127.0.0.1/test"),
            statistical_consumer_group="adis-detector",
        )
