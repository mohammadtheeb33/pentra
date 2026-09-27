"""Consumer, pipeline, producer and health listener working together (in memory)."""

import asyncio
import json
from pathlib import Path

import pytest

from apps.feature_generator import __main__ as cli
from apps.feature_generator.metrics import FeatureGeneratorMetrics
from apps.feature_generator.pipeline import FeatureGenerationPipeline
from apps.feature_generator.publisher import KafkaFeatureVectorPublisher
from apps.feature_generator.service import FeatureGeneratorService
from apps.feature_generator.settings import FeatureGeneratorServiceSettings
from packages.config import DatabaseSettings
from packages.database import Database
from packages.features import FEATURE_VECTOR_EVENT_TYPE, EventFeatureVector
from packages.kafka import (
    DeadLetterPublisher,
    KafkaBatchConsumer,
    KafkaProducer,
    Topic,
    deserialize_envelope,
)
from tests.unit.feature_generator.fakes import (
    GROUP,
    TOPIC,
    FakeClock,
    MemoryFeatureStore,
    record_of,
)
from tests.unit.features.timeline import login
from tests.unit.kafka.fakes import FakeConsumerClient, FakeProducerClient, fake_producer
from tests.unit.log_capture import JsonLogCapture
from tests.unit.normalizer.fakes import FAST_RETRIES, transient_error

PARTITION = (TOPIC, 0)


def _pipeline(
    store: MemoryFeatureStore,
    producer: KafkaProducer,
    stopping: asyncio.Event,
    *,
    metrics: FeatureGeneratorMetrics | None = None,
) -> FeatureGenerationPipeline:
    return FeatureGenerationPipeline(
        store=store,
        publisher=KafkaFeatureVectorPublisher(
            producer, producer_name="adis-feature-generator", timeout_seconds=1
        ),
        dead_letter=DeadLetterPublisher(producer),
        consumer_group=GROUP,
        retry_policy=FAST_RETRIES,
        stopping=stopping,
        allowed_lateness_seconds=0,
        history_slack_seconds=300,
        idle_host_seconds=900,
        metrics=metrics,
        clock=FakeClock(),
    )


def _consumer(client: FakeConsumerClient) -> KafkaBatchConsumer:
    return KafkaBatchConsumer(
        lambda: client, topics=[Topic.SECURITY_EVENTS], group_id=GROUP, idle_calls=True
    )


async def test_vectors_are_published_to_adis_features_and_offsets_committed() -> None:
    event = login()
    client = FakeConsumerClient(
        batches=[{PARTITION: [record_of(event, offset=0), record_of(b"junk", offset=1)]}],
        assigned={PARTITION},
    )
    consumer = _consumer(client)
    client.on_drained = consumer.request_stop
    producer_client = FakeProducerClient()

    async with fake_producer(producer_client) as producer:
        await consumer.run(_pipeline(MemoryFeatureStore(), producer, asyncio.Event()))

    [vector_record, dead_letter] = producer_client.sent
    assert (vector_record.topic, dead_letter.topic) == ("adis.features", "adis.deadletter")
    assert vector_record.key == b"web-1"
    envelope = deserialize_envelope(vector_record.value)
    assert envelope.event_type == FEATURE_VECTOR_EVENT_TYPE
    assert envelope.trace_id == event.trace_id
    assert EventFeatureVector.from_envelope(envelope).event_id == event.event_id
    assert client.commits == [{PARTITION: 2}]


async def test_offsets_are_not_committed_while_vectors_cannot_be_stored() -> None:
    client = FakeConsumerClient(
        batches=[{PARTITION: [record_of(login(), offset=0)]}], assigned={PARTITION}
    )
    consumer = _consumer(client)
    store = MemoryFeatureStore(failures=[transient_error()] * 100_000)
    stopping = asyncio.Event()

    async def shut_down_soon() -> None:
        await asyncio.sleep(0.05)
        stopping.set()
        consumer.request_stop()

    async with fake_producer(FakeProducerClient()) as producer:
        stopper = asyncio.create_task(shut_down_soon())
        await consumer.run(_pipeline(store, producer, stopping))
        await stopper

    assert client.commits == []
    assert store.vectors == {}


def _database() -> Database:
    settings = DatabaseSettings.model_validate(
        {"supabase_db_url": "postgresql://adis:unused@127.0.0.1:1/adis"}
    )
    return Database.from_settings(settings)  # connects lazily; never used here


async def test_service_runs_until_stopped_then_shuts_down(json_logs: JsonLogCapture) -> None:
    client = FakeConsumerClient(
        batches=[{PARTITION: [record_of(login(), offset=0)]}], assigned={PARTITION}
    )
    producer_client = FakeProducerClient()
    stopping = asyncio.Event()
    producer = fake_producer(producer_client)
    service = FeatureGeneratorService(
        consumer=_consumer(client),
        pipeline=_pipeline(MemoryFeatureStore(), producer, stopping),
        producer=producer,
        database=_database(),
        stopping=stopping,
    )
    stop = asyncio.Event()
    client.on_drained = stop.set

    await asyncio.wait_for(service.run(stop), timeout=5)

    assert client.commits == [{PARTITION: 1}]
    assert stopping.is_set()
    assert (producer_client.started, producer_client.stopped) == (1, 1)
    [summary] = json_logs.with_message("feature generator stopped")
    assert (summary["stored"], summary["pending"]) == (1, 0)


async def test_health_and_metrics_are_served() -> None:
    metrics = FeatureGeneratorMetrics()
    producer = fake_producer(FakeProducerClient())
    stopping = asyncio.Event()
    service = FeatureGeneratorService(
        consumer=_consumer(FakeConsumerClient(batches=[])),
        pipeline=_pipeline(MemoryFeatureStore(), producer, stopping, metrics=metrics),
        producer=producer,
        database=_database(),
        stopping=stopping,
        metrics=metrics,
        health_host="127.0.0.1",
    )

    health = await service._health()
    ready = await service._ready()
    page = await service._metrics_page()

    assert (health.status, json.loads(health.body)) == (200, {"status": "ok"})
    assert ready.status == 503  # nothing is connected
    assert json.loads(ready.body)["checks"] == {
        "kafka_consumer": "unavailable",
        "kafka_producer": "unavailable",
        "database": "unavailable",
    }
    assert page.status == 200
    assert b"adis_feature_generator_pending_events" in page.body


def test_missing_configuration_exits_with_code_2(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.chdir(tmp_path)  # no .env
    monkeypatch.delenv("SUPABASE_DB_URL", raising=False)
    monkeypatch.setenv("APP_ENV", "development")

    assert cli.main() == cli.EXIT_CONFIGURATION


def test_service_is_wired_from_settings(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.chdir(tmp_path)
    settings = FeatureGeneratorServiceSettings.model_validate(
        {
            "app_name": "adis-feature-generator",
            "supabase_db_url": "postgresql://adis:unused@127.0.0.1:1/adis",
            "feature_generator_consumer_group": "adis-feature-generator-7",
            "feature_generator_max_attempts": 5,
            "feature_generator_allowed_lateness_seconds": 12,
        }
    )

    service = FeatureGeneratorService.from_settings(settings)  # connects to nothing yet

    assert service.pipeline.stats.records == 0
    assert service._consumer.group_id == "adis-feature-generator-7"
    assert service._consumer._idle_calls is True
    assert service.pipeline._retry_policy.max_attempts == 5
    assert service.pipeline._lateness_seconds == 12
