"""Phase 2 failure injection with real container outages.

Opt-in with ``TEST_E2E=1`` (plus ``TEST_DATABASE_URL``, ``TEST_KAFKA_BOOTSTRAP_SERVERS``
and ``TEST_REDIS_URL``): the tests stop and restart the PostgreSQL, Kafka and Redis test
containers (``TEST_DATABASE_CONTAINER``, ``TEST_KAFKA_CONTAINER``,
``TEST_REDIS_CONTAINER``).
"""

import asyncio
import os
from collections.abc import Sequence
from datetime import datetime
from uuid import uuid4

import pytest

from apps.api.rate_limit import RedisRateLimiter, TokenBucketRateLimiter
from apps.detector.fusion_service import fusion_service
from apps.detector.settings import FusionServiceSettings
from apps.detector.statistical import StatisticalRuntime
from packages.config import KafkaSettings, RedisSettings, load_settings
from packages.database import Database
from packages.database.models import AnomalyResultRecord
from packages.database.repositories.statistical_history import StatisticalHistoryRepository
from packages.events import EventEnvelope
from packages.features import EventFeatureVector
from packages.features.record import FEATURE_VECTOR_EVENT_TYPE
from packages.kafka import (
    KafkaProducer,
    PublishedRecord,
    RetryPolicy,
    Topic,
    deserialize_envelope,
)
from packages.redis import RedisClient
from packages.statistical.history import DatabaseBaselineSource
from tests.e2e.phase1.infrastructure import Container
from tests.integration.detector.fusion_support import (
    Process,
    about,
    approved_models,
    committed_past,
    feature_record,
    final_messages,
    published_row,
    rows,
    worker_environment,
)
from tests.integration.kafka.helpers import commit_group_offsets, end_offsets, read_until
from tests.services import require_variable

pytestmark = pytest.mark.e2e

HEALTHY_WITHIN_SECONDS = 120.0
# Long enough for a container restart: 30 attempts backing off up to 3 s each.
OUTAGE_RETRIES = RetryPolicy(max_attempts=1, initial_backoff_seconds=0.5, max_backoff_seconds=3.0)


@pytest.fixture(autouse=True)
def opted_in() -> None:
    """These tests stop shared containers: they only run when explicitly requested."""
    require_variable("TEST_E2E", "set TEST_E2E=1: it stops and restarts the test containers")


class Outage:
    """Stop a container once; it is restarted after a delay and awaited until healthy."""

    def __init__(self, container: Container, *, restart_after_seconds: float) -> None:
        self.container = container
        self.restart_after_seconds = restart_after_seconds
        self._restored: asyncio.Task[None] | None = None

    @property
    def started(self) -> bool:
        """Whether the outage began."""
        return self._restored is not None

    async def begin(self) -> None:
        """Stop the container now; it comes back on its own."""
        await self.container.stop()
        self._restored = asyncio.create_task(self._restore())

    async def _restore(self) -> None:
        await asyncio.sleep(self.restart_after_seconds)
        await self.container.start()
        await self.container.wait_healthy(HEALTHY_WITHIN_SECONDS)

    async def finished(self) -> None:
        """Wait until the container is healthy again, restarting it if a test stopped it."""
        if self._restored is not None:
            await self._restored
        elif await self.container.health() != "healthy":
            await self.container.start()
            await self.container.wait_healthy(HEALTHY_WITHIN_SECONDS)


async def test_a_database_outage_during_the_history_read_is_retried_to_one_complete_result(
    migrated_database: Database,
    kafka_settings: KafkaSettings,
    producer: KafkaProducer,
    unique_group: str,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """ADIS-P2-002: PostgreSQL stops exactly while the statistical history is read."""
    postgres = Container(os.environ.get("TEST_DATABASE_CONTAINER", "adis-postgres-test-1"))
    approved = await approved_models(migrated_database)
    worker_environment(monkeypatch, unique_group)
    monkeypatch.setenv("KAFKA_RETRY_INITIAL_BACKOFF_MS", "500")
    monkeypatch.setenv("KAFKA_RETRY_MAX_BACKOFF_MS", "3000")
    settings = load_settings(FusionServiceSettings)
    fusion_group = f"{unique_group}-fusion"
    await commit_group_offsets(
        kafka_settings, fusion_group, await end_offsets(kafka_settings, [Topic.FEATURES])
    )
    feature_start = await end_offsets(kafka_settings, [Topic.FEATURES])
    output_start = await end_offsets(kafka_settings, [Topic.ANOMALIES])
    vector = approved.history[-1]  # a mature host: 20+ spaced samples of history
    outage = Outage(postgres, restart_after_seconds=5)
    history = StatisticalHistoryRepository.history

    async def history_during_outage(
        self: StatisticalHistoryRepository,
        current: EventFeatureVector,
        *,
        since: datetime,
        max_samples: int,
    ) -> list[EventFeatureVector]:
        if current.id == vector.id and not outage.started:
            await outage.begin()  # the database goes away inside the history transaction
        return await history(self, current, since=since, max_samples=max_samples)

    monkeypatch.setattr(StatisticalHistoryRepository, "history", history_during_outage)
    worker = fusion_service(settings, approved.registry, migrated_database)
    stop = asyncio.Event()
    task = asyncio.create_task(worker.run(stop))
    try:
        await producer.publish(
            Topic.FEATURES,
            vector.to_envelope(producer="adis-feature-generator", trace_id="b" * 32),
            key=vector.host_id,
        )
        source = await read_until(
            kafka_settings, feature_start, about(vector.event_id, FEATURE_VECTOR_EVENT_TYPE)
        )
        async with asyncio.timeout(HEALTHY_WITHIN_SECONDS):
            while not outage.started:
                assert not task.done(), "the worker stopped before the outage"
                await asyncio.sleep(0.1)
        await outage.finished()
        await committed_past(kafka_settings, fusion_group, source, [task])

        [message] = await final_messages(kafka_settings, output_start, vector)
        fused = deserialize_envelope(message.value)
        statistical = await StatisticalRuntime(
            DatabaseBaselineSource(migrated_database), settings, log_events=False
        ).detect_async(vector)
        assert fused.payload["degraded"] is False
        assert fused.payload["missing_detectors"] == []
        assert fused.payload["stat_score"] == statistical.statistical_anomaly_score
        assert fused.payload["if_score"] == (
            approved.forest.model.score(vector.to_vector()).anomaly_score
        )
        assert (
            fused.payload["ae_score"] == approved.ae.model.score(vector.to_vector()).anomaly_score
        )
        await published_row(migrated_database, fused.event_id)
        assert await rows(migrated_database) == 1
        registry = worker._metrics.registry
        history_retries = registry.get_sample_value(
            "adis_fusion_detector_failures_total",
            {"detector": "statistical", "reason": "history_retry"},
        )
        assert (history_retries or 0) >= 1
        assert (registry.get_sample_value("adis_fusion_degraded_total") or 0) == 0
        assert (registry.get_sample_value("adis_fusion_database_retries_total") or 0) >= 1
        assert not task.done()
    finally:
        stop.set()
        await outage.finished()
        await asyncio.wait_for(task, timeout=HEALTHY_WITHIN_SECONDS)


async def test_a_kafka_outage_during_final_publication_delivers_one_logical_result(
    migrated_database: Database,
    kafka_settings: KafkaSettings,
    producer: KafkaProducer,
    unique_group: str,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Scenario D: the broker stops just before the saved result is published."""
    kafka = Container(os.environ.get("TEST_KAFKA_CONTAINER", "adis-kafka-1"))
    approved = await approved_models(migrated_database)
    worker_environment(monkeypatch, unique_group)
    vector = approved.history[-1]
    start = await end_offsets(kafka_settings, [Topic.ANOMALIES])
    outage = Outage(kafka, restart_after_seconds=5)
    publish = producer.publish
    saved_before_outage: list[bool] = []

    async def publish_during_outage(
        topic: Topic,
        envelope: EventEnvelope,
        *,
        key: str | None = None,
        headers: Sequence[tuple[str, bytes]] = (),
    ) -> PublishedRecord:
        if topic == Topic.ANOMALIES and not outage.started:
            async with migrated_database.session() as session:
                row = await session.get(AnomalyResultRecord, envelope.event_id)
            saved_before_outage.append(row is not None and row.published_at is None)
            await outage.begin()
        return await publish(topic, envelope, key=key, headers=headers)

    monkeypatch.setattr(producer, "publish", publish_during_outage)
    process = Process(
        approved, migrated_database, producer, retry_policy=OUTAGE_RETRIES, timeout_seconds=30
    )
    try:
        await process.handle([feature_record(vector, 0)])
    finally:
        await outage.finished()

    assert saved_before_outage == [True]  # durable and unpublished when the broker died
    messages = await final_messages(kafka_settings, start, vector)
    assert messages, "the saved result was never delivered"
    assert len({message.value for message in messages}) == 1  # one logical result
    row = await published_row(migrated_database, deserialize_envelope(messages[0].value).event_id)
    assert row.published_at is not None
    assert await rows(migrated_database) == 1


async def test_a_redis_restart_falls_back_to_local_limits_and_recovers(
    redis_settings: RedisSettings,
) -> None:
    """Redis is transient state only: an outage degrades rate limiting, never requests."""
    redis = Container(os.environ.get("TEST_REDIS_CONTAINER", "adis-redis-1"))
    client = RedisClient.from_settings(redis_settings, namespace=f"e2e-{uuid4().hex[:8]}")
    fallbacks: list[None] = []
    limiter = RedisRateLimiter(
        client,
        capacity=5,
        window_seconds=30,
        fallback=TokenBucketRateLimiter(capacity=5, window_seconds=30),
        on_fallback=lambda: fallbacks.append(None),
    )
    outage = Outage(redis, restart_after_seconds=0)
    try:
        before = await limiter.acquire("agent-a", 1)
        assert (before.allowed, fallbacks) == (True, [])

        await redis.stop()
        during = await limiter.acquire("agent-a", 1)
        assert during.allowed
        assert fallbacks == [None]
        assert (await client.health_check()).healthy is False

        await redis.start()
        await redis.wait_healthy(HEALTHY_WITHIN_SECONDS)
        async with asyncio.timeout(HEALTHY_WITHIN_SECONDS):
            while True:  # the client reconnects on its own
                if (await client.health_check()).healthy:
                    break
                await asyncio.sleep(0.5)
        after = await limiter.acquire("agent-a", 1)
        assert after.allowed
        assert fallbacks == [None]  # Redis serves the limiter again
    finally:
        await outage.finished()
        await client.close()
