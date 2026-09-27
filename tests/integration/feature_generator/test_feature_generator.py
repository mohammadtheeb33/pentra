"""The feature generator against a real broker and a real database."""

import asyncio
from collections.abc import Awaitable, Callable, Sequence
from datetime import UTC, datetime, timedelta
from typing import Final
from uuid import UUID, uuid4

import pytest
from sqlalchemy import select

from apps.feature_generator.service import FeatureGeneratorService
from apps.feature_generator.settings import FeatureGeneratorServiceSettings
from packages.config import KafkaSettings, load_settings
from packages.database import Database
from packages.database.models import FeatureVectorRecord
from packages.database.repositories import SecurityEventRepository
from packages.events.canonical import AnyCanonicalEvent, parse_canonical_event, to_envelope
from packages.features import (
    EventFeatureVector,
    ObservationPoint,
    extract_feature_vector,
)
from packages.kafka import KafkaProducer, Topic, deserialize_envelope
from packages.kafka.consumer import ConsumerRecordLike
from tests.integration.kafka.helpers import (
    WAIT_SECONDS,
    commit_group_offsets,
    end_offsets,
    read_from,
)
from tests.unit.events.canonical.samples import authentication, network, process

pytestmark = pytest.mark.integration

SETTLE_SECONDS: Final = 1.0


def _settings(monkeypatch: pytest.MonkeyPatch, group: str) -> FeatureGeneratorServiceSettings:
    monkeypatch.setenv("FEATURE_GENERATOR_CONSUMER_GROUP", group)
    monkeypatch.setenv("FEATURE_GENERATOR_POLL_TIMEOUT_MS", "200")
    monkeypatch.setenv("FEATURE_GENERATOR_ALLOWED_LATENESS_SECONDS", "0.5")
    monkeypatch.setenv("FEATURE_GENERATOR_RETRY_INITIAL_BACKOFF_SECONDS", "0.05")
    monkeypatch.setenv("FEATURE_GENERATOR_RETRY_MAX_BACKOFF_SECONDS", "0.5")
    monkeypatch.setenv("FEATURE_GENERATOR_HEALTH_PORT", "0")
    return load_settings(FeatureGeneratorServiceSettings)


def _events(host: str) -> tuple[list[AnyCanonicalEvent], list[AnyCanonicalEvent]]:
    """(history stored before the test, events stored and streamed now) for ``host``."""
    base = datetime.now(UTC).replace(microsecond=0) - timedelta(minutes=2)

    def at(
        seconds: float, builder: Callable[..., dict[str, object]], **fields: object
    ) -> AnyCanonicalEvent:
        moment = base + timedelta(seconds=seconds)
        document = builder(
            host_id=host,
            timestamp=moment.isoformat(),
            received_at=(moment + timedelta(seconds=1)).isoformat(),
            **fields,
        )
        return parse_canonical_event(document)

    history = [
        at(-120, authentication, src_ip="198.51.100.4"),
        at(-60, network, dst_port=22, bytes_sent=500),
    ]
    streamed = [
        *(at(i, authentication, src_ip=f"203.0.113.{i}") for i in range(1, 7)),
        at(8, authentication, success=True, failure_reason=None),
        at(9, network, dst_port=22, bytes_sent=4_000, bytes_received=90_000),
        at(10, network, dst_port=3389, protocol="tcp"),
        at(11, process, process_name="bash"),
    ]
    return history, streamed


async def _store(database: Database, events: Sequence[AnyCanonicalEvent]) -> None:
    async with database.transaction() as session:
        await SecurityEventRepository(session).store_events_batch(list(events))


async def _vectors(database: Database, host: str) -> dict[UUID, dict[str, object]]:
    async with database.session() as session:
        rows = await session.execute(
            select(FeatureVectorRecord.event_id, FeatureVectorRecord.features).where(
                FeatureVectorRecord.host_id == host
            )
        )
        return {event_id: dict(features) for event_id, features in rows}


Condition = Callable[[FeatureGeneratorService], Awaitable[bool]]


async def _run_until(
    settings: FeatureGeneratorServiceSettings, done: Condition
) -> FeatureGeneratorService:
    """Run a feature generator until ``done(service)`` holds, then stop it."""
    service = FeatureGeneratorService.from_settings(settings)
    stop = asyncio.Event()
    running = asyncio.create_task(service.run(stop))
    try:
        async with asyncio.timeout(WAIT_SECONDS):
            while not await done(service):
                if running.done():
                    running.result()  # surface a crash
                await asyncio.sleep(0.2)
        await asyncio.sleep(SETTLE_SECONDS)
    finally:
        stop.set()
        await asyncio.wait_for(running, timeout=WAIT_SECONDS)
    return service


async def _publish(producer: KafkaProducer, events: Sequence[AnyCanonicalEvent]) -> None:
    for event in events:
        await producer.publish(
            Topic.SECURITY_EVENTS, to_envelope(event, producer="adis-normalizer"), key=event.host_id
        )


def _vector_event(record: ConsumerRecordLike, host: str) -> UUID | None:
    envelope = deserialize_envelope(record.value)
    vector = EventFeatureVector.from_envelope(envelope)
    return vector.event_id if vector.host_id == host else None


async def test_every_event_gets_its_exact_vector_stored_and_published(
    monkeypatch: pytest.MonkeyPatch,
    kafka_settings: KafkaSettings,
    producer: KafkaProducer,
    migrated_database: Database,
    unique_group: str,
) -> None:
    host = f"it-{uuid4().hex[:10]}"
    history, streamed = _events(host)
    await commit_group_offsets(
        kafka_settings, unique_group, await end_offsets(kafka_settings, [Topic.SECURITY_EVENTS])
    )
    output_start = await end_offsets(kafka_settings, [Topic.FEATURES])
    await _store(migrated_database, [*history, *streamed])  # the normalizer stores first
    await _publish(producer, streamed)

    async def all_scored(_: FeatureGeneratorService) -> bool:
        return len(await _vectors(migrated_database, host)) == len(streamed)

    service = await _run_until(_settings(monkeypatch, unique_group), all_scored)

    everything = [*history, *streamed]
    stored = await _vectors(migrated_database, host)
    for event in streamed:
        expected = extract_feature_vector(everything, ObservationPoint.for_event(event))
        assert stored[event.event_id] == expected.feature_values()
    # The sixth failed login counts the stored history too: one failed login from
    # 198.51.100.4 and a flow from 10.0.0.5, loaded when the host was first seen.
    last = stored[streamed[5].event_id]
    assert (last["failed_logins_5m"], last["unique_source_ips_5m"]) == (7, 8)
    assert service.pipeline.stats.warmups == 1
    assert service.pipeline.stats.late_events == 0
    published = await read_from(
        kafka_settings, output_start, lambda record: _vector_event(record, host) is not None
    )
    assert sorted(str(_vector_event(record, host)) for record in published) == sorted(
        str(event.event_id) for event in streamed
    )


async def test_replaying_the_input_recomputes_identical_vectors(
    monkeypatch: pytest.MonkeyPatch,
    kafka_settings: KafkaSettings,
    producer: KafkaProducer,
    migrated_database: Database,
    unique_group: str,
) -> None:
    host = f"it-{uuid4().hex[:10]}"
    history, streamed = _events(host)
    start = await end_offsets(kafka_settings, [Topic.SECURITY_EVENTS])
    await commit_group_offsets(kafka_settings, unique_group, start)
    # The replay group re-reads everything from where this test began.
    await commit_group_offsets(kafka_settings, f"{unique_group}-replay", start)
    await _store(migrated_database, [*history, *streamed])
    await _publish(producer, streamed)

    async def all_scored(_: FeatureGeneratorService) -> bool:
        return len(await _vectors(migrated_database, host)) == len(streamed)

    async def all_recomputed(service: FeatureGeneratorService) -> bool:
        return service.pipeline.stats.duplicates >= len(streamed)

    await _run_until(_settings(monkeypatch, unique_group), all_scored)
    first = await _vectors(migrated_database, host)
    replay = await _run_until(_settings(monkeypatch, f"{unique_group}-replay"), all_recomputed)

    assert await _vectors(migrated_database, host) == first
    assert replay.pipeline.stats.conflicts == 0
    assert replay.pipeline.stats.stored == 0
