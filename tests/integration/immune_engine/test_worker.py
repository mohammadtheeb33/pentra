"""The immune worker with real Kafka and PostgreSQL: authoritative input, replay, recovery."""

import asyncio
import contextlib
import json
import logging
import re
import socket
from collections.abc import Iterable
from datetime import UTC, datetime
from typing import Any

import pytest
from aiokafka import AIOKafkaProducer, TopicPartition
from sqlalchemy import select, text

from apps.immune_engine.pipeline import ImmuneRetryExhaustedError
from apps.immune_engine.processor import ImmuneProcessor, Outcome
from apps.immune_engine.service import ImmuneService
from apps.immune_engine.settings import ImmuneServiceSettings
from packages.config import KafkaSettings, load_settings
from packages.database import Database
from packages.database.models import (
    AnomalyResultRecord,
    ImmuneMemoryEncounterRecord,
    PolicyDecisionRecord,
    ThreatRecord,
)
from packages.database.repositories import ImmuneMemoryRepository, ThreatRepository
from packages.events import EventEnvelope
from packages.fusion.contracts import FusionResult
from packages.immune.intake import FinalAnomaly
from packages.kafka import KafkaProducer, Topic, deserialize_envelope
from packages.model_registry.errors import IntegrityError, NoActiveModelError
from packages.response import ResponsePolicy
from packages.threats import ThreatStatus
from tests.integration.immune_engine.support import count, stored
from tests.integration.immune_memory.support import open_threat
from tests.integration.kafka.helpers import (
    commit_group_offsets,
    committed_offsets,
    end_offsets,
    read_from,
)
from tests.unit.fusion.helpers import results

pytestmark = pytest.mark.integration
NOW = datetime(2026, 9, 27, 12, 0, tzinfo=UTC)
WAIT_SECONDS = 60.0


def worker_settings(
    monkeypatch: pytest.MonkeyPatch, group: str, **extra: str
) -> ImmuneServiceSettings:
    for name, value in {
        "IMMUNE_CONSUMER_GROUP": group,
        "IMMUNE_HEALTH_PORT": "0",
        "IMMUNE_POLL_TIMEOUT_MS": "100",
        **extra,
    }.items():
        monkeypatch.setenv(name, value)
    return load_settings(ImmuneServiceSettings)


async def envelope_of(database: Database, anomaly_id: Any) -> EventEnvelope:  # noqa: ANN401
    async with database.session() as session:
        row = await session.get(AnomalyResultRecord, anomaly_id)
    assert row is not None
    return FusionResult.model_validate(row.payload).to_envelope(
        producer="adis-fusion", trace_id="a" * 32
    )


async def send_raw(settings: KafkaSettings, values: Iterable[bytes]) -> None:
    raw = AIOKafkaProducer(bootstrap_servers=settings.kafka_bootstrap_servers)
    await raw.start()
    try:
        for value in values:
            await raw.send_and_wait(Topic.ANOMALIES.value, value, key=b"h1")
    finally:
        await raw.stop()


async def run_until_committed(
    service: ImmuneService, settings: KafkaSettings, group: str, ends: dict[TopicPartition, int]
) -> None:
    """Run the worker until the group committed every partition up to ``ends``."""
    stop = asyncio.Event()
    task = asyncio.create_task(service.run(stop))
    try:
        async with asyncio.timeout(WAIT_SECONDS):
            while True:
                if task.done():
                    task.result()
                    pytest.fail("the immune worker stopped")
                committed = await committed_offsets(settings, group, list(ends))
                if all((committed[p] or 0) >= offset for p, offset in ends.items()):
                    return
                await asyncio.sleep(0.2)
    finally:
        stop.set()
        await asyncio.wait_for(task, timeout=WAIT_SECONDS)


async def prepare(settings: KafkaSettings, group: str) -> dict[TopicPartition, int]:
    """Start the group at the current end of adis.anomalies; return dead-letter starts."""
    await commit_group_offsets(settings, group, await end_offsets(settings, [Topic.ANOMALIES]))
    return await end_offsets(settings, [Topic.DEADLETTER])


async def test_only_final_fused_anomalies_enter_phase_3(
    migrated_database: Database,
    kafka_settings: KafkaSettings,
    producer: KafkaProducer,
    unique_group: str,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Section A of the Phase 3 audit: final anomaly in, component scores and junk out."""
    settings = worker_settings(monkeypatch, unique_group)
    anomaly = await stored(migrated_database, host="h1", at=NOW, score=0.9)
    final = await envelope_of(migrated_database, anomaly.anomaly_id)
    components = [
        result.to_envelope(producer="adis-detector", trace_id="b" * 32)
        for result in results(anomaly.vector, (0.9, 0.9, 0.9)).values()
    ]
    wrong_type = final.model_copy(update={"event_type": "detector.anomaly_scored"})
    wrong_version = final.model_copy(update={"event_version": 2})
    out_of_range = final.model_copy(
        update={"payload": {**final.payload, "final_anomaly_score": 1.5}}
    )
    not_a_number = json.dumps(
        {
            **final.model_dump(mode="json"),
            "payload": {**final.payload, "final_anomaly_score": "NaN"},
        }
    ).encode()
    dead_letters = await prepare(kafka_settings, unique_group)

    await producer.publish(Topic.ANOMALIES, final, key="h1")
    for envelope in (*components, wrong_type, wrong_version, out_of_range):
        await producer.publish(Topic.ANOMALIES, envelope, key="h1")
    await send_raw(kafka_settings, [b"not an envelope", not_a_number])
    service = ImmuneService.from_settings(settings, migrated_database)
    await run_until_committed(
        service, kafka_settings, unique_group, await end_offsets(kafka_settings, [Topic.ANOMALIES])
    )

    assert await count(migrated_database, PolicyDecisionRecord) == 1
    assert await count(migrated_database, ThreatRecord) == 1
    registry = service.metrics.registry
    rejected = {
        reason: registry.get_sample_value("adis_immune_rejected_total", {"reason": reason})
        for reason in (
            "component_score",
            "wrong_event_type",
            "unsupported_version",
            "invalid_result",
            "undecodable",
        )
    }
    assert rejected == {
        "component_score": 3.0,
        "wrong_event_type": 1.0,
        "unsupported_version": 1.0,
        "invalid_result": 2.0,
        "undecodable": 1.0,
    }
    assert registry.get_sample_value("adis_immune_anomalies_total", {"outcome": "processed"}) == 1
    refused = await read_from(
        kafka_settings,
        dead_letters,
        lambda record: dict(record.headers).get("adis-dlq-consumer-group") == unique_group.encode(),
    )
    assert len(refused) == 8


async def test_redelivery_through_kafka_is_idempotent(
    migrated_database: Database,
    kafka_settings: KafkaSettings,
    producer: KafkaProducer,
    unique_group: str,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    caplog.set_level(logging.INFO, logger="apps.immune_engine.pipeline")
    settings = worker_settings(monkeypatch, unique_group)
    anomaly = await stored(migrated_database, host="h1", at=NOW, score=0.9)
    final = await envelope_of(migrated_database, anomaly.anomaly_id)
    await prepare(kafka_settings, unique_group)

    for _ in range(10):
        await producer.publish(Topic.ANOMALIES, final, key="h1")
    service = ImmuneService.from_settings(settings, migrated_database)
    await run_until_committed(
        service, kafka_settings, unique_group, await end_offsets(kafka_settings, [Topic.ANOMALIES])
    )

    assert await count(migrated_database, ThreatRecord) == 1
    assert await count(migrated_database, PolicyDecisionRecord) == 1
    registry = service.metrics.registry
    assert registry.get_sample_value("adis_immune_anomalies_total", {"outcome": "processed"}) == 1
    assert registry.get_sample_value("adis_immune_anomalies_total", {"outcome": "duplicate"}) == 9
    # Immune memory (on by default) was looked up once: a redelivery reuses the decision.
    looked_up = {"status": "not_found", "recognition": "no_memory"}
    assert registry.get_sample_value("adis_immune_memory_recognitions_total", looked_up) == 1
    lookups = {"source": "database", "result": "not_found"}
    assert registry.get_sample_value("adis_immune_memory_lookups_total", lookups) == 1
    assessed = [record for record in caplog.records if record.msg == "final anomaly assessed"]
    assert len(assessed) == 10
    first = assessed[0].__dict__
    assert (first["memory_status"], first["memory_recognition"]) == ("not_found", "no_memory")
    assert re.fullmatch(r"[0-9a-f]{64}", first["memory_fingerprint"])
    assert (first["memory_revision"], first["memory_reason_codes"]) == (None, [])


async def test_transient_database_failures_are_retried(
    migrated_database: Database,
    kafka_settings: KafkaSettings,
    producer: KafkaProducer,
    unique_group: str,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    settings = worker_settings(monkeypatch, unique_group)
    anomaly = await stored(migrated_database, host="h1", at=NOW, score=0.9)
    await prepare(kafka_settings, unique_group)
    await producer.publish(
        Topic.ANOMALIES, await envelope_of(migrated_database, anomaly.anomaly_id), key="h1"
    )
    original = ImmuneProcessor.process
    failures = {"left": 2}

    async def flaky(self: ImmuneProcessor, accepted: FinalAnomaly) -> Outcome:
        if failures["left"]:
            failures["left"] -= 1
            raise ConnectionRefusedError("database restarting")
        return await original(self, accepted)

    monkeypatch.setattr(ImmuneProcessor, "process", flaky)
    service = ImmuneService.from_settings(settings, migrated_database)
    await run_until_committed(
        service, kafka_settings, unique_group, await end_offsets(kafka_settings, [Topic.ANOMALIES])
    )

    assert await count(migrated_database, PolicyDecisionRecord) == 1
    assert service.metrics.registry.get_sample_value("adis_immune_database_retries_total") == 2


async def test_an_exhausted_outage_stops_uncommitted_and_a_restart_recovers(
    migrated_database: Database,
    kafka_settings: KafkaSettings,
    producer: KafkaProducer,
    unique_group: str,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    settings = worker_settings(monkeypatch, unique_group, IMMUNE_MAX_TRANSIENT_ATTEMPTS="2")
    anomaly = await stored(migrated_database, host="h1", at=NOW, score=0.9)
    start = await end_offsets(kafka_settings, [Topic.ANOMALIES])
    await prepare(kafka_settings, unique_group)
    await producer.publish(
        Topic.ANOMALIES, await envelope_of(migrated_database, anomaly.anomaly_id), key="h1"
    )
    original = ImmuneProcessor.process

    async def down(self: ImmuneProcessor, accepted: FinalAnomaly) -> Outcome:
        raise ConnectionRefusedError("database down")

    monkeypatch.setattr(ImmuneProcessor, "process", down)
    with pytest.raises(ImmuneRetryExhaustedError):
        await asyncio.wait_for(
            ImmuneService.from_settings(settings, migrated_database).run(asyncio.Event()),
            timeout=WAIT_SECONDS,
        )
    committed = await committed_offsets(kafka_settings, unique_group, list(start))
    assert committed == dict(start)  # nothing past the failed record was committed
    assert await count(migrated_database, PolicyDecisionRecord) == 0

    monkeypatch.setattr(ImmuneProcessor, "process", original)
    await run_until_committed(
        ImmuneService.from_settings(settings, migrated_database),
        kafka_settings,
        unique_group,
        await end_offsets(kafka_settings, [Topic.ANOMALIES]),
    )
    assert await count(migrated_database, PolicyDecisionRecord) == 1


@pytest.mark.parametrize(
    "failure",
    [NoActiveModelError("no active dqn"), IntegrityError("corrupt dqn artifact")],
    ids=["unavailable", "invalid"],
)
async def test_the_rule_policy_runs_when_the_dqn_cannot_be_loaded(
    migrated_database: Database,
    kafka_settings: KafkaSettings,
    producer: KafkaProducer,
    unique_group: str,
    monkeypatch: pytest.MonkeyPatch,
    failure: Exception,
) -> None:
    settings = worker_settings(monkeypatch, unique_group)
    anomaly = await stored(migrated_database, host="h1", at=NOW, score=0.9)
    await prepare(kafka_settings, unique_group)
    await producer.publish(
        Topic.ANOMALIES, await envelope_of(migrated_database, anomaly.anomaly_id), key="h1"
    )

    async def broken() -> Any:  # noqa: ANN401
        raise failure

    service = ImmuneService.from_settings(settings, migrated_database, dqn_loader=broken)
    await run_until_committed(
        service, kafka_settings, unique_group, await end_offsets(kafka_settings, [Topic.ANOMALIES])
    )

    assert service.metrics.registry.get_sample_value("adis_immune_dqn_available") == 0
    async with migrated_database.session() as session:
        rows = (await session.execute(select(PolicyDecisionRecord))).scalars().all()
    assert [(row.anomaly_result_id, row.policy_type) for row in rows] == [
        (anomaly.anomaly_id, "rule")
    ]


async def test_a_valid_event_without_its_stored_result_is_quarantined(
    migrated_database: Database,
    kafka_settings: KafkaSettings,
    producer: KafkaProducer,
    unique_group: str,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    settings = worker_settings(monkeypatch, unique_group)
    anomaly = await stored(migrated_database, host="h1", at=NOW, score=0.9)
    envelope = await envelope_of(migrated_database, anomaly.anomaly_id)
    async with migrated_database.transaction() as session:
        await session.execute(
            text("DELETE FROM adis.anomaly_results WHERE id = :id"), {"id": anomaly.anomaly_id}
        )
    dead_letters = await prepare(kafka_settings, unique_group)
    await producer.publish(Topic.ANOMALIES, envelope, key="h1")

    service = ImmuneService.from_settings(settings, migrated_database)
    await run_until_committed(
        service, kafka_settings, unique_group, await end_offsets(kafka_settings, [Topic.ANOMALIES])
    )

    assert await count(migrated_database, PolicyDecisionRecord) == 0
    registry = service.metrics.registry
    assert registry.get_sample_value("adis_immune_quarantined_total", {"reason": "not_stored"}) == 1
    quarantined = await read_from(
        kafka_settings,
        dead_letters,
        lambda record: dict(record.headers).get("adis-dlq-consumer-group") == unique_group.encode(),
    )
    assert len(quarantined) == 1
    assert deserialize_envelope(quarantined[0].value).event_id == envelope.event_id


def _free_port() -> int:
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port: int = probe.getsockname()[1]
        return port


async def _get(port: int, path: str) -> tuple[int, bytes]:
    reader, writer = await asyncio.open_connection("127.0.0.1", port)
    try:
        writer.write(f"GET {path} HTTP/1.1\r\nHost: test\r\n\r\n".encode())
        await writer.drain()
        raw = await reader.read()
    finally:
        writer.close()
        await writer.wait_closed()
    head, _, body = raw.partition(b"\r\n\r\n")
    return int(head.split(b" ")[1]), body


async def test_health_readiness_and_metrics_are_served(
    migrated_database: Database,
    kafka_settings: KafkaSettings,
    unique_group: str,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """ADIS-P3-009: the worker is observable, and ready only with Kafka and the database."""
    port = _free_port()
    settings = worker_settings(monkeypatch, unique_group, IMMUNE_HEALTH_PORT=str(port))
    await prepare(kafka_settings, unique_group)
    service = ImmuneService.from_settings(settings, migrated_database)
    stop = asyncio.Event()
    task = asyncio.create_task(service.run(stop))
    try:
        async with asyncio.timeout(WAIT_SECONDS):
            while True:
                assert not task.done(), "the immune worker stopped"
                with contextlib.suppress(OSError):
                    ready = await _get(port, "/ready")
                    if ready[0] == 200:
                        break
                await asyncio.sleep(0.1)
        health = await _get(port, "/health")
        page = await _get(port, "/metrics")
        missing = await _get(port, "/nope")
    finally:
        stop.set()
        await asyncio.wait_for(task, timeout=WAIT_SECONDS)

    assert health == (200, b'{"status":"ok"}')
    assert json.loads(ready[1]) == {
        "status": "ready",
        "rule_policy_version": ResponsePolicy.from_settings(settings).version,
        "dqn_policy_version": None,  # no shadow DQN configured
        "immune_memory": True,  # enabled by default, Supabase only
        "immune_memory_cache": False,
        "database": True,
    }
    assert page[0] == 200
    assert b"adis_immune_dqn_available 0.0" in page[1]
    assert missing[0] == 404
    with pytest.raises(ConnectionRefusedError):  # the listener closes with the worker
        await _get(port, "/health")


async def test_the_worker_learns_classified_threats_in_the_background(
    migrated_database: Database,
    kafka_settings: KafkaSettings,
    unique_group: str,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Phase 5: the learner runs beside the consumer and leaves unclassified threats alone."""
    settings = worker_settings(
        monkeypatch,
        unique_group,
        IMMUNE_MEMORY_LEARN_INTERVAL_SECONDS="0.2",
        IMMUNE_MEMORY_SETTLE_SECONDS="0",
    )
    resolved = await open_threat(migrated_database, host="web-41")
    still_open = await open_threat(migrated_database, host="web-42")
    async with migrated_database.transaction() as session:
        await ThreatRepository(session).update_status(resolved.threat_id, ThreatStatus.RESOLVED)
    await prepare(kafka_settings, unique_group)
    service = ImmuneService.from_settings(settings, migrated_database)
    assert service.learner is not None
    stop = asyncio.Event()
    task = asyncio.create_task(service.run(stop))
    try:
        async with asyncio.timeout(WAIT_SECONDS):
            while await count(migrated_database, ImmuneMemoryEncounterRecord) < 1:
                assert not task.done(), "the immune worker stopped"
                await asyncio.sleep(0.1)
    finally:
        stop.set()
        await asyncio.wait_for(task, timeout=WAIT_SECONDS)
    async with migrated_database.session() as session:
        repo = ImmuneMemoryRepository(session)
        learned = await repo.threat_encounters(resolved.threat_id)
        untouched = await repo.threat_encounters(still_open.threat_id)
    assert [row.classification for row in learned] == ["verified_threat"]
    assert untouched == []
