"""Phase 5 end to end: verified outcomes → immune memory → recognition → Phase 4 gates.

The real immune engine (Kafka intake, background learner, Redis cache) and the real
response engine worker (``ResponseService``) run in-process against the test containers.
The lab is the simulated controller, in a temporary file: nothing outside the test
database, broker, Redis and temporary directories changes.

1. **History.** Three final anomalies with the same behavior on three lab hosts → three
   ``rate_limit`` recommendations (no memory yet) → approved → executed in the lab and
   verified → resolved by analysts → learned in the background: Supabase first, then the
   Redis copy replaced (the negative entry cached by the first lookups is gone).
2. **A new similar threat** on a fourth host → the same fingerprint → memory read from
   Redis → recognized → the rule decision escalated one step (``block``), with the memory
   context and its reason codes recorded → Phase 4 unchanged: a human must approve, and
   nothing is applied before one does.

The second test stops the Redis container: lookups fall back to Supabase and decide the
same, and after Redis is back the cache fills again.

Opt-in with ``TEST_E2E=1`` (plus ``TEST_DATABASE_URL``, ``TEST_KAFKA_BOOTSTRAP_SERVERS``
and ``TEST_REDIS_URL``); the outage test stops and restarts ``TEST_REDIS_CONTAINER``.
"""

import asyncio
import os
from collections.abc import AsyncIterator
from pathlib import Path
from typing import Final
from uuid import UUID, uuid4

import pytest
from redis.asyncio import Redis
from sqlalchemy import func, select

from apps.immune_engine.service import ImmuneService
from apps.immune_engine.settings import ImmuneServiceSettings
from apps.response_engine.service import ResponseService
from packages.config import KafkaSettings, RedisSettings, load_settings
from packages.database import Database
from packages.database.models import (
    AnomalyResultRecord,
    ImmuneMemoryEncounterRecord,
    PolicyDecisionRecord,
)
from packages.database.repositories import ImmuneMemoryRepository
from packages.fusion.contracts import FusionResult
from packages.immune_memory import (
    ActionHistory,
    ActionStats,
    Fingerprint,
    MemoryContext,
    MemorySnapshot,
)
from packages.immune_memory.cache import CACHE_NAMESPACE, MemoryCache
from packages.kafka import KafkaProducer, Topic
from packages.redis import RedisClient
from packages.threats import ThreatStatus
from tests.e2e.phase1.infrastructure import Container
from tests.e2e.test_phase4_pipeline import (
    REASON,
    has_status,
    operations,
    response_of,
    response_settings,
    stop_all,
    wait_for,
)
from tests.integration.immune_memory.support import open_threat
from tests.integration.immune_memory.test_learning import contain, learner
from tests.integration.kafka.helpers import commit_group_offsets, end_offsets
from tests.integration.response_engine.support import (
    FaultyLab,
    approve_calibration,
    database_now,
    set_threat_status,
    stored_anomaly,
)
from tests.services import require_variable

pytestmark = pytest.mark.e2e
HEALTHY_WITHIN_SECONDS = 120.0
# After a Redis failure the memory cache is bypassed this long (ADIS-P45-004).
CACHE_RETRY_SECONDS: Final = 1.0
HOSTS: Final = tuple(f"lab-host-{index:02d}" for index in range(1, 8))
# A score of 0.5 lands in the rate-limit band; a known threat escalates it to block.
RATE_LIMIT_POLICY: Final = {
    # These score bands select the scenario: the v1 rule policy reads them.
    "RESPONSE_POLICY_ALGORITHM": "baseline-rules-v1",
    "RESPONSE_POLICY_MONITOR_SCORE": "0.01",
    "RESPONSE_POLICY_ALERT_SCORE": "0.02",
    "RESPONSE_POLICY_RATE_LIMIT_SCORE": "0.03",
    "RESPONSE_POLICY_BLOCK_SCORE": "0.9",
    "RESPONSE_POLICY_ISOLATE_SCORE": "0.95",
}
ESCALATED: Final = [
    "SCORE_IN_RATE_LIMIT_BAND",
    "IMMUNE_MEMORY_RECOGNIZED",
    "ESCALATED_KNOWN_THREAT",
]


@pytest.fixture(autouse=True)
def opted_in() -> None:
    """The outage test stops a shared container: these tests run only when requested."""
    require_variable("TEST_E2E", "set TEST_E2E=1: it stops and restarts the test containers")


@pytest.fixture
async def inspector(redis_settings: RedisSettings) -> AsyncIterator[MemoryCache]:
    """The memory cache as the engine sees it; every key of the test is removed after."""
    client = RedisClient.from_settings(redis_settings, namespace=CACHE_NAMESPACE)
    try:
        yield MemoryCache(client, ttl_seconds=60)
    finally:
        await client.close()
        raw = Redis.from_url(redis_settings.redis_url.get_secret_value())
        try:
            keys = [key async for key in raw.scan_iter(f"{redis_settings.redis_key_prefix}:*")]
            if keys:
                await raw.delete(*keys)
        finally:
            await raw.aclose()


def immune_settings(monkeypatch: pytest.MonkeyPatch, group: str) -> ImmuneServiceSettings:
    """The immune engine's settings from the environment: memory and its Redis cache on."""
    for name, value in {
        **RATE_LIMIT_POLICY,
        "IMMUNE_CONSUMER_GROUP": group,
        "IMMUNE_HEALTH_PORT": "0",
        "IMMUNE_POLL_TIMEOUT_MS": "100",
        "IMMUNE_THREAT_MIN_SCORE": "0.1",
        "IMMUNE_CALIBRATION_CACHE_SECONDS": "0",
        "IMMUNE_MEMORY_ENABLED": "true",
        "IMMUNE_MEMORY_CACHE_ENABLED": "true",
        "IMMUNE_MEMORY_LEARN_INTERVAL_SECONDS": "0.2",
        "IMMUNE_MEMORY_SETTLE_SECONDS": "0",
        "IMMUNE_MEMORY_CACHE_RETRY_SECONDS": str(CACHE_RETRY_SECONDS),
    }.items():
        monkeypatch.setenv(name, value)
    return load_settings(ImmuneServiceSettings)


async def start_immune(
    kafka_settings: KafkaSettings,
    settings: ImmuneServiceSettings,
    database: Database,
    redis_settings: RedisSettings,
) -> ImmuneService:
    """The immune engine, reading only anomalies published from now on."""
    await commit_group_offsets(
        kafka_settings,
        settings.immune_consumer_group,
        await end_offsets(kafka_settings, [Topic.ANOMALIES]),
    )
    return ImmuneService.from_settings(settings, database, redis_settings=redis_settings)


async def publish_anomaly(database: Database, producer: KafkaProducer, host: str) -> UUID:
    """A stored final anomaly of the shared behavior on ``host``, published to Kafka.

    Its lab calibration is approved with it (the newest approval governs eligibility), so
    wait for its decision before publishing the next one.
    """
    anomaly_id, _ = await stored_anomaly(
        database, host=host, at=await database_now(database), score=0.5, trusted=True
    )
    await approve_calibration(database, anomaly_id)
    async with database.session() as session:
        anomaly = await session.get(AnomalyResultRecord, anomaly_id)
    assert anomaly is not None
    envelope = FusionResult.model_validate(anomaly.payload).to_envelope(
        producer="adis-fusion", trace_id=uuid4().hex
    )
    await producer.publish(Topic.ANOMALIES, envelope, key=host)
    return anomaly_id


async def rule_of(database: Database, anomaly_id: UUID) -> PolicyDecisionRecord | None:
    """The rule decision on an anomaly, once recorded."""
    async with database.session() as session:
        return (
            await session.execute(
                select(PolicyDecisionRecord).where(
                    PolicyDecisionRecord.anomaly_result_id == anomaly_id,
                    PolicyDecisionRecord.policy_type == "rule",
                )
            )
        ).scalar_one_or_none()


async def decided(
    database: Database, anomaly_id: UUID, tasks: list[asyncio.Task[None]]
) -> PolicyDecisionRecord:
    """Wait for the immune engine's rule decision on ``anomaly_id``."""

    async def recorded() -> bool:
        return await rule_of(database, anomaly_id) is not None

    await wait_for(recorded, tasks)
    rule = await rule_of(database, anomaly_id)
    assert rule is not None
    return rule


async def fingerprint_of(database: Database, threat_id: UUID | None) -> Fingerprint:
    assert threat_id is not None
    async with database.session() as session:
        stored = await ImmuneMemoryRepository(session).fingerprint(threat_id)
    assert stored is not None
    return stored.fingerprint


async def memory_of(database: Database, fingerprint: Fingerprint) -> MemorySnapshot | None:
    async with database.session() as session:
        return await ImmuneMemoryRepository(session).memory(fingerprint)


def context_of(rule: PolicyDecisionRecord) -> MemoryContext:
    return MemoryContext.model_validate(rule.state["memory"])


# ------------------------------------------------------------------ the full memory path


async def test_phase5_end_to_end_memory_informs_the_decision_and_phase4_still_governs(
    migrated_database: Database,
    kafka_settings: KafkaSettings,
    producer: KafkaProducer,
    unique_group: str,
    redis_settings: RedisSettings,
    inspector: MemoryCache,
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    database = migrated_database
    settings = immune_settings(monkeypatch, f"{unique_group}-immune")
    immune = await start_immune(kafka_settings, settings, database, redis_settings)
    lab = FaultyLab(HOSTS, state_path=tmp_path / "lab-state.json")
    responder = response_settings(
        monkeypatch, tmp_path, lab=True, RESPONSE_LAB_TARGETS=",".join(HOSTS)
    )
    stop = asyncio.Event()
    tasks = [
        asyncio.create_task(immune.run(stop)),
        asyncio.create_task(ResponseService.from_settings(responder, database, lab=lab).run(stop)),
    ]
    try:
        # 1. History: three similar threats contained in the lab and verified. Each is
        # decided before the next is published: every anomaly approves its own lab
        # calibration, and a later approval would make an earlier anomaly ineligible.
        rules = [
            await decided(database, await publish_anomaly(database, producer, host), tasks)
            for host in HOSTS[:3]
        ]
        for rule in rules:
            assert (rule.decision, rule.reason_codes) == (
                "rate_limit",
                ["SCORE_IN_RATE_LIMIT_BAND"],
            )
            assert (context_of(rule).status, context_of(rule).recognition) == (
                "not_found",
                "no_memory",
            )
            await wait_for(has_status(database, rule.id, "pending_approval"), tasks)
            response = await response_of(database, rule.id)
            assert response is not None
            await operations(database).approve(response.id, actor="alice", reason=REASON)
        for rule in rules:
            await wait_for(has_status(database, rule.id, "successful"), tasks)
        assert len(lab.applies) == 3
        fingerprint = await fingerprint_of(database, rules[0].threat_id)
        for rule in rules[1:]:
            assert await fingerprint_of(database, rule.threat_id) == fingerprint
        assert await inspector.get(fingerprint) == ("hit", None)  # the cached negative lookup

        # Analysts resolve them; the background learner learns the verified outcomes.
        for rule in rules:
            assert rule.threat_id is not None
            await set_threat_status(database, rule.threat_id, ThreatStatus.RESOLVED)

        async def learned() -> bool:
            memory = await memory_of(database, fingerprint)
            return memory is not None and memory.aggregate.verified_threat_count == 3

        await wait_for(learned, tasks)
        memory = await memory_of(database, fingerprint)
        assert memory is not None
        assert memory.aggregate.actions["rate_limit"] == ActionStats(samples=3, successes=3)
        assert memory.best_action == "rate_limit"

        async def replaced() -> bool:
            return await inspector.get(fingerprint) == ("hit", memory)

        await wait_for(replaced, tasks)  # Supabase first, then the Redis copy

        # 2. A new similar threat: recognized from Redis, escalated one step.
        rule = await decided(database, await publish_anomaly(database, producer, HOSTS[3]), tasks)
        context = context_of(rule)
        assert (context.source, context.memory_revision, context.fingerprint) == (
            "cache",
            memory.revision,
            fingerprint.value,
        )
        assert (context.recognition, context.known_threat, context.verified_threat_count) == (
            "recognized",
            True,
            3,
        )
        assert (context.historical_best_action, context.historical_success_ratio) == (
            "rate_limit",
            1.0,
        )
        assert context.action_history == {
            "rate_limit": ActionHistory(samples=3, successes=3, success_ratio=1.0)
        }
        assert (rule.decision, rule.reason_codes) == ("block", ESCALATED)
        assert rule.state["known_threat"] == {"analyst": False, "immune_memory": True}
        assert rule.state["sources"]["known_threat"] == "threat.known_threat|immune_memory"

        # Phase 4 is unchanged: a human must approve, and nothing is applied before.
        await wait_for(has_status(database, rule.id, "pending_approval"), tasks)
        await asyncio.sleep(1)  # any premature execution would show by now
        assert len(lab.applies) == 3
        response = await response_of(database, rule.id)
        assert response is not None
        assert (response.approval_mode, response.action_type, response.dry_run) == (
            "human_required",
            "block",
            False,
        )
        await operations(database).approve(response.id, actor="alice", reason=REASON)
        await wait_for(has_status(database, rule.id, "successful"), tasks)
        assert (await lab.describe(HOSTS[3])).summary()["inbound_blocked"] is True
    finally:
        await stop_all(stop, tasks)

    registry = immune.metrics.registry
    assert (
        registry.get_sample_value(
            "adis_immune_memory_policy_influence_total", {"reason_code": "IMMUNE_MEMORY_RECOGNIZED"}
        )
        == 1
    )
    for labels, expected in (
        ({"status": "not_found", "recognition": "no_memory"}, 3),
        ({"status": "found", "recognition": "recognized"}, 1),
    ):
        assert (
            registry.get_sample_value("adis_immune_memory_recognitions_total", labels) == expected
        )
    # The open new threat is not memory yet: only classified threats are learned.
    final_memory = await memory_of(database, fingerprint)
    assert final_memory == memory


# ---------------------------------------------------------------- a real Redis outage


async def test_a_redis_outage_falls_back_to_supabase_and_the_cache_recovers(
    migrated_database: Database,
    kafka_settings: KafkaSettings,
    producer: KafkaProducer,
    unique_group: str,
    redis_settings: RedisSettings,
    inspector: MemoryCache,
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    database = migrated_database
    redis = Container(os.environ.get("TEST_REDIS_CONTAINER", "adis-redis-1"))
    # History learned directly (the first test drives it through the services).
    lab = FaultyLab(HOSTS)
    history = [
        await contain(database, tmp_path, lab, host=host, action="rate_limit") for host in HOSTS[:3]
    ]
    for item in history:
        await set_threat_status(database, item.threat_id, ThreatStatus.RESOLVED)
    await learner(database).run_once()
    fingerprint = await fingerprint_of(database, history[0].threat_id)
    memory = await memory_of(database, fingerprint)
    assert memory is not None
    assert memory.aggregate.verified_threat_count == 3

    settings = immune_settings(monkeypatch, f"{unique_group}-immune")
    immune = await start_immune(kafka_settings, settings, database, redis_settings)
    stop = asyncio.Event()
    tasks = [asyncio.create_task(immune.run(stop))]
    try:
        await redis.stop()
        try:
            during = await decided(
                database, await publish_anomaly(database, producer, HOSTS[3]), tasks
            )
        finally:
            await redis.start()
            await redis.wait_healthy(HEALTHY_WITHIN_SECONDS)
        assert (context_of(during).source, context_of(during).known_threat) == ("database", True)
        assert context_of(during).memory_revision == memory.revision
        assert (during.decision, during.reason_codes) == ("block", ESCALATED)
        fallbacks = immune.metrics.registry.get_sample_value(
            "adis_immune_memory_redis_fallbacks_total"
        )
        assert fallbacks is not None
        assert fallbacks >= 1

        # Redis failed during the outage, so the cache is bypassed for the retry interval
        # (ADIS-P45-004). Redis is back and the interval is over: the next lookup tries
        # Redis again, reads Supabase and fills the cache...
        await asyncio.sleep(CACHE_RETRY_SECONDS)
        after = await decided(database, await publish_anomaly(database, producer, HOSTS[4]), tasks)
        assert (after.decision, context_of(after).known_threat) == ("block", True)

        async def filled() -> bool:
            return await inspector.get(fingerprint) == ("hit", memory)

        await wait_for(filled, tasks)
        # ...and the one after reads Redis: the same context, the same decision.
        cached = await decided(database, await publish_anomaly(database, producer, HOSTS[5]), tasks)
        assert context_of(cached).source == "cache"
        assert context_of(cached).model_dump(exclude={"source"}) == context_of(during).model_dump(
            exclude={"source"}
        )
        assert (cached.decision, cached.reason_codes) == ("block", ESCALATED)
    finally:
        await stop_all(stop, tasks)


# ------------------------------------------------- a real PostgreSQL outage while learning


async def test_a_postgres_outage_while_learning_loses_and_doubles_nothing(
    migrated_database: Database,
    kafka_settings: KafkaSettings,
    unique_group: str,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """PostgreSQL stops while the worker learns, one threat per cycle, and comes back.

    Each learning transaction (fingerprint, encounter, aggregate, bookkeeping, audit) is
    atomic: afterwards every threat is learned exactly once and the aggregate equals its
    recomputation from the evidence. The worker survives the outage.
    """
    database = migrated_database
    postgres = Container(os.environ.get("TEST_DATABASE_CONTAINER", "adis-postgres-test-1"))
    items = [await open_threat(database, host=f"outage-{index}") for index in range(12)]
    for item in items:
        await set_threat_status(database, item.threat_id, ThreatStatus.RESOLVED)
    for name, value in {
        "IMMUNE_CONSUMER_GROUP": unique_group,
        "IMMUNE_HEALTH_PORT": "0",
        "IMMUNE_POLL_TIMEOUT_MS": "100",
        "IMMUNE_MEMORY_LEARN_INTERVAL_SECONDS": "0.2",
        "IMMUNE_MEMORY_LEARN_BATCH_SIZE": "1",
        "IMMUNE_MEMORY_SETTLE_SECONDS": "0",
    }.items():
        monkeypatch.setenv(name, value)
    settings = load_settings(ImmuneServiceSettings)
    await commit_group_offsets(
        kafka_settings, unique_group, await end_offsets(kafka_settings, [Topic.ANOMALIES])
    )
    service = ImmuneService.from_settings(settings, database)
    stop = asyncio.Event()
    tasks = [asyncio.create_task(service.run(stop))]

    async def learned(at_least: int) -> bool:
        try:
            async with database.session() as session:
                count = await session.scalar(
                    select(func.count()).select_from(ImmuneMemoryEncounterRecord)
                )
        except Exception:
            return False
        return (count or 0) >= at_least

    try:
        await wait_for(lambda: learned(3), tasks)
        await postgres.stop()
        await asyncio.sleep(8)
        await postgres.start()
        await postgres.wait_healthy(HEALTHY_WITHIN_SECONDS)
        await wait_for(lambda: learned(12), tasks)
        await asyncio.sleep(2)  # any duplicate would show by now
    finally:
        await stop_all(stop, tasks)
    async with database.session() as session:
        repo = ImmuneMemoryRepository(session)
        (memory,) = await repo.memories()
        recomputed = await repo.recompute(memory.memory_id)
        threats = await session.scalar(
            select(func.count(func.distinct(ImmuneMemoryEncounterRecord.threat_id)))
        )
        encounters = await session.scalar(
            select(func.count()).select_from(ImmuneMemoryEncounterRecord)
        )
    assert (encounters, threats) == (12, 12)
    assert (memory.aggregate.verified_threat_count, memory.revision) == (12, 12)
    assert recomputed.aggregate == memory.aggregate
