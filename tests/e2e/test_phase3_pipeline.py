"""Phase 3 end to end: feature vector → fusion → adis.anomalies → threat → recommendations.

Opt-in with ``TEST_E2E=1`` (plus ``TEST_DATABASE_URL`` and
``TEST_KAFKA_BOOTSTRAP_SERVERS``). The real fusion and immune workers run in-process
against the test containers; the outage tests stop and restart the PostgreSQL and
Kafka containers (``TEST_DATABASE_CONTAINER``, ``TEST_KAFKA_CONTAINER``).
"""

import asyncio
import os
from collections.abc import Awaitable, Callable
from datetime import UTC, datetime
from typing import Any

import pytest
from sqlalchemy import func, select

from apps.detector.fusion_service import fusion_service
from apps.detector.settings import FusionServiceSettings
from apps.immune_engine.processor import ImmuneProcessor, Outcome
from apps.immune_engine.service import ImmuneService, registry_dqn_loader
from apps.immune_engine.settings import ImmuneServiceSettings
from ml.evaluation.policies.gates import AcceptanceGates
from ml.evaluation.policies.registered import gate_version
from ml.evaluation.policies.scenarios import ScenarioSet
from ml.rl import ResponseEnvironment, SimulatedScenarioSource
from ml.training.dqn.registered import train_registered
from packages.config import KafkaSettings, load_settings
from packages.database import Database
from packages.database.models import (
    AnomalyResultRecord,
    PolicyDecisionRecord,
    ThreatAnomalyRecord,
)
from packages.dqn.metadata import DQNParameters
from packages.fusion.contracts import FusionResult
from packages.immune.intake import FinalAnomaly
from packages.kafka import KafkaProducer, Topic
from packages.model_registry.domain import AuditContext, ModelKey
from packages.model_registry.dqn import DQNValidator
from packages.model_registry.service import ModelRegistry
from packages.response import BaselinePolicyEngine, PolicyInput, ResponsePolicy
from tests.e2e.phase1.infrastructure import Container
from tests.integration.detector.fusion_support import approved_models, worker_environment
from tests.integration.immune_engine.support import stored
from tests.integration.kafka.helpers import commit_group_offsets, end_offsets
from tests.services import require_variable
from tests.unit.model_registry.helpers import MemoryStorage

pytestmark = pytest.mark.e2e
WAIT_SECONDS = 180.0
HEALTHY_WITHIN_SECONDS = 120.0
NOW = datetime(2026, 9, 27, 12, 0, tzinfo=UTC)


@pytest.fixture(autouse=True)
def opted_in() -> None:
    """Some of these tests stop shared containers: they run only when requested."""
    require_variable("TEST_E2E", "set TEST_E2E=1: it stops and restarts the test containers")


def immune_settings(
    monkeypatch: pytest.MonkeyPatch, group: str, **extra: str
) -> ImmuneServiceSettings:
    for name, value in {
        "IMMUNE_CONSUMER_GROUP": f"{group}-immune",
        "IMMUNE_HEALTH_PORT": "0",
        "IMMUNE_POLL_TIMEOUT_MS": "100",
        # The scenarios use score thresholds (IMMUNE_THREAT_MIN_SCORE): the v1 rule policy.
        "RESPONSE_POLICY_ALGORITHM": "baseline-rules-v1",
        **extra,
    }.items():
        monkeypatch.setenv(name, value)
    return load_settings(ImmuneServiceSettings)


async def decision_count(database: Database) -> int:
    async with database.session() as session:
        return int(
            (
                await session.execute(select(func.count()).select_from(PolicyDecisionRecord))
            ).scalar_one()
        )


async def wait_for(
    condition: Callable[[], Awaitable[bool]], tasks: list[asyncio.Task[Any]]
) -> None:
    async with asyncio.timeout(WAIT_SECONDS):
        while not await condition():
            for task in tasks:
                if task.done():
                    task.result()
                    pytest.fail("a worker stopped")
            await asyncio.sleep(0.2)


async def stop_all(stop: asyncio.Event, tasks: list[asyncio.Task[Any]]) -> None:
    stop.set()
    await asyncio.wait_for(asyncio.gather(*tasks), timeout=WAIT_SECONDS)


async def active_shadow_dqn(database: Database) -> ModelRegistry:
    """Train a tiny DQN, pass it through the acceptance gate, activate it explicitly."""
    registry = ModelRegistry(database, MemoryStorage(), validators={"dqn": DQNValidator()})
    key = ModelKey(model_type="dqn", model_name="dqn", version="e2e-v1")
    audit = AuditContext(actor="phase3-e2e", reason="Synthetic end-to-end verification")
    parameters = DQNParameters(
        hidden_dims=(16,),
        batch_size=16,
        replay_capacity=400,
        warmup_steps=32,
        episodes=4,
        evaluation_interval=2,
        evaluation_episodes=2,
        test_episodes=2,
    )
    await train_registered(
        ResponseEnvironment(SimulatedScenarioSource()),
        registry,
        key=key,
        parameters=parameters,
        audit=audit,
    )
    open_gates = AcceptanceGates(
        min_scenarios=5,
        min_threats=0,
        min_reward_improvement=None,
        max_correct_decision_rate_drop=None,
        max_false_positive_rate_increase=None,
        max_unnecessary_escalation_rate_increase=None,
        max_unsafe_action_rate_increase=None,
        max_missed_threat_rate_increase=None,
        max_missed_attack_step_rate_increase=None,
        max_response_cost_increase=None,
    )
    _, entry = await gate_version(
        registry,
        key,
        ScenarioSet.simulated(count=5, seed=1),
        rule_policy=ResponsePolicy(),
        gates=open_gates,
        seed=1,
        actor="phase3-e2e",
    )
    assert entry.status == "candidate"
    await registry.activate_version(key, audit=audit)  # the explicit operator step
    return registry


async def test_phase3_end_to_end_recommends_without_executing(
    migrated_database: Database,
    kafka_settings: KafkaSettings,
    producer: KafkaProducer,
    unique_group: str,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Scenarios A-C, I and L: real workers, persisted recommendations, nothing executed."""
    approved = await approved_models(migrated_database)
    worker_environment(monkeypatch, unique_group)
    fusion = load_settings(FusionServiceSettings)
    settings = immune_settings(monkeypatch, unique_group, IMMUNE_THREAT_MIN_SCORE="0.000001")
    dqn_registry = await active_shadow_dqn(migrated_database)
    await commit_group_offsets(
        kafka_settings,
        fusion.fusion_consumer_group,
        await end_offsets(kafka_settings, [Topic.FEATURES]),
    )
    await commit_group_offsets(
        kafka_settings,
        settings.immune_consumer_group,
        await end_offsets(kafka_settings, [Topic.ANOMALIES]),
    )
    responses_before = await end_offsets(kafka_settings, [Topic.RESPONSES])
    immune = ImmuneService.from_settings(
        settings,
        migrated_database,
        dqn_loader=registry_dqn_loader(dqn_registry, model_name="dqn", expected_version=None),
    )
    stop = asyncio.Event()
    tasks = [
        asyncio.create_task(fusion_service(fusion, approved.registry, migrated_database).run(stop)),
        asyncio.create_task(immune.run(stop)),
    ]
    vectors = approved.history[-2:]
    try:
        for vector in vectors:
            await producer.publish(
                Topic.FEATURES,
                vector.to_envelope(producer="adis-feature-generator", trace_id="e" * 32),
                key=vector.host_id,
            )

        async def two_anomalies_decided() -> bool:
            return await decision_count(migrated_database) == 4  # rule + shadow DQN each

        await wait_for(two_anomalies_decided, tasks)
        async with migrated_database.session() as session:
            anomalies = list((await session.execute(select(AnomalyResultRecord))).scalars())
        duplicate = FusionResult.model_validate(anomalies[0].payload).to_envelope(
            producer="adis-fusion", trace_id="f" * 32
        )
        for _ in range(3):  # scenario C: the same final anomaly redelivered
            await producer.publish(Topic.ANOMALIES, duplicate, key=anomalies[0].host_id)

        async def duplicates_seen() -> bool:
            value = immune.metrics.registry.get_sample_value(
                "adis_immune_anomalies_total", {"outcome": "duplicate"}
            )
            return (value or 0) >= 3

        await wait_for(duplicates_seen, tasks)
    finally:
        await stop_all(stop, tasks)

    assert {row.feature_vector_id for row in anomalies} == {vector.id for vector in vectors}
    async with migrated_database.session() as session:
        rows = list(
            (
                await session.execute(
                    select(PolicyDecisionRecord).order_by(
                        PolicyDecisionRecord.anomaly_result_id, PolicyDecisionRecord.policy_type
                    )
                )
            ).scalars()
        )
        links = list((await session.execute(select(ThreatAnomalyRecord))).scalars())
    assert len(rows) == 4  # nothing duplicated by the redeliveries
    assert {row.execution for row in rows} == {"recommendation_only"}
    assert sorted({row.policy_type for row in rows}) == ["dqn", "rule"]
    rule_engine = BaselinePolicyEngine(ResponsePolicy())
    for row in rows:
        assert row.anomaly_result_id in {anomaly.id for anomaly in anomalies}
        if row.policy_type == "rule":
            inputs = PolicyInput.model_validate(row.state["inputs"])
            assert rule_engine.recommend(inputs).decision == row.decision  # deterministic
            assert row.role == "authoritative"
        else:
            assert row.role == "shadow"
            assert row.model_version_id is not None
    assert {link.anomaly_result_id for link in links} == {anomaly.id for anomaly in anomalies}
    assert len({link.threat_id for link in links}) == 1  # one host, one window: joined
    assert await end_offsets(kafka_settings, [Topic.RESPONSES]) == responses_before
    assert immune.metrics.registry.get_sample_value("adis_immune_dqn_available") == 1


async def test_a_database_outage_during_phase3_processing_recovers_to_one_decision(
    migrated_database: Database,
    kafka_settings: KafkaSettings,
    producer: KafkaProducer,
    unique_group: str,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Scenario G: PostgreSQL stops while the immune worker processes an anomaly."""
    postgres = Container(os.environ.get("TEST_DATABASE_CONTAINER", "adis-postgres-test-1"))
    monkeypatch.setenv("KAFKA_RETRY_INITIAL_BACKOFF_MS", "500")
    monkeypatch.setenv("KAFKA_RETRY_MAX_BACKOFF_MS", "3000")
    settings = immune_settings(monkeypatch, unique_group)
    anomaly = await stored(migrated_database, host="h1", at=NOW, score=0.9)
    async with migrated_database.session() as session:
        row = await session.get(AnomalyResultRecord, anomaly.anomaly_id)
    assert row is not None
    envelope = FusionResult.model_validate(row.payload).to_envelope(
        producer="adis-fusion", trace_id="a" * 32
    )
    await commit_group_offsets(
        kafka_settings,
        settings.immune_consumer_group,
        await end_offsets(kafka_settings, [Topic.ANOMALIES]),
    )
    await producer.publish(Topic.ANOMALIES, envelope, key="h1")
    original = ImmuneProcessor.process
    restored: list[asyncio.Task[None]] = []

    async def process_during_outage(self: ImmuneProcessor, accepted: FinalAnomaly) -> Outcome:
        if not restored:
            await postgres.stop()

            async def restore() -> None:
                await asyncio.sleep(5)
                await postgres.start()
                await postgres.wait_healthy(HEALTHY_WITHIN_SECONDS)

            restored.append(asyncio.create_task(restore()))
        return await original(self, accepted)

    monkeypatch.setattr(ImmuneProcessor, "process", process_during_outage)
    service = ImmuneService.from_settings(settings, migrated_database)
    stop = asyncio.Event()
    tasks = [asyncio.create_task(service.run(stop))]
    try:

        async def decided() -> bool:
            try:
                return await decision_count(migrated_database) == 1
            except Exception:
                return False

        await wait_for(decided, tasks)
    finally:
        await stop_all(stop, tasks)
        for task in restored:
            await task
        if await postgres.health() != "healthy":
            await postgres.start()
            await postgres.wait_healthy(HEALTHY_WITHIN_SECONDS)

    assert await decision_count(migrated_database) == 1
    retries = service.metrics.registry.get_sample_value("adis_immune_database_retries_total")
    assert (retries or 0) >= 1


async def test_a_kafka_outage_loses_no_recommendation(
    migrated_database: Database,
    kafka_settings: KafkaSettings,
    producer: KafkaProducer,
    unique_group: str,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Scenario H: the broker is down when the worker starts; the anomaly is not lost."""
    kafka = Container(os.environ.get("TEST_KAFKA_CONTAINER", "adis-kafka-1"))
    settings = immune_settings(monkeypatch, unique_group)
    anomaly = await stored(migrated_database, host="h1", at=NOW, score=0.9)
    async with migrated_database.session() as session:
        row = await session.get(AnomalyResultRecord, anomaly.anomaly_id)
    assert row is not None
    await commit_group_offsets(
        kafka_settings,
        settings.immune_consumer_group,
        await end_offsets(kafka_settings, [Topic.ANOMALIES]),
    )
    await producer.publish(
        Topic.ANOMALIES,
        FusionResult.model_validate(row.payload).to_envelope(
            producer="adis-fusion", trace_id="a" * 32
        ),
        key="h1",
    )
    await kafka.stop()
    service = ImmuneService.from_settings(settings, migrated_database)
    stop = asyncio.Event()
    tasks = [asyncio.create_task(service.run(stop))]
    try:
        await asyncio.sleep(5)
        assert await decision_count(migrated_database) == 0
        await kafka.start()
        await kafka.wait_healthy(HEALTHY_WITHIN_SECONDS)

        async def decided() -> bool:
            return await decision_count(migrated_database) == 1

        await wait_for(decided, tasks)
    finally:
        await stop_all(stop, tasks)
        if await kafka.health() != "healthy":
            await kafka.start()
            await kafka.wait_healthy(HEALTHY_WITHIN_SECONDS)

    assert await decision_count(migrated_database) == 1
