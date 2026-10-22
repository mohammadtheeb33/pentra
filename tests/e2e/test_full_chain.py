"""The layers in one run: ingestion, detection, the immune engine and the response engine.

HTTP → API → Kafka → normalizer → PostgreSQL → feature generator → fusion (Isolation
Forest, Autoencoder, statistical) → ``adis.anomalies`` → immune engine → threats and
recommendations → (optionally) response engine → dry-run responses and their audit trail.

The other end-to-end tests each start from a stand-in for the previous stage (the Phase 2
test stores its event directly and the Phase 3 test publishes feature vectors), so nothing
else proves the stages agree on the contracts between them. Here the real API, normalizer,
feature generator, fusion worker and immune engine run together, in-process, against the
disposable Kafka and PostgreSQL, and events enter only through HTTP.

Opt-in with ``TEST_E2E=1`` (plus ``TEST_DATABASE_URL`` and ``TEST_KAFKA_BOOTSTRAP_SERVERS``)
like the rest of ``tests/e2e``, although nothing is stopped or restarted here.
"""

import asyncio
from collections.abc import AsyncIterator, Awaitable, Callable, Sequence
from contextlib import asynccontextmanager, suppress
from dataclasses import dataclass, field
from datetime import timedelta
from typing import Any, Protocol
from uuid import UUID, uuid4

import httpx2
import pytest
from sqlalchemy import ColumnElement, func, select

from apps.api.app import create_app
from apps.api.settings import ApiServiceSettings
from apps.detector.fusion_service import fusion_service
from apps.detector.settings import FusionServiceSettings
from apps.feature_generator.service import FeatureGeneratorService
from apps.feature_generator.settings import FeatureGeneratorServiceSettings
from apps.immune_engine.service import ImmuneService
from apps.immune_engine.settings import ImmuneServiceSettings
from apps.normalizer.service import NormalizerService
from apps.normalizer.settings import NormalizerServiceSettings
from apps.response_engine.service import ResponseService
from apps.response_engine.settings import ResponseEngineServiceSettings
from packages.config import KafkaSettings, RedisSettings, load_settings
from packages.database import Database
from packages.database.models import (
    AlertRecord,
    AnomalyResultRecord,
    FeatureVectorRecord,
    PolicyDecisionRecord,
    ResponseActionRecord,
    SecurityEventRecord,
    ThreatAnomalyRecord,
    ThreatRecord,
)
from packages.database.repositories import AuditRepository, ResponseRepository
from packages.execution.identity import effect_record_id
from packages.kafka import Topic
from packages.model_registry.service import ModelRegistry
from tests.integration.detector.fusion_support import Approved, approved_models, worker_environment
from tests.integration.kafka.helpers import commit_group_offsets, end_offsets
from tests.services import require_variable
from tests.unit.detection.samples import PLAN
from tests.unit.events.canonical.samples import authentication

pytestmark = pytest.mark.e2e

WAIT_SECONDS = 180.0
TRACE = "4bf92f3577b34da6a3ce929d0e0e4736"
TOKEN = "full-chain-" + "k" * 32
HEADERS = {"Authorization": f"Bearer {TOKEN}", "traceparent": f"00-{TRACE}-00f067aa0ba902b7-01"}
RAW_TOPICS = [Topic.SYSTEM_EVENTS, Topic.AUTH_EVENTS, Topic.NETWORK_EVENTS]
ESTABLISHED_HOST = "training-host"  # has the history the models and the baseline were built on
NEW_HOST = "brand-new-host"  # no history: the statistical detector must abstain


@pytest.fixture(autouse=True)
def opted_in() -> None:
    """Part of the opt-in end-to-end suite."""
    require_variable("TEST_E2E", "set TEST_E2E=1 to run the end-to-end suite")


class Worker(Protocol):
    """A service of the pipeline."""

    async def run(self, stop: asyncio.Event) -> None:
        """Run until ``stop`` is set."""


@dataclass(frozen=True)
class Chain:
    """A running deployment: the HTTP entry point and the tasks of the four workers."""

    client: httpx2.AsyncClient
    database: Database
    workers: dict[str, asyncio.Task[Any]]
    factories: dict[str, Callable[[], Worker]] = field(default_factory=dict)
    stop: asyncio.Event | None = None

    async def restart(self, name: str, *, down_seconds: float = 0.0) -> None:
        """Kill worker ``name`` (task cancellation, no clean shutdown) and start a new one.

        The new instance is built from the same settings, as a supervisor restarting a
        crashed process would; ``down_seconds`` is how long nothing runs in between.
        """
        assert self.stop is not None, "this chain was not started by running_chain"
        task = self.workers[name]
        task.cancel()
        with suppress(asyncio.CancelledError):
            await task
        await asyncio.sleep(down_seconds)
        self.workers[name] = asyncio.create_task(self.factories[name]().run(self.stop))

    async def until(self, condition: Callable[[], Awaitable[bool]]) -> None:
        """Wait until ``condition`` holds, failing fast if a worker stopped."""
        async with asyncio.timeout(WAIT_SECONDS):
            while not await condition():
                for name, task in self.workers.items():
                    if task.done():
                        task.result()
                        pytest.fail(f"the {name} stopped")
                await asyncio.sleep(0.25)

    async def wait_for(self, table: type[Any], expected: int) -> None:
        """Wait until ``table`` has ``expected`` rows, failing fast if a worker stopped."""

        async def enough() -> bool:
            return await count(self.database, table) >= expected

        await self.until(enough)


async def count(database: Database, table: type[Any], *conditions: ColumnElement[bool]) -> int:
    """Rows of ``table`` matching ``conditions``."""
    async with database.session() as session:
        statement = select(func.count()).select_from(table).where(*conditions)
        return int((await session.execute(statement)).scalar_one())


def failed_logins(
    host: str, *, agent_id: str | None = None, count: int = 8
) -> list[dict[str, Any]]:
    """Failed logins from distinct addresses, ten seconds apart, after the training history."""
    start = PLAN.test_until + timedelta(minutes=1)
    return [
        {
            **authentication(
                event_id=str(uuid4()),
                host_id=host,
                timestamp=(start + timedelta(seconds=10 * index)).isoformat(),
                src_ip=f"203.0.113.{10 + index}",
                src_port=40_000 + index,
            ),
            **({} if agent_id is None else {"agent_id": agent_id}),
        }
        for index in range(count)
    ]


@asynccontextmanager
async def running_chain(
    database: Database,
    kafka: KafkaSettings,
    approved: Approved | ModelRegistry,
    group: str,
    monkeypatch: pytest.MonkeyPatch,
    *,
    respond: bool = False,
    **environment: str,
) -> AsyncIterator[Chain]:
    """Start every service of the layers; stop them and require clean exits.

    ``approved`` is the test's trained models or, directly, a registry whose active
    versions the fusion worker loads. ``respond`` adds the Phase 4 response engine, with
    its default (dry-run) settings unless ``environment`` changes them. As in production,
    the immune engine loads Redis settings only when ``IMMUNE_MEMORY_CACHE_ENABLED`` puts
    the cache in front of memory.
    """
    worker_environment(monkeypatch, group)
    for name, value in {
        "APP_NAME": "adis-full-chain",
        "API_INGEST_TOKENS": f"agent-full-chain:{TOKEN}",
        "API_MAX_BATCH_SIZE": "50",
        "NORMALIZER_CONSUMER_GROUP": f"{group}-normalizer",
        "NORMALIZER_HEALTH_PORT": "0",
        "NORMALIZER_POLL_TIMEOUT_MS": "100",
        "IMMUNE_CONSUMER_GROUP": f"{group}-immune",
        "IMMUNE_HEALTH_PORT": "0",
        "IMMUNE_POLL_TIMEOUT_MS": "100",
        # Every anomaly becomes threat context, whatever the scores of these tiny models are
        # (a score threshold: the v1 rule policy).
        "RESPONSE_POLICY_ALGORITHM": "baseline-rules-v1",
        "IMMUNE_THREAT_MIN_SCORE": "0.000001",
        **environment,
    }.items():
        monkeypatch.setenv(name, value)
    # Each consumer group starts at the end of its input: only this test's records are read.
    inputs = {
        f"{group}-normalizer": RAW_TOPICS,
        f"{group}-features": [Topic.SECURITY_EVENTS],
        f"{group}-fusion": [Topic.FEATURES],
        f"{group}-immune": [Topic.ANOMALIES],
    }
    for consumer_group, topics in inputs.items():
        await commit_group_offsets(kafka, consumer_group, await end_offsets(kafka, topics))

    app = create_app(load_settings(ApiServiceSettings))
    immune = load_settings(ImmuneServiceSettings)
    cached = immune.immune_memory_enabled and immune.immune_memory_cache_enabled
    stop = asyncio.Event()
    registry = approved if isinstance(approved, ModelRegistry) else approved.registry
    factories: dict[str, Callable[[], Worker]] = {
        "normalizer": lambda: NormalizerService.from_settings(
            load_settings(NormalizerServiceSettings)
        ),
        "feature generator": lambda: FeatureGeneratorService.from_settings(
            load_settings(FeatureGeneratorServiceSettings)
        ),
        "fusion worker": lambda: fusion_service(
            load_settings(FusionServiceSettings), registry, database
        ),
        "immune engine": lambda: ImmuneService.from_settings(
            immune, database, redis_settings=load_settings(RedisSettings) if cached else None
        ),
    }
    if respond:
        monkeypatch.setenv("RESPONSE_ENGINE_HEALTH_PORT", "0")
        monkeypatch.setenv("RESPONSE_ENGINE_POLL_INTERVAL_SECONDS", "0.1")
        factories["response engine"] = lambda: ResponseService.from_settings(
            load_settings(ResponseEngineServiceSettings), database
        )
    tasks = {name: asyncio.create_task(build().run(stop)) for name, build in factories.items()}
    try:
        async with (
            app.router.lifespan_context(app),
            httpx2.AsyncClient(
                transport=httpx2.ASGITransport(app=app), base_url="http://adis-api.test"
            ) as client,
        ):
            yield Chain(client, database, tasks, factories, stop)
    finally:
        stop.set()
        await asyncio.wait_for(asyncio.gather(*tasks.values()), timeout=WAIT_SECONDS)


async def post_batch(chain: Chain, events: Sequence[dict[str, Any]]) -> httpx2.Response:
    """Submit ``events`` through the public API."""
    return await chain.client.post("/api/v1/events/batch", json={"events": events}, headers=HEADERS)


@pytest.mark.parametrize(
    ("host", "degraded"),
    [(ESTABLISHED_HOST, False), (NEW_HOST, True)],
    ids=["established host", "new host in statistical warm-up"],
)
async def test_events_posted_over_http_become_recommendations_without_execution(
    host: str,
    degraded: bool,
    migrated_database: Database,
    kafka_settings: KafkaSettings,
    topics: None,
    unique_group: str,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    approved = await approved_models(migrated_database)
    history = await count(migrated_database, SecurityEventRecord)
    events = failed_logins(host)
    later_topics = await end_offsets(kafka_settings, [Topic.THREATS, Topic.RESPONSES])

    async with running_chain(
        migrated_database, kafka_settings, approved, unique_group, monkeypatch
    ) as chain:
        first = await post_batch(chain, events)
        assert first.status_code == 202
        assert first.json()["accepted_count"] == len(events)
        # A client retry of the whole batch (same event ids) must not create a second copy.
        assert (await post_batch(chain, events)).status_code == 202
        await chain.wait_for(PolicyDecisionRecord, len(events))
        await asyncio.sleep(3)  # a wrongly duplicated event would have arrived by now

    db = migrated_database
    sent = [UUID(event["event_id"]) for event in events]
    # Every stage holds exactly one row per event.
    assert await count(db, SecurityEventRecord) - history == len(events)
    assert await count(db, FeatureVectorRecord, FeatureVectorRecord.event_id.in_(sent)) == len(
        events
    )
    assert await count(db, AnomalyResultRecord) == len(events)
    assert await count(db, PolicyDecisionRecord) == len(events)

    async with db.session() as session:
        anomalies = list((await session.execute(select(AnomalyResultRecord))).scalars())
        decisions = list((await session.execute(select(PolicyDecisionRecord))).scalars())
        threats = list((await session.execute(select(ThreatRecord))).scalars())
        links = list((await session.execute(select(ThreatAnomalyRecord))).scalars())

    # The HTTP request's trace id survives all five stages.
    assert {anomaly.trace_id for anomaly in anomalies} == {TRACE}
    assert {decision.trace_id for decision in decisions} == {TRACE}
    # The immune engine turned the anomalies of one host into one threat.
    assert {anomaly.host_id for anomaly in anomalies} == {host}
    assert len(threats) == 1
    assert [link.relation for link in links].count("opened") == 1
    assert len(links) == len(events)
    assert threats[0].event_count == len(events)

    # Detection: all three detectors contribute for a known host; a new host is fused from
    # the other two, and says so.
    payloads = [anomaly.payload for anomaly in anomalies]
    assert {payload["degraded"] for payload in payloads} == {degraded}
    if degraded:
        assert {tuple(payload["missing_detectors"]) for payload in payloads} == {("statistical",)}
        assert all("STATISTICAL_WARMUP" in payload["reason_codes"] for payload in payloads)
    else:
        assert {tuple(payload["missing_detectors"]) for payload in payloads} == {()}
    # The recommendation's confidence is the fusion evidence coverage (0.4 + 0.4 of 1.0 when
    # the statistical detector abstains).
    expected_confidence = 0.8 if degraded else 1.0
    confidences = [decision.state["inputs"]["confidence"] for decision in decisions]
    assert confidences == [pytest.approx(expected_confidence)] * len(decisions)

    # Safety: recommendations are recorded, never executed or published.
    assert {decision.execution for decision in decisions} == {"recommendation_only"}
    assert {decision.role for decision in decisions} == {"authoritative"}
    assert await end_offsets(kafka_settings, [Topic.THREATS, Topic.RESPONSES]) == later_topics


async def test_a_host_bound_token_cannot_drive_another_hosts_recommendations(
    migrated_database: Database,
    kafka_settings: KafkaSettings,
    topics: None,
    unique_group: str,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Audit finding: an agent-bound token could write any host's telemetry (OD-34).

    Detection, threats and recommendations are keyed by ``host_id``. With the token's hosts
    configured, events naming another host are refused at the door and never reach a stage.
    """
    approved = await approved_models(migrated_database)
    agent_id = str(uuid4())
    own_host, victim = NEW_HOST, ESTABLISHED_HOST
    victim_events = SecurityEventRecord.host_id == victim
    victim_vectors = FeatureVectorRecord.host_id == victim
    victim_history = (
        await count(migrated_database, SecurityEventRecord, victim_events),
        await count(migrated_database, FeatureVectorRecord, victim_vectors),
    )
    events = [
        *failed_logins(own_host, agent_id=agent_id, count=4),
        *failed_logins(victim, agent_id=agent_id, count=4),
    ]

    async with running_chain(
        migrated_database,
        kafka_settings,
        approved,
        unique_group,
        monkeypatch,
        API_INGEST_TOKENS=f"agent-{agent_id}:{TOKEN}",
        API_INGEST_CLIENT_HOSTS=f"agent-{agent_id}={own_host}",
    ) as chain:
        response = await post_batch(chain, events)
        assert response.status_code == 202
        body = response.json()
        assert (body["status"], body["accepted_count"], body["rejected_count"]) == (
            "partially_accepted",
            4,
            4,
        )
        assert {item["code"] for item in body["rejected"]} == {"host_mismatch"}
        await chain.wait_for(PolicyDecisionRecord, 4)
        await asyncio.sleep(3)

    db = migrated_database
    hosts = {
        "decisions": select(PolicyDecisionRecord.host_id).distinct(),
        "anomalies": select(AnomalyResultRecord.host_id).distinct(),
        "threats": select(ThreatRecord.host_id).distinct(),
    }
    async with db.session() as session:
        seen = {
            name: set((await session.execute(query)).scalars()) for name, query in hosts.items()
        }
    assert seen == {"decisions": {own_host}, "anomalies": {own_host}, "threats": {own_host}}
    # The victim gained nothing: no event, vector, anomaly, decision or threat.
    assert (
        await count(db, SecurityEventRecord, victim_events),
        await count(db, FeatureVectorRecord, victim_vectors),
    ) == victim_history


FINAL_STATUSES = ("successful", "failed", "cancelled")


async def test_http_events_become_audited_dry_run_responses(
    migrated_database: Database,
    kafka_settings: KafkaSettings,
    topics: None,
    unique_group: str,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Phase 4 behind the real chain: every actionable decision gets one response.

    The response engine runs with its defaults (``DRY_RUN=true``, lab mode off, only
    ``monitor`` and ``alert`` enabled): safe responses complete with their records, any
    containment is denied by the gates, nothing is executed or published, and the HTTP
    request's trace id reaches every response and audit entry.
    """
    approved = await approved_models(migrated_database)
    events = failed_logins(ESTABLISHED_HOST)
    later_topics = await end_offsets(kafka_settings, [Topic.THREATS, Topic.RESPONSES])
    # Every anomaly is at least an alert, so the responses have something to do.
    policy = {
        "RESPONSE_POLICY_MONITOR_SCORE": "0.000001",
        "RESPONSE_POLICY_ALERT_SCORE": "0.000002",
    }

    async with running_chain(
        migrated_database,
        kafka_settings,
        approved,
        unique_group,
        monkeypatch,
        respond=True,
        **policy,
    ) as chain:
        assert (await post_batch(chain, events)).status_code == 202
        await chain.wait_for(PolicyDecisionRecord, len(events))

        async def actionable() -> int:
            return await count(
                migrated_database,
                PolicyDecisionRecord,
                PolicyDecisionRecord.decision != "no_action",
            )

        expected = await actionable()
        assert expected >= 1
        await chain.wait_for(ResponseActionRecord, expected)
        async with asyncio.timeout(WAIT_SECONDS):
            while (
                await count(
                    migrated_database,
                    ResponseActionRecord,
                    ResponseActionRecord.status.in_(FINAL_STATUSES),
                )
                < expected
            ):
                for name, task in chain.workers.items():
                    if task.done():
                        task.result()
                        pytest.fail(f"the {name} stopped")
                await asyncio.sleep(0.25)
        await asyncio.sleep(2)  # a duplicated response would have appeared by now

    db = migrated_database
    sent = {UUID(event["event_id"]) for event in events}
    async with db.session() as session:
        decisions = {
            row.id: row for row in (await session.execute(select(PolicyDecisionRecord))).scalars()
        }
        responses = list((await session.execute(select(ResponseActionRecord))).scalars())
        trails = {row.id: await AuditRepository(session).for_response(row.id) for row in responses}
        lineages = {row.id: await ResponseRepository(session).lineage(row.id) for row in responses}
        alerts = {
            row.id: await session.get(AlertRecord, effect_record_id(row.id, "create_alert"))
            for row in responses
        }
    # One response per actionable rule decision, none for no_action.
    assert len(responses) == expected
    assert {row.decision_id for row in responses} == {
        decision.id for decision in decisions.values() if decision.decision != "no_action"
    }
    for row in responses:
        decision = decisions[row.decision_id]
        assert row.action_type == decision.decision
        assert (row.dry_run, row.lab_mode, row.trace_id) == (True, False, TRACE)
        assert row.rollback_metadata is None  # nothing was ever executed
        if row.impact == "safe":
            assert row.status == "successful"
        else:  # denied by the defaults: never executed, operators told why
            assert (row.status, row.status_reason) == ("cancelled", "action_disabled")
            failed = set(row.gate_report["failed"]) if row.gate_report else set()
            assert {"action_enabled", "lab_mode", "target_allowlisted"} <= failed
        alert = alerts[row.id]
        if row.action_type != "monitor":
            assert alert is not None
            assert alert.trace_id == TRACE
        trail = trails[row.id]
        assert [entry.event_type for entry in trail][:2] == [
            "response.requested",
            "response.validated",
        ]
        assert {entry.trace_id for entry in trail} == {TRACE}
        assert {entry.decision_id for entry in trail} == {row.decision_id}
        lineage = lineages[row.id]
        assert lineage is not None
        assert UUID(str(lineage["security_event_id"])) in sent
    # Nothing is published by Phase 3 or Phase 4 (OD-33, OD-35).
    assert await end_offsets(kafka_settings, [Topic.THREATS, Topic.RESPONSES]) == later_topics
