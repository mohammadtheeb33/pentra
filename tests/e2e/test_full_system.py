"""One run of the whole system, Phase 0 to Phase 5: the loop ADIS exists for.

HTTP → API → Kafka → normalizer → PostgreSQL → feature generator → fusion (Isolation
Forest, Autoencoder and statistical detector, real models) → ``adis.anomalies`` → immune
engine (threats, rule decisions, the eligibility interlock, immune memory with its Redis
cache and learner) → response engine (lab mode, simulated lab) → an operator's approval
→ execution and verification → the analyst's resolution → memory learns → a later
incident of the same behavior is recognized.

The other end-to-end tests each start from a stand-in for some stage (the Phase 5 test
stores its final anomalies directly). Here every incident enters only through HTTP, every
stage is the real service (in-process, against the disposable PostgreSQL, Kafka and
Redis), and three single-event incidents of one behavior hit one lab host:

1. Detection is not calibrated yet: the eligibility interlock refuses execution, so the
   containment is cancelled and the lab is untouched. The analyst still confirms the
   threat: memory learns a verified threat without an action sample.
2. A calibration is approved. One verified encounter does not make the behavior known:
   the rate limit waits for a human, is approved, executed in the lab and verified; the
   analyst resolves the threat and memory learns the verified success.
3. Memory now recognizes the behavior (two verified encounters, read from Redis). The
   policy escalates to ``block`` with visible reason codes, and Phase 4 still waits for an
   authorized human before the lab changes: memory is context, never authorization.

Recommendations are fresh (observed minutes ago), so the statistical detector gets a
recent baseline: three hours of the host's logins (36 five-minute samples; it needs 20),
stored as the normalizer and feature generator would have stored them. Opt-in with ``TEST_E2E=1``.
"""

import asyncio
import json
from collections.abc import AsyncIterator, Awaitable, Callable
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any, Final
from uuid import UUID, uuid4

import pytest
from redis.asyncio import Redis
from sqlalchemy import func, select

from apps.response_engine.lab import SimulatedLabController
from packages.config import KafkaSettings, RedisSettings
from packages.database import Database
from packages.database.models import (
    AnomalyResultRecord,
    ExecutionEligibilityRecord,
    ImmuneMemoryEncounterRecord,
    PolicyDecisionRecord,
    ResponseActionRecord,
    SecurityEventRecord,
    ThreatAnomalyRecord,
)
from packages.database.repositories import (
    AuditRepository,
    FeatureVectorRepository,
    ImmuneMemoryRepository,
    SecurityEventRepository,
    memory_row_id,
)
from packages.events.canonical import parse_canonical_event
from packages.features import EventFeatureVector, ObservationPoint, extract_feature_vector
from packages.immune_memory import Fingerprint, MemorySnapshot
from packages.immune_memory.cache import CACHE_NAMESPACE, MemoryCache
from packages.kafka import Topic
from packages.redis import RedisClient
from packages.security.authorization import AuthorizationError
from packages.threats import ThreatStatus
from tests.e2e.test_full_chain import TOKEN, Chain, count, running_chain
from tests.e2e.test_phase4_pipeline import REASON, has_status, operations, response_of
from tests.integration.detector.fusion_support import approved_models
from tests.integration.kafka.helpers import end_offsets
from tests.integration.response_engine.support import (
    approve_calibration,
    database_now,
    set_threat_status,
)
from tests.services import require_variable
from tests.unit.events.canonical.samples import authentication

pytestmark = pytest.mark.e2e

HOST: Final = "lab-memory-host"
CLIENT: Final = "agent-full-chain"  # running_chain's ingest client, bound here to HOST alone
ACTIONS: Final = "monitor,alert,rate_limit,block"
# Whatever these small models score above zero, the band is rate_limit; a known threat
# escalates it by exactly one step, to block (the statistical score stays below 1, so the
# fused score never reaches the isolate band).
POLICY: Final = {
    # These score bands select the scenario: the v1 rule policy reads them.
    "RESPONSE_POLICY_ALGORITHM": "baseline-rules-v1",
    "RESPONSE_POLICY_MONITOR_SCORE": "0.000001",
    "RESPONSE_POLICY_ALERT_SCORE": "0.000002",
    "RESPONSE_POLICY_RATE_LIMIT_SCORE": "0.000003",
    "RESPONSE_POLICY_BLOCK_SCORE": "0.9999999",
    "RESPONSE_POLICY_ISOLATE_SCORE": "1.0",
}
ESCALATED: Final = [
    "SCORE_IN_RATE_LIMIT_BAND",
    "IMMUNE_MEMORY_RECOGNIZED",
    "ESCALATED_KNOWN_THREAT",
]


@pytest.fixture(autouse=True)
def opted_in() -> None:
    """Part of the opt-in end-to-end suite."""
    require_variable("TEST_E2E", "set TEST_E2E=1 to run the end-to-end suite")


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


async def recent_history(database: Database, *, until: datetime) -> None:
    """Three hours of the host's logins, one a minute, ending at ``until`` (its baseline)."""
    events = []
    for index in range(180):
        at = until - timedelta(minutes=179 - index)
        events.append(
            parse_canonical_event(
                authentication(
                    timestamp=at.isoformat(),
                    received_at=at.isoformat(),
                    host_id=HOST,
                    success=index % 3 == 0,
                    failure_reason=None if index % 3 == 0 else "invalid_credentials",
                )
            )
        )
    vectors = [
        EventFeatureVector.from_vector(
            event.event_id, extract_feature_vector(events, ObservationPoint.for_event(event))
        )
        for event in events
    ]
    async with database.transaction() as session:
        await SecurityEventRepository(session).store_events_batch(events)
        await FeatureVectorRepository(session).store_vectors(vectors)


async def incident(chain: Chain, at: datetime) -> tuple[UUID, str]:
    """One failed login of the behavior, posted over HTTP with its own trace."""
    trace = uuid4().hex
    event = authentication(event_id=str(uuid4()), host_id=HOST, timestamp=at.isoformat())
    response = await chain.client.post(
        "/api/v1/events/batch",
        json={"events": [event]},
        headers={
            "Authorization": f"Bearer {TOKEN}",
            "traceparent": f"00-{trace}-00f067aa0ba902b7-01",
        },
    )
    assert response.status_code == 202
    assert response.json()["accepted_count"] == 1
    return UUID(str(event["event_id"])), trace


async def eventually[T](chain: Chain, fetch: Callable[[], Awaitable[T | None]]) -> T:
    """The first value ``fetch`` finds, failing fast if a worker stopped."""
    found: list[T] = []

    async def ready() -> bool:
        value = await fetch()
        if value is not None:
            found.append(value)
        return value is not None

    await chain.until(ready)
    return found[-1]


async def decision_on(database: Database, event_id: UUID) -> PolicyDecisionRecord | None:
    """The rule decision on the anomaly of ``event_id``, once recorded."""
    async with database.session() as session:
        return (
            await session.execute(
                select(PolicyDecisionRecord)
                .join(
                    AnomalyResultRecord,
                    AnomalyResultRecord.id == PolicyDecisionRecord.anomaly_result_id,
                )
                .where(
                    AnomalyResultRecord.event_id == event_id,
                    PolicyDecisionRecord.policy_type == "rule",
                )
            )
        ).scalar_one_or_none()


async def eligibility_of(database: Database, decision_id: UUID) -> ExecutionEligibilityRecord:
    """The interlock's verdict on a decision."""
    async with database.session() as session:
        verdict = await session.get(ExecutionEligibilityRecord, decision_id)
    assert verdict is not None
    return verdict


async def encounter_of(database: Database, threat_id: UUID) -> ImmuneMemoryEncounterRecord | None:
    """The memory encounter learned from a threat, once learned."""
    async with database.session() as session:
        return (
            await session.execute(
                select(ImmuneMemoryEncounterRecord).where(
                    ImmuneMemoryEncounterRecord.threat_id == threat_id
                )
            )
        ).scalar_one_or_none()


async def fingerprint_of(database: Database, threat_id: UUID | None) -> tuple[Fingerprint, UUID]:
    """A threat's behavior fingerprint and the anomaly it was computed from."""
    assert threat_id is not None
    async with database.session() as session:
        stored = await ImmuneMemoryRepository(session).fingerprint(threat_id)
    assert stored is not None
    return stored.fingerprint, stored.source_anomaly_result_id


async def memory_of(database: Database, fingerprint: Fingerprint) -> MemorySnapshot:
    """The memory of a behavior."""
    async with database.session() as session:
        memory = await ImmuneMemoryRepository(session).memory(fingerprint)
    assert memory is not None
    return memory


async def lab_summary(state: Path) -> dict[str, Any]:
    """What the simulated lab holds for the host, read from its state file."""
    lab = SimulatedLabController([HOST], state_path=state)
    return dict((await lab.describe(HOST)).summary())


async def test_one_run_from_http_through_immune_memory_and_back(
    migrated_database: Database,
    kafka_settings: KafkaSettings,
    topics: None,
    unique_group: str,
    redis_settings: RedisSettings,
    inspector: MemoryCache,
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    db = migrated_database
    approved = await approved_models(db)
    start = await database_now(db)
    await recent_history(db, until=start - timedelta(minutes=21))
    lab_state = tmp_path / "lab-state.json"
    later_topics = await end_offsets(kafka_settings, [Topic.THREATS, Topic.RESPONSES])
    environment = {
        **POLICY,
        "API_INGEST_CLIENT_HOSTS": f"{CLIENT}={HOST}",
        "IMMUNE_CALIBRATION_CACHE_SECONDS": "0",
        "IMMUNE_MEMORY_CACHE_ENABLED": "true",
        "IMMUNE_MEMORY_LEARN_INTERVAL_SECONDS": "0.2",
        "IMMUNE_MEMORY_SETTLE_SECONDS": "0",
        "DRY_RUN": "false",
        "RESPONSE_LAB_MODE": "true",
        "RESPONSE_LAB_TARGETS": HOST,
        "RESPONSE_LAB_STATE_PATH": str(lab_state),
        "RESPONSE_ENABLED_ACTIONS": ACTIONS,
        "RESPONSE_OPERATORS": json.dumps({"alice": "analyst", "olivia": "admin"}),
    }

    async with running_chain(
        db,
        kafka_settings,
        approved,
        unique_group,
        monkeypatch,
        respond=True,
        **environment,
    ) as chain:
        # 1. Not calibrated: the interlock refuses execution; the analyst confirms anyway.
        event1, trace1 = await incident(chain, start - timedelta(minutes=13))
        first = await eventually(chain, lambda: decision_on(db, event1))
        threat1 = first.threat_id
        assert threat1 is not None
        assert (first.decision, first.reason_codes) == ("rate_limit", ["SCORE_IN_RATE_LIMIT_BAND"])
        assert first.state["memory"]["recognition"] == "no_memory"
        verdict = await eligibility_of(db, first.id)
        assert not verdict.eligible
        assert "DETECTION_NOT_CALIBRATED" in verdict.blockers
        await chain.until(has_status(db, first.id, "cancelled"))
        refused = await response_of(db, first.id)
        assert refused is not None
        assert (refused.status_reason, refused.started_at) == ("not_eligible", None)
        assert (await lab_summary(lab_state))["controls"] == 0
        await set_threat_status(db, threat1, ThreatStatus.RESOLVED)
        learned = await eventually(chain, lambda: encounter_of(db, threat1))
        assert (learned.classification, learned.action_outcome, learned.action_success) == (
            "verified_threat",
            "not_executed",
            None,
        )

        # 2. Calibrated: one verified encounter is not recognition; a human approves,
        #    the lab executes and verifies, and memory learns the verified success.
        await approve_calibration(db, first.anomaly_result_id)
        event2, trace2 = await incident(chain, start - timedelta(minutes=7))
        second = await eventually(chain, lambda: decision_on(db, event2))
        threat2 = second.threat_id
        assert threat2 is not None
        assert threat2 != threat1  # the first one was resolved: a new threat
        assert (second.decision, second.reason_codes) == (
            "rate_limit",
            ["SCORE_IN_RATE_LIMIT_BAND"],
        )
        assert second.state["memory"]["recognition"] == "insufficient_evidence"
        assert second.state["memory"]["verified_threat_count"] == 1
        assert (await eligibility_of(db, second.id)).eligible
        await chain.until(has_status(db, second.id, "pending_approval"))
        assert (await lab_summary(lab_state))["controls"] == 0
        limit = await response_of(db, second.id)
        assert limit is not None
        await operations(db).approve(limit.id, actor="alice", reason=REASON)
        await chain.until(has_status(db, second.id, "successful"))
        assert (await lab_summary(lab_state))["rate_limit_per_minute"] is not None
        await set_threat_status(db, threat2, ThreatStatus.RESOLVED)
        learned = await eventually(chain, lambda: encounter_of(db, threat2))
        assert (learned.action, learned.action_outcome, learned.action_success) == (
            "rate_limit",
            "verified_success",
            True,
        )
        fingerprint, _ = await fingerprint_of(db, threat2)
        memory = await memory_of(db, fingerprint)
        assert (memory.revision, memory.aggregate.verified_threat_count) == (2, 2)

        async def cached() -> bool:
            return await inspector.get(fingerprint) == ("hit", memory)

        await chain.until(cached)  # the learner refreshed Redis after its commit

        # 3. Recognized from Redis: escalated with visible reasons; still a human's call.
        event3, trace3 = await incident(chain, start - timedelta(minutes=1))
        third = await eventually(chain, lambda: decision_on(db, event3))
        assert third.threat_id is not None
        assert third.threat_id not in (threat1, threat2)
        assert (third.decision, third.reason_codes) == ("block", ESCALATED)
        recognized = third.state["memory"]
        assert (recognized["recognition"], recognized["source"]) == ("recognized", "cache")
        assert (recognized["verified_threat_count"], recognized["memory_revision"]) == (2, 2)
        assert third.state["known_threat"] == {"analyst": False, "immune_memory": True}
        assert (await eligibility_of(db, third.id)).eligible
        await chain.until(has_status(db, third.id, "pending_approval"))
        block = await response_of(db, third.id)
        assert block is not None
        assert block.approval_mode == "human_required"
        await asyncio.sleep(1)  # many engine polls: nothing moves without a human
        pending = await response_of(db, third.id)
        assert pending is not None
        assert pending.status == "pending_approval"
        assert (await lab_summary(lab_state))["inbound_blocked"] is False
        with pytest.raises(AuthorizationError):
            await operations(db).approve(block.id, actor="victor", reason=REASON)
        await operations(db).approve(block.id, actor="olivia", reason=REASON)
        await chain.until(has_status(db, third.id, "successful"))

    lab = await lab_summary(lab_state)
    assert (lab["controls"], lab["inbound_blocked"]) == (2, True)
    assert lab["rate_limit_per_minute"] is not None

    # One row per incident at every stage, from the security event to the response.
    sent = [event1, event2, event3]
    traces = {event1: trace1, event2: trace2, event3: trace3}
    assert await count(db, SecurityEventRecord, SecurityEventRecord.event_id.in_(sent)) == 3
    async with db.session() as session:
        anomalies = list(
            (
                await session.execute(
                    select(AnomalyResultRecord).where(AnomalyResultRecord.event_id.in_(sent))
                )
            ).scalars()
        )
        decisions = list(
            (
                await session.execute(
                    select(PolicyDecisionRecord).where(PolicyDecisionRecord.policy_type == "rule")
                )
            ).scalars()
        )
        responses = list((await session.execute(select(ResponseActionRecord))).scalars())
        opened = int(
            (
                await session.execute(
                    select(func.count())
                    .select_from(ThreatAnomalyRecord)
                    .where(ThreatAnomalyRecord.relation == "opened")
                )
            ).scalar_one()
        )
        trails = {row.id: await AuditRepository(session).for_response(row.id) for row in responses}
    assert len(anomalies) == len(decisions) == len(responses) == opened == 3
    for anomaly in anomalies:
        # Detection: all three real detectors contributed, and the HTTP trace survived.
        assert (anomaly.payload["degraded"], anomaly.payload["missing_detectors"]) == (False, [])
        assert anomaly.trace_id == traces[anomaly.event_id]
    by_anomaly = {anomaly.id: anomaly for anomaly in anomalies}
    for decision in decisions:
        assert decision.trace_id == traces[by_anomaly[decision.anomaly_result_id].event_id]
    for response in responses:
        assert response.trace_id == next(
            d.trace_id for d in decisions if d.id == response.decision_id
        )
        trail = trails[response.id]
        # The response engine's and the operators' entries carry the response's trace. The
        # learner's memory entries belong to no request: they name the threat and the
        # response they learned from instead (IMMUNE_MEMORY.md §8).
        assert {e.trace_id for e in trail if e.resource_type == "response"} == {response.trace_id}
        learned_from = [e for e in trail if e.resource_type == "immune_memory"]
        assert {(e.threat_id, e.trace_id) for e in learned_from} <= {(response.threat_id, None)}
    assert [e.event_type for e in trails[limit.id] if e.resource_type == "response"] == [
        "response.requested",
        "response.validated",
        "approval.requested",
        "approval.approved",
        "execution.started",
        "verification.succeeded",
        "execution.succeeded",
    ]
    assert [e.event_type for e in trails[limit.id] if e.resource_type == "immune_memory"] == [
        "memory.encounter_appended",
        "memory.aggregate_updated",
    ]

    # One behavior: the same fingerprint for all three threats, each from its opening anomaly.
    fingerprints = [await fingerprint_of(db, d.threat_id) for d in (first, second, third)]
    assert {value for value, _ in fingerprints} == {fingerprint}
    assert [source for _, source in fingerprints] == [
        first.anomaly_result_id,
        second.anomaly_result_id,
        third.anomaly_result_id,
    ]
    # The memory is exactly what its append-only evidence says.
    async with db.session() as session:
        recomputed = await ImmuneMemoryRepository(session).recompute(memory_row_id(fingerprint))
    assert recomputed.aggregate == (await memory_of(db, fingerprint)).aggregate

    # Phases 3 to 5 publish nothing (OD-33, OD-35).
    assert await end_offsets(kafka_settings, [Topic.THREATS, Topic.RESPONSES]) == later_topics
