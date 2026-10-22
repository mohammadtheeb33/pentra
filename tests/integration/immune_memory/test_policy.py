"""Known-threat lookup and policy integration: scenarios A to H (step 5.5).

The real immune processor decides with immune memory read through the store (Supabase,
and Redis where a scenario says so). Memory is learned by the real learner from
classified threats, and from real Phase 4 outcomes where effectiveness matters.
"""

from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import numpy as np
import pytest
from redis.asyncio import Redis
from sqlalchemy import func, select, text

from apps.immune_engine.memory import MemoryLookup, MemoryStore
from apps.immune_engine.metrics import ImmuneMetrics
from apps.immune_engine.processor import LoadedDQN, Outcome
from packages.config import RedisSettings
from packages.database import Database
from packages.database.models import (
    AuditLogRecord,
    ImmuneMemoryEncounterRecord,
    PolicyDecisionRecord,
)
from packages.database.repositories import ImmuneMemoryRepository, decision_id
from packages.dqn.contract import OBSERVATION_FIELDS, OBSERVATION_VERSION
from packages.immune_memory import ActionHistory, Fingerprint, MemoryContext, RecognitionPolicy
from packages.immune_memory.cache import CACHE_NAMESPACE, MemoryCache
from packages.redis import RedisClient
from packages.response import ResponsePolicy
from packages.threats import ThreatStatus
from tests.integration.immune_engine.support import always, final, processor, registered_dqn
from tests.integration.immune_memory.support import (
    OTHER_BEHAVIOR,
    memory_processor,
    open_threat,
    store_behavior,
)
from tests.integration.immune_memory.test_cache import SwitchableConnection
from tests.integration.immune_memory.test_learning import (
    HOSTS,
    REASON,
    contain,
    learner,
    operations,
)
from tests.integration.response_engine.support import (
    TRACE,
    FaultyLab,
    approve_calibration,
    build_engine,
    database_now,
    engine_settings,
    forcing_policy,
    lab_settings,
    response_for,
    set_threat_status,
    stored_anomaly,
)

pytestmark = pytest.mark.integration

# A score in the rate-limit band: a known threat escalates it to block (one step).
SCORE = 0.75


async def remember(
    database: Database, *, verified: int = 0, false_positives: int = 0, prefix: str = "past"
) -> Fingerprint:
    """Threats with the shared behavior, classified and learned; their fingerprint."""
    fingerprint: Fingerprint | None = None
    for index in range(verified + false_positives):
        opened = await open_threat(database, host=f"{prefix}-{index}")
        status = ThreatStatus.RESOLVED if index < verified else ThreatStatus.FALSE_POSITIVE
        await set_threat_status(database, opened.threat_id, status)
        fingerprint = opened.behavior.expected().fingerprint
    await learner(database).run_once()
    assert fingerprint is not None
    return fingerprint


async def decide(
    database: Database,
    *,
    host: str,
    features: dict[str, float] | None = None,
    at: datetime | None = None,
    **kwargs: Any,  # noqa: ANN401
) -> tuple[Outcome, PolicyDecisionRecord]:
    """A new anomaly of the shared behavior on ``host``, decided with immune memory."""
    behavior = await store_behavior(database, host=host, score=SCORE, features=features, at=at)
    outcome = await memory_processor(database, **kwargs).process(
        await final(database, behavior.anomaly_id)
    )
    async with database.session() as session:
        rule = (
            await session.execute(
                select(PolicyDecisionRecord).where(
                    PolicyDecisionRecord.anomaly_result_id == behavior.anomaly_id,
                    PolicyDecisionRecord.policy_type == "rule",
                )
            )
        ).scalar_one()
    return outcome, rule


def context_of(rule: PolicyDecisionRecord) -> MemoryContext:
    return MemoryContext.model_validate(rule.state["memory"])


async def test_a_new_unknown_threat_has_no_memory(migrated_database: Database) -> None:
    """Scenario A."""
    outcome, rule = await decide(migrated_database, host="new-1")
    context = context_of(rule)
    assert (context.status, context.recognition, context.known_threat) == (
        "not_found",
        "no_memory",
        False,
    )
    assert context.fingerprint is not None
    assert (rule.decision, rule.reason_codes) == ("rate_limit", ["SCORE_IN_RATE_LIMIT_BAND"])
    assert rule.state_version == "rule-input-v3"
    assert rule.state["inputs"]["memory"] == {"recognized": False, "false_positive_history": False}
    assert rule.state["sources"]["known_threat"] == "threat.known_threat|immune_memory"
    assert rule.state["known_threat"] == {"analyst": False, "immune_memory": False}
    assert (outcome.memory_status, outcome.memory_reason_codes) == ("not_found", ())


async def test_a_historically_verified_threat_is_recognized(migrated_database: Database) -> None:
    """Scenario B: the history reaches the policy, visibly, through the known-threat rule."""
    fingerprint = await remember(migrated_database, verified=2)
    outcome, rule = await decide(migrated_database, host="new-2")
    context = context_of(rule)
    assert (context.status, context.recognition, context.known_threat) == (
        "found",
        "recognized",
        True,
    )
    assert context.fingerprint == fingerprint.value
    assert (context.verified_threat_count, context.false_positive_count) == (2, 0)
    assert (context.evidence_strength, context.memory_revision) == ("sufficient", 2)
    assert rule.decision == "block"
    assert rule.reason_codes == [
        "SCORE_IN_RATE_LIMIT_BAND",
        "IMMUNE_MEMORY_RECOGNIZED",
        "ESCALATED_KNOWN_THREAT",
    ]
    assert rule.state["known_threat"] == {"analyst": False, "immune_memory": True}
    assert rule.state["inputs"]["known_threat"] is True
    assert outcome.memory_reason_codes == ("IMMUNE_MEMORY_RECOGNIZED",)
    assert (outcome.memory_fingerprint, outcome.memory_revision) == (fingerprint.value, 2)
    # One verified encounter is not enough evidence to call it known.
    _, weak = await decide(migrated_database, host="new-3", features=OTHER_BEHAVIOR)
    assert context_of(weak).recognition == "no_memory"


async def test_insufficient_and_old_evidence_is_not_recognized(
    migrated_database: Database,
) -> None:
    await remember(migrated_database, verified=1)
    _, rule = await decide(migrated_database, host="new-4")
    context = context_of(rule)
    assert (context.recognition, context.evidence_strength, rule.decision) == (
        "insufficient_evidence",
        "insufficient",
        "rate_limit",
    )
    await remember(migrated_database, verified=1, prefix="later")
    policy = RecognitionPolicy(max_age_days=10)
    _, fresh = await decide(migrated_database, host="new-5", recognition=policy)
    assert context_of(fresh).recognition == "recognized"
    # The same memory, for an anomaly observed 30 days after it was last seen: too old.
    later = datetime.now(UTC) + timedelta(days=30)
    _, old = await decide(migrated_database, host="new-6", at=later, recognition=policy)
    assert (context_of(old).recognition, context_of(old).known_threat) == ("stale_memory", False)
    assert old.decision == "rate_limit"


async def test_a_false_positive_heavy_history_is_visible_and_never_known(
    migrated_database: Database,
) -> None:
    """Scenario C: the policy sees the false positives, and they lower nothing."""
    await remember(migrated_database, verified=2, false_positives=2)
    _, rule = await decide(migrated_database, host="new-7")
    context = context_of(rule)
    assert (context.false_positive_count, context.verified_threat_count) == (2, 2)
    assert (context.false_positive_ratio, context.false_positive_history) == (0.5, True)
    assert (context.recognition, context.known_threat) == ("false_positive_history", False)
    assert rule.decision == "rate_limit"  # exactly what no memory would give
    assert rule.reason_codes == [
        "SCORE_IN_RATE_LIMIT_BAND",
        "IMMUNE_MEMORY_FALSE_POSITIVE_HISTORY",
    ]
    assert rule.state["inputs"]["memory"] == {"recognized": False, "false_positive_history": True}


async def test_the_best_historical_action_is_advisory_and_phase4_stays_authoritative(
    migrated_database: Database, tmp_path: Path
) -> None:
    """Scenario D: memory's best action is visible history; only Phase 4 executes.

    History: three blocks executed for real in the lab, verified, their threats resolved
    and learned, so ``block`` is the historical best action. A new similar threat is
    recognized and its context shows that history, but the recommendation is the rule
    policy's (its band, one known-threat step up) and Phase 4 applies every gate as
    before: with the default configuration it is denied; in the lab it waits for a human,
    nothing is applied before one approves, and what runs is the recommendation.
    """
    database = migrated_database
    lab = FaultyLab(HOSTS)
    history = [await contain(database, tmp_path, lab, host=host) for host in HOSTS[:3]]
    for item in history:
        await set_threat_status(database, item.threat_id, ThreatStatus.RESOLVED)
    await learner(database).run_once()
    applied = list(lab.applies)
    assert len(applied) == 3

    policy = forcing_policy("alert")  # a score of 0.5 is in the alert band

    async def new_threat(host: str) -> tuple[PolicyDecisionRecord, MemoryContext]:
        anomaly_id, _ = await stored_anomaly(
            database, host=host, at=await database_now(database), score=0.5, trusted=True
        )
        await approve_calibration(database, anomaly_id)
        worker = memory_processor(
            database,
            rule_policy=policy,
            immune_threat_min_score=0.1,
            immune_calibration_cache_seconds=0,
        )
        await worker.process(await final(database, anomaly_id, trace_id=TRACE))
        async with database.session() as session:
            rule = await session.get(
                PolicyDecisionRecord, decision_id(anomaly_id, "rule", policy.version)
            )
        assert rule is not None
        return rule, context_of(rule)

    rule, context = await new_threat(HOSTS[3])
    assert (context.recognition, context.verified_threat_count) == ("recognized", 3)
    assert (context.historical_best_action, context.historical_success_ratio) == ("block", 1.0)
    assert (context.historical_best_action_samples, context.response_sample_count) == (3, 3)
    assert context.action_history == {
        "block": ActionHistory(samples=3, successes=3, success_ratio=1.0)
    }
    # The recommendation is the rule policy's, not the historical best action.
    assert rule.decision == "rate_limit"
    assert rule.reason_codes == [
        "SCORE_IN_ALERT_BAND",
        "IMMUNE_MEMORY_RECOGNIZED",
        "ESCALATED_KNOWN_THREAT",
    ]
    assert rule.execution == "recommendation_only"

    # Phase 4 with its defaults (dry run, no lab mode, containment disabled): denied.
    await build_engine(database, engine_settings(), lab=lab).run_once()
    denied = await response_for(database, rule.id)
    assert (denied.status, denied.status_reason, denied.action_type) == (
        "cancelled",
        "action_disabled",
        "rate_limit",
    )
    assert denied.gate_report is not None
    assert {"action_enabled", "lab_mode"} <= set(denied.gate_report["failed"])
    assert lab.applies == applied

    # Phase 4 in the lab with every gate open: a human must still approve.
    lab_engine = build_engine(
        database, lab_settings(tmp_path, response_lab_targets=",".join(HOSTS)), lab=lab
    )
    rule, context = await new_threat(HOSTS[4])
    assert (context.historical_best_action, rule.decision) == ("block", "rate_limit")
    await lab_engine.run_once()
    waiting = await response_for(database, rule.id)
    assert (waiting.status, waiting.approval_mode, waiting.action_type) == (
        "pending_approval",
        "human_required",
        "rate_limit",
    )
    await lab_engine.run_once()
    assert lab.applies == applied  # nothing is applied before a human approves
    await operations(database).approve(waiting.id, actor="alice", reason=REASON)
    await lab_engine.run_once()
    executed = await response_for(database, rule.id)
    assert (executed.status, executed.action_type, executed.dry_run) == (
        "successful",
        "rate_limit",
        False,
    )
    assert len(lab.applies) == len(applied) + 1
    effect = (await lab.describe(HOSTS[4])).summary()
    assert effect["rate_limit_per_minute"] is not None  # the recommendation ran
    assert effect["inbound_blocked"] is False  # the historical best action did not


async def test_a_threats_own_outcome_is_never_evidence_about_itself(
    migrated_database: Database,
) -> None:
    """ADIS-P45-003: no decision sees its own threat's classification as history.

    Threats A and B (one behavior) are resolved and learned: two verified encounters.
    Deciding A's own anomaly again (a new policy version re-decides it) and a new anomaly
    joining A after it was reopened both leave A's encounter out: one verified encounter,
    not enough evidence. A new threat C still sees both.
    """
    first = await open_threat(migrated_database, host="self-1")
    second = await open_threat(migrated_database, host="self-2")
    for item in (first, second):
        await set_threat_status(migrated_database, item.threat_id, ThreatStatus.RESOLVED)
    await learner(migrated_database).run_once()

    replayed = await memory_processor(
        migrated_database, rule_policy=ResponsePolicy(revision="replay")
    ).process(await final(migrated_database, first.behavior.anomaly_id))
    assert (replayed.relation, replayed.threat_id) == ("existing", first.threat_id)
    async with migrated_database.session() as session:
        rule = (
            await session.execute(
                select(PolicyDecisionRecord).where(
                    PolicyDecisionRecord.anomaly_result_id == first.behavior.anomaly_id
                )
            )
        ).scalar_one()
    context = context_of(rule)
    assert (context.own_encounter_excluded, context.verified_threat_count) == (True, 1)
    assert (context.recognition, context.memory_revision) == ("insufficient_evidence", 2)

    # Reopened, and not yet retracted (the classification has not settled): a new anomaly
    # joins A, and A's earlier resolution is still not evidence about A.
    await set_threat_status(migrated_database, first.threat_id, ThreatStatus.OPEN)
    outcome, joined = await decide(migrated_database, host="self-1")
    assert (outcome.relation, outcome.threat_id) == ("joined", first.threat_id)
    assert (context_of(joined).own_encounter_excluded, context_of(joined).recognition) == (
        True,
        "insufficient_evidence",
    )
    assert joined.decision == "rate_limit"  # not escalated by its own history

    _, other = await decide(migrated_database, host="self-3")
    assert (context_of(other).own_encounter_excluded, context_of(other).recognition) == (
        False,
        "recognized",
    )
    assert context_of(other).verified_threat_count == 2


async def test_a_redis_outage_falls_back_to_supabase(
    migrated_database: Database, redis_settings: RedisSettings
) -> None:
    """Scenario E: the same context, read from Supabase."""
    await remember(migrated_database, verified=2)
    raw = Redis.from_url(redis_settings.redis_url.get_secret_value())
    connection = SwitchableConnection(raw)
    client = RedisClient(
        connection,
        prefix=redis_settings.redis_key_prefix,
        namespace=CACHE_NAMESPACE,
        health_timeout_seconds=1.0,
    )
    cache = MemoryCache(client, ttl_seconds=60)
    try:
        _, cached = await decide(migrated_database, host="new-8", cache=cache)
        _, warm = await decide(migrated_database, host="new-9", cache=cache)
        connection.down = True
        metrics = ImmuneMetrics()
        _, fallback = await decide(migrated_database, host="new-10", cache=cache, metrics=metrics)
    finally:
        connection.down = False
        keys = [key async for key in raw.scan_iter(f"{redis_settings.redis_key_prefix}:*")]
        if keys:
            await raw.delete(*keys)
        await raw.aclose()
    assert [context_of(rule).source for rule in (cached, warm, fallback)] == [
        "database",
        "cache",
        "database",
    ]
    assert {context_of(rule).known_threat for rule in (cached, warm, fallback)} == {True}
    assert {rule.decision for rule in (cached, warm, fallback)} == {"block"}
    assert metrics.registry.get_sample_value("adis_immune_memory_redis_fallbacks_total") == 1


async def test_other_fingerprint_versions_are_never_matched(migrated_database: Database) -> None:
    """Scenario F: a memory stored under another version of the same digest is ignored."""
    fingerprint = await remember(migrated_database, verified=3)
    async with migrated_database.transaction() as session:
        # The same digest stored under another scheme version (as a future scheme might).
        await session.execute(
            text(
                "INSERT INTO adis.immune_memory (id, fingerprint_type, fingerprint_version, "
                "fingerprint, first_seen, last_seen, encounter_count, verified_threat_count, "
                "revision) SELECT gen_random_uuid(), 'behavior', 2, fingerprint, first_seen, "
                "last_seen, 9, 9, 1 FROM adis.immune_memory WHERE fingerprint = :value"
            ),
            {"value": fingerprint.value},
        )
    async with migrated_database.session() as session:
        versions: list[int] = sorted(
            (
                await session.execute(
                    text(
                        "SELECT fingerprint_version FROM adis.immune_memory "
                        "WHERE fingerprint = :value"
                    ),
                    {"value": fingerprint.value},
                )
            ).scalars()
        )
    assert versions == [1, 2]
    _, rule = await decide(migrated_database, host="new-11")
    context = context_of(rule)
    assert (context.fingerprint_version, context.memory_revision) == (1, 3)
    assert context.verified_threat_count == 3  # the v1 memory (3), never the v2 one (9)
    store = MemoryStore(migrated_database, cache=None, metrics=ImmuneMetrics())
    lookup = MemoryLookup(store, policy=RecognitionPolicy(), metrics=ImmuneMetrics())
    with pytest.raises(ValueError, match="unsupported"):
        Fingerprint.of("behavior", 2, fingerprint.value)
    v1 = await lookup.lookup(fingerprint, as_of=datetime.now(UTC))
    assert v1.fingerprint_version == 1


async def test_lookups_and_replays_change_nothing(migrated_database: Database) -> None:
    """Scenario G."""
    fingerprint = await remember(migrated_database, verified=2)
    snapshot = await audit_and_memory(migrated_database, fingerprint)
    store = MemoryStore(migrated_database, cache=None, metrics=ImmuneMetrics())
    lookup = MemoryLookup(store, policy=RecognitionPolicy(), metrics=ImmuneMetrics())
    contexts = [await lookup.lookup(fingerprint, as_of=datetime.now(UTC)) for _ in range(10)]
    assert len({context.model_dump_json() for context in contexts}) == 1
    behavior = await store_behavior(migrated_database, host="new-12", score=SCORE)
    worker = memory_processor(migrated_database)
    outcomes = [
        await worker.process(await final(migrated_database, behavior.anomaly_id)) for _ in range(3)
    ]
    assert [outcome.rule_created for outcome in outcomes] == [True, False, False]
    assert await audit_and_memory(migrated_database, fingerprint) == snapshot
    async with migrated_database.session() as session:
        decisions = (
            await session.execute(
                select(func.count())
                .select_from(PolicyDecisionRecord)
                .where(PolicyDecisionRecord.anomaly_result_id == behavior.anomaly_id)
            )
        ).scalar_one()
    assert decisions == 1


async def audit_and_memory(database: Database, fingerprint: Fingerprint) -> tuple[Any, ...]:
    async with database.session() as session:
        memory = await ImmuneMemoryRepository(session).memory(fingerprint)
        encounters = (
            await session.execute(select(func.count()).select_from(ImmuneMemoryEncounterRecord))
        ).scalar_one()
        audits = (
            await session.execute(select(func.count()).select_from(AuditLogRecord))
        ).scalar_one()
        updated: datetime | None = (
            await session.execute(text("SELECT max(updated_at) FROM adis.immune_memory"))
        ).scalar_one()
    assert memory is not None
    return memory, encounters, audits, updated


async def test_the_shadow_dqn_sees_memory_recognition_in_its_trained_component(
    migrated_database: Database,
) -> None:
    """Scenario H: no new state component, so no new observation version.

    ``known_threat`` (component 2) was trained as "immune memory recognizes this
    activity"; memory now feeds it. ``adis-rl-observation-v1`` artifacts stay valid, and
    an artifact declaring another observation version is refused at load (unit tests:
    ``tests/unit/dqn/test_artifacts.py``).
    """
    assert OBSERVATION_VERSION == "adis-rl-observation-v1"
    assert OBSERVATION_FIELDS[2] == "known_threat"
    assert len(OBSERVATION_FIELDS) == 16
    await remember(migrated_database, verified=2)
    version_id = await registered_dqn(migrated_database)
    dqn = LoadedDQN(policy=always("alert"), registry_version_id=version_id)
    behavior = await store_behavior(migrated_database, host="new-13", score=SCORE)
    outcome = await memory_processor(migrated_database, dqn=dqn).process(
        await final(migrated_database, behavior.anomaly_id)
    )
    assert outcome.dqn_decision == "alert"
    async with migrated_database.session() as session:
        shadow = (
            await session.execute(
                select(PolicyDecisionRecord).where(
                    PolicyDecisionRecord.anomaly_result_id == behavior.anomaly_id,
                    PolicyDecisionRecord.policy_type == "dqn",
                )
            )
        ).scalar_one()
    assert shadow.state_version == OBSERVATION_VERSION
    observation = np.array(shadow.state["observation"], dtype=np.float32)
    assert observation.shape == (16,)
    assert observation[2] == 1.0  # recognized by immune memory
    assert shadow.state["inputs"]["known_threat"] is True
    assert shadow.state["sources"]["known_threat"] == "threat.known_threat|immune_memory"
    assert shadow.state["sources"]["response_success_rate"] == "no_executed_responses"
    assert shadow.role == "shadow"  # never authoritative


async def test_disabled_memory_and_unfingerprintable_behavior_are_explicit(
    migrated_database: Database,
) -> None:
    """Degraded behavior is recorded, never a silent known or unknown."""
    behavior = await store_behavior(migrated_database, host="new-14", score=SCORE)
    await processor(migrated_database).process(await final(migrated_database, behavior.anomaly_id))
    async with migrated_database.session() as session:
        rule = (
            await session.execute(
                select(PolicyDecisionRecord).where(
                    PolicyDecisionRecord.anomaly_result_id == behavior.anomaly_id
                )
            )
        ).scalar_one()
    assert rule.state["memory"]["status"] == "disabled"
    assert rule.state["inputs"]["memory"] is None
    assert rule.state["sources"]["known_threat"] == "threat.known_threat"
    # A feature vector that cannot be fingerprinted: decided without memory, and said so.
    broken = await store_behavior(migrated_database, host="new-15", score=SCORE)
    async with migrated_database.transaction() as session:
        await session.execute(
            text(
                "UPDATE adis.feature_vectors SET features = features - 'event_rate' WHERE id = :id"
            ),
            {"id": broken.vector.id},
        )
    outcome = await memory_processor(migrated_database).process(
        await final(migrated_database, broken.anomaly_id)
    )
    assert outcome.memory_status == "no_fingerprint"
    assert outcome.rule_decision == "rate_limit"


async def test_an_inconsistent_stored_memory_is_reported_and_never_used(
    migrated_database: Database,
) -> None:
    """ADIS-P45-006: a stored memory that fails validation is never used, and says so."""
    await remember(migrated_database, verified=2)
    async with migrated_database.transaction() as session:
        # A best action the counts do not support (no CHECK can express best-action-v1).
        await session.execute(
            text("UPDATE adis.immune_memory SET best_action = 'isolate', revision = revision + 1")
        )
    metrics = ImmuneMetrics()
    outcome, rule = await decide(migrated_database, host="new-17", metrics=metrics)
    context = context_of(rule)
    assert (context.status, context.recognition, context.known_threat) == ("invalid", None, False)
    assert rule.state["inputs"]["memory"] is None
    assert (outcome.memory_status, rule.decision) == ("invalid", "rate_limit")
    invalid = {"status": "invalid", "recognition": "none"}
    assert metrics.registry.get_sample_value("adis_immune_memory_recognitions_total", invalid) == 1


async def test_an_unreachable_database_records_no_decision(migrated_database: Database) -> None:
    """A lookup that cannot reach Supabase raises: nothing is recorded with a guess."""
    await remember(migrated_database, verified=2)
    behavior = await store_behavior(migrated_database, host="new-16", score=SCORE)

    class Unreachable(MemoryStore):
        async def read(self, fingerprint: Fingerprint) -> Any:  # noqa: ANN401
            raise ConnectionRefusedError("injected: database unreachable")

    lookup = MemoryLookup(
        Unreachable(migrated_database, cache=None, metrics=ImmuneMetrics()),
        policy=RecognitionPolicy(),
        metrics=ImmuneMetrics(),
    )
    with pytest.raises(ConnectionRefusedError):
        await processor(migrated_database, memory=lookup).process(
            await final(migrated_database, behavior.anomaly_id)
        )
    async with migrated_database.session() as session:
        decisions = (
            await session.execute(
                select(func.count())
                .select_from(PolicyDecisionRecord)
                .where(PolicyDecisionRecord.anomaly_result_id == behavior.anomaly_id)
            )
        ).scalar_one()
        links: int = (
            await session.execute(
                text("SELECT count(*) FROM adis.threat_anomalies WHERE anomaly_result_id = :id"),
                {"id": behavior.anomaly_id},
            )
        ).scalar_one()
    assert (decisions, links) == (0, 0)  # the whole transaction rolled back
