"""Memory learning from real Phase 4 outcomes: eligibility, outcomes, replay, concurrency.

Threats are opened by the real immune processor and contained by the real response
engine against the simulated lab controller (approved by an operator), so every outcome
learned here is one Phase 4 actually recorded. Analysts' classifications go through
``ThreatRepository.update_status``, the authority learning reads.
"""

import asyncio
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from uuid import UUID

import pytest
from sqlalchemy import func, select, text

from apps.immune_engine.learning import MemoryLearner
from apps.immune_engine.memory import MemoryStore
from apps.immune_engine.metrics import ImmuneMetrics
from packages.config import Environment, ImmuneMemorySettings
from packages.database import Database
from packages.database.models import (
    AuditLogRecord,
    ImmuneMemoryEncounterRecord,
    ImmuneMemoryRecord,
)
from packages.database.repositories import ImmuneMemoryRepository, memory_row_id
from packages.execution.operations import OperatorPolicy, ResponseOperations
from packages.immune_memory import ActionStats, Fingerprint, MemorySnapshot
from packages.immune_memory.cache import MemoryCache
from packages.security.authorization import operator_principal
from packages.threats import ThreatStatus
from tests.integration.immune_memory.support import open_threat
from tests.integration.response_engine.support import (
    OPERATORS,
    FaultyLab,
    build_engine,
    lab_settings,
    phase3_decision,
    response_for,
    set_threat_status,
)

pytestmark = pytest.mark.integration

HOSTS = tuple(f"lab-host-{index:02d}" for index in range(1, 21))
REASON = "Containment reviewed by the on-call analyst"


@dataclass(frozen=True, slots=True)
class Contained:
    """A threat opened by the immune engine and its (approved) response."""

    threat_id: UUID
    response_id: UUID


def settings(**overrides: Any) -> ImmuneMemorySettings:  # noqa: ANN401
    return ImmuneMemorySettings.model_validate(
        {"app_env": Environment.TEST, "immune_memory_settle_seconds": 0, **overrides}
    )


def learner(
    database: Database,
    *,
    cache: MemoryCache | None = None,
    **overrides: Any,  # noqa: ANN401
) -> MemoryLearner:
    metrics = ImmuneMetrics()
    return MemoryLearner(
        MemoryStore(database, cache=cache, metrics=metrics),
        settings=settings(**overrides),
        metrics=metrics,
    )


def operations(database: Database) -> ResponseOperations:
    return ResponseOperations(database, OperatorPolicy(roles=OPERATORS, config_version="test"))


async def contain(
    database: Database,
    tmp_path: Path,
    lab: FaultyLab,
    *,
    host: str,
    action: str = "block",
    approve: bool = True,
    seed: int = 1,
    **overrides: Any,  # noqa: ANN401
) -> Contained:
    """The immune engine opens a threat on ``host``; the response engine contains it."""
    decision = await phase3_decision(database, action=action, host=host, seed=seed)  # type: ignore[arg-type]
    assert decision.threat_id is not None
    engine = build_engine(
        database,
        lab_settings(tmp_path, response_lab_targets=",".join(HOSTS), **overrides),
        lab=lab,
    )
    await engine.run_once()
    response = await response_for(database, decision.decision_id)
    if approve:
        approver = "olivia" if action == "isolate" else "alice"
        await operations(database).approve(response.id, actor=approver, reason=REASON)
        await engine.run_once()
    return Contained(decision.threat_id, response.id)


async def memory_of(database: Database, threat_id: UUID) -> MemorySnapshot | None:
    async with database.session() as session:
        repo = ImmuneMemoryRepository(session)
        stored = await repo.fingerprint(threat_id)
        return None if stored is None else await repo.memory(stored.fingerprint)


async def fingerprint_of(database: Database, threat_id: UUID) -> Fingerprint:
    async with database.session() as session:
        stored = await ImmuneMemoryRepository(session).fingerprint(threat_id)
    assert stored is not None
    return stored.fingerprint


async def rows(database: Database, model: type[Any]) -> int:
    async with database.session() as session:
        return int((await session.execute(select(func.count()).select_from(model))).scalar_one())


async def memory_audit(database: Database) -> list[str]:
    async with database.session() as session:
        return list(
            (
                await session.execute(
                    select(AuditLogRecord.event_type)
                    .where(AuditLogRecord.resource_type == "immune_memory")
                    .order_by(AuditLogRecord.seq)
                )
            ).scalars()
        )


async def resolve(database: Database, threats: Sequence[Contained], status: ThreatStatus) -> None:
    for item in threats:
        await set_threat_status(database, item.threat_id, status)


async def test_unclassified_threats_are_never_learned(
    migrated_database: Database, tmp_path: Path
) -> None:
    lab = FaultyLab(HOSTS)
    worker = learner(migrated_database)
    statuses: tuple[ThreatStatus, ...] = (
        ThreatStatus.OPEN,
        ThreatStatus.INVESTIGATING,
        ThreatStatus.CONTAINED,
    )
    for host, status in zip(HOSTS, statuses, strict=False):
        item = await contain(migrated_database, tmp_path, lab, host=host)
        await set_threat_status(migrated_database, item.threat_id, status)
        outcome = await worker.learn(item.threat_id)
        assert (outcome.outcome, outcome.skip) == ("skipped", "not_classified")
    summary = await worker.run_once()
    assert summary.evaluated == 0  # not even candidates
    assert await rows(migrated_database, ImmuneMemoryRecord) == 0
    assert await rows(migrated_database, ImmuneMemoryEncounterRecord) == 0


async def test_threats_that_cannot_be_learned_never_starve_the_others(
    migrated_database: Database,
) -> None:
    """ADIS-P45-002: a batch of unlearnable threats must not hide newer ones forever.

    Two classified threats whose opening vectors cannot be fingerprinted are older than a
    learnable one; with a batch of two they used to fill every cycle. The learner walks
    the candidates round-robin, so the newer threat is learned within one round and the
    unlearnable ones are still revisited (never dropped).
    """
    broken = [await open_threat(migrated_database, host=f"broken-{index}") for index in range(2)]
    for item in broken:
        async with migrated_database.transaction() as session:
            await session.execute(
                text(
                    "UPDATE adis.feature_vectors SET features = features - 'event_rate' "
                    "WHERE id = :id"
                ),
                {"id": item.behavior.vector.id},
            )
        await set_threat_status(migrated_database, item.threat_id, ThreatStatus.RESOLVED)
    good = await open_threat(migrated_database, host="learnable")
    await set_threat_status(migrated_database, good.threat_id, ThreatStatus.RESOLVED)
    worker = learner(migrated_database, immune_memory_learn_batch_size=2)
    first = await worker.run_once()
    assert (first.evaluated, first.skipped) == (2, {"no_behavior_evidence": 2})
    second = await worker.run_once()
    assert second.learned == 1
    assert await memory_of(migrated_database, good.threat_id) is not None
    third = await worker.run_once()  # a new round: the unlearnable ones are revisited
    assert third.skipped == {"no_behavior_evidence": 2}
    assert await rows(migrated_database, ImmuneMemoryEncounterRecord) == 1


async def test_unfinished_responses_hold_learning_back(
    migrated_database: Database, tmp_path: Path
) -> None:
    lab = FaultyLab(HOSTS)
    worker = learner(migrated_database)
    waiting = await contain(migrated_database, tmp_path, lab, host=HOSTS[0], approve=False)
    await set_threat_status(migrated_database, waiting.threat_id, ThreatStatus.RESOLVED)
    assert (await worker.learn(waiting.threat_id)).skip == "responses_unfinished"
    assert (await worker.run_once()).evaluated == 0
    assert await rows(migrated_database, ImmuneMemoryRecord) == 0
    # Once Phase 4 finishes the response (here: the operator rejects it), it is learned.
    await operations(migrated_database).reject(waiting.response_id, actor="alice", reason=REASON)
    summary = await worker.run_once()
    assert (summary.evaluated, summary.learned) == (1, 1)
    memory = await memory_of(migrated_database, waiting.threat_id)
    assert memory is not None
    assert memory.aggregate.response_sample_count == 0  # rejected: never executed


async def test_a_verified_resolved_threat_is_learned_with_its_outcome(
    migrated_database: Database, tmp_path: Path
) -> None:
    lab = FaultyLab(HOSTS)
    item = await contain(migrated_database, tmp_path, lab, host=HOSTS[0])
    await set_threat_status(migrated_database, item.threat_id, ThreatStatus.RESOLVED)
    summary = await learner(migrated_database).run_once()
    assert (summary.evaluated, summary.learned) == (1, 1)
    memory = await memory_of(migrated_database, item.threat_id)
    assert memory is not None
    assert (memory.revision, memory.aggregate.verified_threat_count) == (1, 1)
    assert memory.aggregate.actions["block"] == ActionStats(samples=1, successes=1)
    async with migrated_database.session() as session:
        repo = ImmuneMemoryRepository(session)
        (encounter,) = await repo.threat_encounters(item.threat_id)
        state = await repo.learning_state(item.threat_id)
    assert (encounter.response_id, encounter.action, encounter.action_outcome) == (
        item.response_id,
        "block",
        "verified_success",
    )
    assert encounter.action_success is True
    assert state is not None
    assert (state.encounter_id, state.classification) == (encounter.id, "verified_threat")
    assert await memory_audit(migrated_database) == [
        "memory.created",
        "memory.encounter_appended",
        "memory.aggregate_updated",
    ]


async def test_a_false_positive_is_learned_as_one(
    migrated_database: Database, tmp_path: Path
) -> None:
    lab = FaultyLab(HOSTS)
    item = await contain(migrated_database, tmp_path, lab, host=HOSTS[0])
    await set_threat_status(migrated_database, item.threat_id, ThreatStatus.FALSE_POSITIVE)
    summary = await learner(migrated_database).run_once()
    assert summary.false_positives == 1
    memory = await memory_of(migrated_database, item.threat_id)
    assert memory is not None
    aggregate = memory.aggregate
    assert (aggregate.false_positive_count, aggregate.verified_threat_count) == (1, 0)
    # The block "worked" on benign activity: recorded, never evidence that it is effective.
    assert aggregate.response_sample_count == 0
    async with migrated_database.session() as session:
        (encounter,) = await ImmuneMemoryRepository(session).threat_encounters(item.threat_id)
    assert (encounter.action_outcome, encounter.action_success) == ("verified_success", None)
    assert "memory.false_positive_learned" in await memory_audit(migrated_database)


async def test_failed_verification_is_never_a_success(
    migrated_database: Database, tmp_path: Path
) -> None:
    lab = FaultyLab(HOSTS)
    lab.lie = True  # the control is not in force when verified: compensating rollback
    item = await contain(migrated_database, tmp_path, lab, host=HOSTS[0])
    response = await response_for_id(migrated_database, item.response_id)
    assert (response.status, response.status_reason) == ("rolled_back", "verification_failed")
    await set_threat_status(migrated_database, item.threat_id, ThreatStatus.RESOLVED)
    await learner(migrated_database).run_once()
    memory = await memory_of(migrated_database, item.threat_id)
    assert memory is not None
    assert memory.aggregate.actions["block"] == ActionStats(samples=1, successes=0)
    async with migrated_database.session() as session:
        (encounter,) = await ImmuneMemoryRepository(session).threat_encounters(item.threat_id)
    assert (encounter.action_outcome, encounter.action_success) == ("compensated", False)


async def response_for_id(database: Database, response_id: UUID) -> Any:  # noqa: ANN401
    from packages.database.models import ResponseActionRecord

    async with database.session() as session:
        row = await session.get(ResponseActionRecord, response_id)
    assert row is not None
    return row


async def test_a_rollback_after_learning_supersedes_the_success(
    migrated_database: Database, tmp_path: Path
) -> None:
    lab = FaultyLab(HOSTS)
    worker = learner(migrated_database)
    item = await contain(migrated_database, tmp_path, lab, host=HOSTS[0])
    await set_threat_status(migrated_database, item.threat_id, ThreatStatus.RESOLVED)
    await worker.run_once()
    # The operator undoes the block afterwards: memory must not keep claiming success.
    await operations(migrated_database).request_rollback(
        item.response_id, actor="alice", reason=REASON
    )
    engine = build_engine(
        migrated_database, lab_settings(tmp_path, response_lab_targets=",".join(HOSTS)), lab=lab
    )
    assert (await worker.run_once()).evaluated == 0  # rollback in progress: wait
    await engine.run_once()
    summary = await worker.run_once()
    assert (summary.learned, summary.superseded) == (1, 1)
    memory = await memory_of(migrated_database, item.threat_id)
    assert memory is not None
    assert memory.revision == 2
    assert memory.aggregate.actions["block"] == ActionStats(samples=1, successes=0)
    async with migrated_database.session() as session:
        history = await ImmuneMemoryRepository(session).threat_encounters(item.threat_id)
    assert [(e.sequence, e.action_outcome) for e in history] == [
        (1, "verified_success"),
        (2, "rolled_back"),
    ]  # the rollback history is kept, not hidden


async def test_dry_runs_and_rejections_are_recorded_but_never_sampled(
    migrated_database: Database, tmp_path: Path
) -> None:
    lab = FaultyLab(HOSTS)
    simulated = await contain(migrated_database, tmp_path, lab, host=HOSTS[0], dry_run=True)
    rejected = await contain(migrated_database, tmp_path, lab, host=HOSTS[1], approve=False)
    await operations(migrated_database).reject(rejected.response_id, actor="alice", reason=REASON)
    await resolve(migrated_database, [simulated, rejected], ThreatStatus.RESOLVED)
    await learner(migrated_database).run_once()
    memory = await memory_of(migrated_database, simulated.threat_id)
    assert memory is not None
    assert (memory.aggregate.verified_threat_count, memory.aggregate.response_sample_count) == (
        2,
        0,
    )
    async with migrated_database.session() as session:
        repo = ImmuneMemoryRepository(session)
        outcomes = {
            (await repo.threat_encounters(item.threat_id))[0].action_outcome
            for item in (simulated, rejected)
        }
    assert outcomes == {"simulated", "not_executed"}


async def test_a_resolution_delivered_ten_times_counts_once(
    migrated_database: Database, tmp_path: Path
) -> None:
    lab = FaultyLab(HOSTS)
    item = await contain(migrated_database, tmp_path, lab, host=HOSTS[0])
    await set_threat_status(migrated_database, item.threat_id, ThreatStatus.RESOLVED)
    worker = learner(migrated_database)
    outcomes = [await worker.learn(item.threat_id) for _ in range(10)]
    assert [outcome.outcome for outcome in outcomes] == ["learned"] + ["unchanged"] * 9
    for _ in range(3):
        assert (await worker.run_once()).evaluated == 0  # nothing changed: not a candidate
    # Re-saving the same status (an analyst clicking again) changes nothing either.
    await set_threat_status(migrated_database, item.threat_id, ThreatStatus.RESOLVED)
    summary = await worker.run_once()
    assert (summary.evaluated, summary.unchanged) == (1, 1)  # re-evaluated, nothing appended
    assert await rows(migrated_database, ImmuneMemoryEncounterRecord) == 1
    memory = await memory_of(migrated_database, item.threat_id)
    assert memory is not None
    assert memory.revision == 1


async def test_concurrent_resolutions_lose_no_update(
    migrated_database: Database, tmp_path: Path
) -> None:
    lab = FaultyLab(HOSTS)
    items = [await contain(migrated_database, tmp_path, lab, host=host) for host in HOSTS[:8]]
    await resolve(migrated_database, items, ThreatStatus.RESOLVED)
    fingerprints = {await fingerprint_of_any(migrated_database, item) for item in items}
    assert len(fingerprints) == 1  # the same behavior on eight hosts
    workers = [learner(migrated_database) for _ in range(4)]
    # Four learners at once, each also learning every threat directly.
    await asyncio.gather(
        *(worker.run_once() for worker in workers),
        *(workers[index % 4].learn(item.threat_id) for index, item in enumerate(items)),
    )
    (fingerprint,) = fingerprints
    async with migrated_database.session() as session:
        repo = ImmuneMemoryRepository(session)
        memory = await repo.memory(fingerprint)
        recomputed = await repo.recompute(memory_row_id(fingerprint))
    assert memory is not None
    assert (memory.revision, memory.aggregate.verified_threat_count) == (8, 8)
    assert memory.aggregate.actions["block"] == ActionStats(samples=8, successes=8)
    assert memory.best_action == "block"
    assert recomputed.aggregate == memory.aggregate
    assert await rows(migrated_database, ImmuneMemoryEncounterRecord) == 8


async def test_ten_threats_of_one_behavior_resolved_at_once(
    migrated_database: Database,
) -> None:
    """Ten threats sharing a fingerprint, learned concurrently: ten encounters, exact counts.

    The first of them creates the memory while the others race it (ADIS-P45-001).
    """
    items = [await open_threat(migrated_database, host=f"burst-{index}") for index in range(10)]
    for item in items:
        await set_threat_status(migrated_database, item.threat_id, ThreatStatus.RESOLVED)
    outcomes = await asyncio.gather(*(learner(migrated_database).learn(i.threat_id) for i in items))
    assert [outcome.outcome for outcome in outcomes] == ["learned"] * 10
    memory = await memory_of(migrated_database, items[0].threat_id)
    assert memory is not None
    aggregate = memory.aggregate
    assert (aggregate.encounter_count, aggregate.verified_threat_count, memory.revision) == (
        10,
        10,
        10,
    )
    assert aggregate.false_positive_count == 0
    assert aggregate.response_sample_count <= aggregate.verified_threat_count
    assert memory.first_seen <= memory.last_seen
    assert await rows(migrated_database, ImmuneMemoryEncounterRecord) == 10


async def fingerprint_of_any(database: Database, item: Contained) -> Fingerprint:
    async with database.transaction() as session:
        stored = await ImmuneMemoryRepository(session).ensure_fingerprint(item.threat_id)
    assert stored is not None
    return stored.fingerprint


async def test_best_action_needs_evidence_and_breaks_ties_toward_less_disruption(
    migrated_database: Database, tmp_path: Path
) -> None:
    lab = FaultyLab(HOSTS)
    worker = learner(migrated_database)
    blocks = [await contain(migrated_database, tmp_path, lab, host=host) for host in HOSTS[:3]]
    await resolve(migrated_database, blocks[:2], ThreatStatus.RESOLVED)
    await worker.run_once()
    memory = await memory_of(migrated_database, blocks[0].threat_id)
    assert memory is not None
    assert memory.best_action is None  # two successes are not enough evidence
    await resolve(migrated_database, blocks[2:], ThreatStatus.RESOLVED)
    await worker.run_once()
    memory = await memory_of(migrated_database, blocks[0].threat_id)
    assert memory is not None
    assert memory.best_action == "block"
    limits = [
        await contain(migrated_database, tmp_path, lab, host=host, action="rate_limit")
        for host in HOSTS[3:6]
    ]
    await resolve(migrated_database, limits, ThreatStatus.RESOLVED)
    summary = await worker.run_once()
    assert summary.best_action_changes == 1
    memory = await memory_of(migrated_database, blocks[0].threat_id)
    assert memory is not None
    assert memory.aggregate.actions["rate_limit"] == ActionStats(samples=3, successes=3)
    assert memory.best_action == "rate_limit"  # a full tie goes to the less disruptive one
    assert "memory.best_action_changed" in await memory_audit(migrated_database)


async def test_reopening_retracts_and_resolving_again_relearns(
    migrated_database: Database, tmp_path: Path
) -> None:
    lab = FaultyLab(HOSTS)
    worker = learner(migrated_database)
    item = await contain(migrated_database, tmp_path, lab, host=HOSTS[0])
    await set_threat_status(migrated_database, item.threat_id, ThreatStatus.RESOLVED)
    await worker.run_once()
    await set_threat_status(migrated_database, item.threat_id, ThreatStatus.INVESTIGATING)
    summary = await worker.run_once()
    assert summary.retracted == 1
    memory = await memory_of(migrated_database, item.threat_id)
    assert memory is not None
    assert (memory.aggregate.encounter_count, memory.revision) == (0, 2)
    assert (await worker.run_once()).evaluated == 0  # retracted once
    await set_threat_status(migrated_database, item.threat_id, ThreatStatus.FALSE_POSITIVE)
    summary = await worker.run_once()
    assert summary.false_positives == 1
    memory = await memory_of(migrated_database, item.threat_id)
    assert memory is not None
    assert (memory.aggregate.false_positive_count, memory.revision) == (1, 3)
    assert "memory.encounter_retracted" in await memory_audit(migrated_database)


async def test_classifications_must_settle_before_they_are_learned(
    migrated_database: Database, tmp_path: Path
) -> None:
    lab = FaultyLab(HOSTS)
    item = await contain(migrated_database, tmp_path, lab, host=HOSTS[0])
    await set_threat_status(migrated_database, item.threat_id, ThreatStatus.RESOLVED)
    patient = learner(migrated_database, immune_memory_settle_seconds=3_600)
    assert (await patient.run_once()).evaluated == 0
    assert (await patient.learn(item.threat_id)).skip == "not_settled"
    assert await rows(migrated_database, ImmuneMemoryRecord) == 0


async def test_a_rebuild_reports_and_repairs_an_inconsistent_memory(
    migrated_database: Database,
) -> None:
    """ADIS-P45-006: one inconsistent row no longer stops the rebuild or blocks learning."""
    first = await open_threat(migrated_database, host="tampered-1")
    await set_threat_status(migrated_database, first.threat_id, ThreatStatus.RESOLVED)
    worker = learner(migrated_database)
    await worker.run_once()
    async with migrated_database.transaction() as session:
        await session.execute(
            text("UPDATE adis.immune_memory SET best_action = 'isolate', revision = revision + 1")
        )
    second = await open_threat(migrated_database, host="tampered-2")
    await set_threat_status(migrated_database, second.threat_id, ThreatStatus.RESOLVED)
    assert (await worker.run_once()).errors == 1  # learning that memory needs a repair

    report = await worker.rebuild()
    assert (report.memories, len(report.differences)) == (1, 1)
    (difference,) = report.differences
    assert difference["stored"] == {"invalid": True, "revision": 2}
    repaired = await worker.rebuild(
        apply=True,
        operator=operator_principal("olivia", {"olivia": "admin"}),
        reason="Inconsistent best action found by the audit",
    )
    assert repaired.applied is True
    memory = await memory_of(migrated_database, first.threat_id)
    assert memory is not None
    assert (memory.revision, memory.best_action) == (3, None)
    assert "memory.rebuilt" in await memory_audit(migrated_database)
    assert (await worker.run_once()).learned == 1  # learning resumes
    memory = await memory_of(migrated_database, first.threat_id)
    assert memory is not None
    assert memory.aggregate.verified_threat_count == 2


async def test_rebuilding_from_evidence_matches_incremental_learning(
    migrated_database: Database, tmp_path: Path
) -> None:
    lab = FaultyLab(HOSTS)
    worker = learner(migrated_database)
    items = [await contain(migrated_database, tmp_path, lab, host=host) for host in HOSTS[:4]]
    await resolve(migrated_database, items[:3], ThreatStatus.RESOLVED)
    await resolve(migrated_database, items[3:], ThreatStatus.FALSE_POSITIVE)
    await worker.run_once()
    await set_threat_status(migrated_database, items[0].threat_id, ThreatStatus.FALSE_POSITIVE)
    await set_threat_status(migrated_database, items[1].threat_id, ThreatStatus.OPEN)
    await worker.run_once()
    async with migrated_database.session() as session:
        repo = ImmuneMemoryRepository(session)
        memories = await repo.memories()
        assert memories
        for memory in memories:
            recomputed = await repo.recompute(memory.memory_id)
            assert recomputed.aggregate == memory.aggregate
            assert (recomputed.first_seen, recomputed.last_seen) == (
                memory.first_seen,
                memory.last_seen,
            )
