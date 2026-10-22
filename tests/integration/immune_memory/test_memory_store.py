"""Persistent immune memory in PostgreSQL: aggregates, evidence, duplicates, concurrency.

The learner (step 5.4) decides *what* to append; these tests exercise how memory stores
it: creation with the first encounter, counted-once evidence, supersession and
retraction without rewriting history, best action from evidence only, no lost update
under concurrency, rollback, provenance, and the database's own refusals.
"""

import asyncio
import hashlib
from collections.abc import Sequence
from datetime import UTC, datetime, timedelta
from typing import Any
from uuid import UUID, uuid4

import pytest
from sqlalchemy import func, select, text, update
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.exc import DBAPIError, IntegrityError

from packages.database import Database
from packages.database.models import ImmuneMemoryEncounterRecord, ImmuneMemoryRecord
from packages.database.repositories import (
    AppendResult,
    ImmuneMemoryRepository,
    NewEncounter,
    memory_row_id,
)
from packages.immune_memory import (
    ActionOutcome,
    ActionStats,
    Classification,
    ContainmentAction,
    Fingerprint,
)
from tests.integration.immune_memory.support import OpenedThreat, open_threat, response_row

pytestmark = pytest.mark.integration

FINGERPRINT = Fingerprint.of("behavior", 1, "f" * 64)
OTHER = Fingerprint.of("behavior", 1, "e" * 64)
STATUS: dict[Classification, str] = {
    "verified_threat": "resolved",
    "false_positive": "false_positive",
    "retracted": "open",
}


def encounter(
    opened: OpenedThreat,
    *,
    classification: Classification = "verified_threat",
    response_id: UUID | None = None,
    action: ContainmentAction | None = None,
    outcome: ActionOutcome | None = None,
    severity: Any = "high",  # noqa: ANN401
    tag: str = "",
) -> NewEncounter:
    """An encounter whose evidence hash covers everything that defines it."""
    seen = opened.behavior.vector.window_end
    evidence = {
        "classification": classification,
        "response_id": None if response_id is None else str(response_id),
        "outcome": outcome,
        "severity": severity,
        "tag": tag,
    }
    return NewEncounter(
        threat_id=opened.threat_id,
        classification=classification,
        threat_status=STATUS[classification],
        threat_type="anomaly",
        severity=severity,
        threat_first_seen=seen,
        threat_last_seen=seen + timedelta(minutes=5),
        classified_at=datetime.now(UTC),
        evidence=evidence,
        evidence_sha256=hashlib.sha256(repr(sorted(evidence.items())).encode()).hexdigest(),
        response_id=response_id,
        action=action,
        action_outcome=outcome,
    )


async def append(
    database: Database, item: NewEncounter, fingerprint: Fingerprint = FINGERPRINT
) -> AppendResult:
    async with database.transaction() as session:
        return await ImmuneMemoryRepository(session).append_encounter(
            fingerprint, item, metadata={"test": True}
        )


async def blocked(
    database: Database, host: str, outcome: ActionOutcome = "verified_success"
) -> tuple[OpenedThreat, NewEncounter]:
    """A resolved threat whose decisive response was a real block with ``outcome``."""
    opened = await open_threat(database, host=host)
    status = {
        "verified_success": ("successful", None),
        "execution_failed": ("failed", "execution_failed"),
        "compensated": ("rolled_back", "verification_failed"),
        "rolled_back": ("rolled_back", "rollback_requested"),
        "rollback_failed": ("rollback_failed", "rollback_execution_failed"),
    }[outcome]
    response = await response_row(
        database,
        opened,
        status=status[0],
        status_reason=status[1],
        rollback_requested_by="alice" if outcome == "rolled_back" else None,
    )
    return opened, encounter(opened, response_id=response, action="block", outcome=outcome)


async def counts(database: Database) -> tuple[int, int]:
    async with database.session() as session:
        memories = (
            await session.execute(select(func.count()).select_from(ImmuneMemoryRecord))
        ).scalar_one()
        encounters = (
            await session.execute(select(func.count()).select_from(ImmuneMemoryEncounterRecord))
        ).scalar_one()
    return int(memories), int(encounters)


async def test_the_first_encounter_creates_the_memory(migrated_database: Database) -> None:
    _, first = await blocked(migrated_database, "web-1")
    result = await append(migrated_database, first)
    assert result.created_memory
    assert result.changed
    assert result.previous is None
    memory = result.memory
    assert memory.memory_id == memory_row_id(FINGERPRINT)
    assert (memory.revision, memory.fingerprint) == (1, FINGERPRINT)
    assert memory.aggregate.verified_threat_count == 1
    assert memory.aggregate.actions["block"] == ActionStats(samples=1, successes=1)
    assert memory.best_action is None  # one sample is not enough evidence
    assert result.encounter is not None
    assert (result.encounter.sequence, result.encounter.memory_revision) == (1, 1)
    assert result.encounter.action_success is True
    assert (memory.first_seen, memory.last_seen) == (
        first.threat_first_seen,
        first.threat_last_seen,
    )


async def test_the_same_evidence_is_counted_once(migrated_database: Database) -> None:
    _, first = await blocked(migrated_database, "web-2")
    results = [await append(migrated_database, first) for _ in range(10)]
    assert [result.changed for result in results] == [True] + [False] * 9
    assert {result.memory.revision for result in results} == {1}
    assert await counts(migrated_database) == (1, 1)


async def test_a_second_verified_threat_updates_the_counts(migrated_database: Database) -> None:
    _, first = await blocked(migrated_database, "web-3")
    _, second = await blocked(migrated_database, "web-4", outcome="execution_failed")
    await append(migrated_database, first)
    result = await append(migrated_database, second)
    assert not result.created_memory
    assert result.previous is not None
    assert result.previous.revision == 1
    aggregate = result.memory.aggregate
    assert (result.memory.revision, aggregate.encounter_count) == (2, 2)
    assert aggregate.actions["block"] == ActionStats(samples=2, successes=1)
    assert result.encounter is not None
    assert result.encounter.memory_revision == 2


async def test_false_positives_are_counted_apart_and_never_sampled(
    migrated_database: Database,
) -> None:
    opened = await open_threat(migrated_database, host="web-5")
    response = await response_row(migrated_database, opened)  # a real, verified block
    dismissed = encounter(
        opened,
        classification="false_positive",
        response_id=response,
        action="block",
        outcome="verified_success",
    )
    assert dismissed.action_success is None
    result = await append(migrated_database, dismissed)
    aggregate = result.memory.aggregate
    assert (aggregate.false_positive_count, aggregate.verified_threat_count) == (1, 0)
    assert aggregate.response_sample_count == 0
    assert result.encounter is not None
    assert result.encounter.action == "block"
    assert result.encounter.action_success is None
    # The database refuses a false positive presented as a successful sample.
    with pytest.raises(IntegrityError):
        async with migrated_database.transaction() as session:
            await session.execute(
                insert(ImmuneMemoryEncounterRecord).values(
                    **{
                        **_row(result.memory.memory_id, opened, sequence=9, revision=99),
                        "classification": "false_positive",
                        "threat_status": "false_positive",
                        "response_id": response,
                        "action": "block",
                        "action_outcome": "verified_success",
                        "action_success": True,
                    }
                )
            )


async def test_best_action_needs_evidence(migrated_database: Database) -> None:
    results = []
    for index in range(3):
        _, item = await blocked(migrated_database, f"web-{10 + index}")
        results.append(await append(migrated_database, item))
    assert [result.memory.best_action for result in results] == [None, None, "block"]
    assert [result.best_action_changed for result in results] == [False, False, True]
    _, failure = await blocked(migrated_database, "web-13", outcome="rolled_back")
    after = await append(migrated_database, failure)
    assert after.memory.aggregate.actions["block"] == ActionStats(samples=4, successes=3)
    assert after.memory.best_action == "block"


async def test_reclassification_supersedes_without_rewriting_history(
    migrated_database: Database,
) -> None:
    opened, first = await blocked(migrated_database, "web-20")
    await append(migrated_database, first)
    dismissed = encounter(
        opened,
        classification="false_positive",
        response_id=first.response_id,
        action="block",
        outcome="verified_success",
    )
    result = await append(migrated_database, dismissed)
    assert result.superseded is not None
    assert result.superseded.sequence == 1
    assert result.encounter is not None
    assert (result.encounter.sequence, result.memory.revision) == (2, 2)
    aggregate = result.memory.aggregate
    assert (aggregate.verified_threat_count, aggregate.false_positive_count) == (0, 1)
    assert aggregate.response_sample_count == 0
    async with migrated_database.session() as session:
        repo = ImmuneMemoryRepository(session)
        history = await repo.encounters(result.memory.memory_id)
        current = await repo.encounters(result.memory.memory_id, current_only=True)
        recomputed = await repo.recompute(result.memory.memory_id)
    assert [row.classification for row in history] == ["verified_threat", "false_positive"]
    assert history[0].action_success is True  # the old conclusion is kept as it was
    assert [row.sequence for row in current] == [2]
    assert recomputed.aggregate == aggregate


async def test_the_current_encounter_as_of_a_revision(migrated_database: Database) -> None:
    """ADIS-P45-003: what a memory at revision r held for a threat, exactly."""
    opened, item = await blocked(migrated_database, "asof-1")
    _, other_item = await blocked(migrated_database, "asof-2")
    await append(migrated_database, item)  # revision 1
    await append(migrated_database, other_item)  # revision 2
    await append(migrated_database, encounter(opened, classification="false_positive"))  # 3
    async with migrated_database.session() as session:
        repo = ImmuneMemoryRepository(session)
        memory_id = memory_row_id(FINGERPRINT)
        at = {
            revision: await repo.current_encounter_as_of(memory_id, opened.threat_id, revision)
            for revision in (1, 2, 3)
        }
        never = await repo.current_encounter_as_of(memory_id, uuid4(), 3)
    assert [None if row is None else row.classification for row in at.values()] == [
        "verified_threat",
        "verified_threat",
        "false_positive",
    ]
    assert never is None


async def test_retraction_withdraws_a_threat_once(migrated_database: Database) -> None:
    opened, first = await blocked(migrated_database, "web-21")
    await append(migrated_database, first)
    reopened = encounter(opened, classification="retracted", tag="reopened")
    result = await append(migrated_database, reopened)
    assert result.changed
    assert result.memory.aggregate.encounter_count == 0
    assert result.memory.revision == 2
    again = await append(migrated_database, encounter(opened, classification="retracted", tag="x"))
    assert not again.changed
    stranger = await open_threat(migrated_database, host="web-22")
    nothing = await append(migrated_database, encounter(stranger, classification="retracted"))
    assert not nothing.changed
    with pytest.raises(LookupError):
        await append(migrated_database, encounter(stranger, classification="retracted"), OTHER)


async def test_concurrent_learning_loses_no_update(migrated_database: Database) -> None:
    items = [(await blocked(migrated_database, f"web-{30 + index}"))[1] for index in range(12)]
    results = await asyncio.gather(*(append(migrated_database, item) for item in items))
    assert [result.created_memory for result in results].count(True) == 1
    async with migrated_database.session() as session:
        repo = ImmuneMemoryRepository(session)
        memory = await repo.memory(FINGERPRINT)
        history = await repo.encounters(memory_row_id(FINGERPRINT))
        recomputed = await repo.recompute(memory_row_id(FINGERPRINT))
    assert memory is not None
    assert (memory.revision, memory.aggregate.verified_threat_count) == (12, 12)
    assert memory.aggregate.actions["block"] == ActionStats(samples=12, successes=12)
    assert sorted(row.memory_revision for row in history) == list(range(1, 13))
    assert recomputed.aggregate == memory.aggregate
    # One threat delivered six times at once: one encounter.
    _, same = await blocked(migrated_database, "web-50")
    replays = await asyncio.gather(*(append(migrated_database, same) for _ in range(6)))
    assert [result.changed for result in replays].count(True) == 1
    assert await counts(migrated_database) == (1, 13)


async def test_racing_first_encounters_of_a_new_behavior_never_fail(
    migrated_database: Database,
) -> None:
    """ADIS-P45-001: the first encounters of a new behavior, learned at once, all land."""
    opened = [await open_threat(migrated_database, host=f"race-{index}") for index in range(6)]
    for round_ in range(20):
        fingerprint = Fingerprint.of(
            "behavior", 1, hashlib.sha256(f"race-{round_}".encode()).hexdigest()
        )
        results = await asyncio.gather(
            *(append(migrated_database, encounter(item), fingerprint) for item in opened)
        )
        assert [result.created_memory for result in results].count(True) == 1
        async with migrated_database.session() as session:
            memory = await ImmuneMemoryRepository(session).memory(fingerprint)
        assert memory is not None
        assert (memory.revision, memory.aggregate.verified_threat_count) == (6, 6)


async def test_a_rolled_back_transaction_leaves_nothing(migrated_database: Database) -> None:
    _, item = await blocked(migrated_database, "web-60")

    class AbortError(Exception):
        pass

    async def learn_then_fail() -> None:
        async with migrated_database.transaction() as session:
            result = await ImmuneMemoryRepository(session).append_encounter(FINGERPRINT, item)
            assert result.changed
            raise AbortError

    with pytest.raises(AbortError):
        await learn_then_fail()
    assert await counts(migrated_database) == (0, 0)
    result = await append(migrated_database, item)  # nothing was half-learned
    assert (result.created_memory, result.memory.revision) == (True, 1)


async def test_every_count_traces_to_threats_and_responses(migrated_database: Database) -> None:
    learned: list[NewEncounter] = []
    outcomes: tuple[ActionOutcome, ...] = ("verified_success", "execution_failed", "compensated")
    for index, outcome in enumerate(outcomes):
        _, item = await blocked(migrated_database, f"web-{70 + index}", outcome)
        learned.append(item)
        await append(migrated_database, item)
    other = await open_threat(migrated_database, host="web-79")
    learned.append(encounter(other, classification="false_positive"))
    await append(migrated_database, learned[-1])
    async with migrated_database.session() as session:
        repo = ImmuneMemoryRepository(session)
        memory = await repo.memory(FINGERPRINT)
        rows = await repo.encounters(memory_row_id(FINGERPRINT), current_only=True)
        recomputed = await repo.recompute(memory_row_id(FINGERPRINT))
        by_threat = await repo.threat_encounters(other.threat_id)
    assert memory is not None
    assert {row.threat_id for row in rows} == {item.threat_id for item in learned}
    assert {row.response_id for row in rows} == {item.response_id for item in learned}
    assert [row.action_outcome for row in rows] == [
        "verified_success",
        "execution_failed",
        "compensated",
        None,
    ]
    assert recomputed.aggregate == memory.aggregate
    assert (recomputed.first_seen, recomputed.last_seen) == (memory.first_seen, memory.last_seen)
    assert [row.classification for row in by_threat] == ["false_positive"]


def _row(memory_id: UUID, opened: OpenedThreat, *, sequence: int, revision: int) -> dict[str, Any]:
    seen = opened.behavior.vector.window_end
    return {
        "id": uuid4(),
        "memory_id": memory_id,
        "threat_id": opened.threat_id,
        "sequence": sequence,
        "memory_revision": revision,
        "classification": "verified_threat",
        "threat_status": "resolved",
        "threat_type": "anomaly",
        "severity": "high",
        "threat_first_seen": seen,
        "threat_last_seen": seen,
        "classified_at": seen,
        "outcome_rule": "action-outcome-v1",
        "evidence": {},
        "evidence_sha256": "a" * 64,
    }


async def test_the_database_refuses_impossible_memory(migrated_database: Database) -> None:
    opened, first = await blocked(migrated_database, "web-80")
    result = await append(migrated_database, first)
    memory_id = result.memory.memory_id
    # Each change must be refused by the named constraint or guard, not by accident.
    refused_updates: Sequence[tuple[dict[str, Any], str]] = [
        ({"encounter_count": 5, "revision": 2}, "ck_immune_memory_encounter_count"),
        ({"block_successes": 2, "revision": 2}, "ck_immune_memory_block_counts"),
        ({"severity_rank_sum": 9, "revision": 2}, "ck_immune_memory_severity_rank_sum"),
        ({"best_action": "shutdown", "revision": 2}, "ck_immune_memory_best_action"),
        ({"response_sample_count": 0, "revision": 2}, "ck_immune_memory_response_sample_count"),
        (
            {"verified_threat_count": 2, "encounter_count": 2},
            "revision must grow by exactly one",
        ),
        ({"revision": 5}, "revision must grow by exactly one"),
        ({"fingerprint": "d" * 64, "revision": 2}, "identity is immutable"),
        (
            {"first_seen": result.memory.first_seen + timedelta(days=1), "revision": 2},
            "seen interval can only grow",
        ),
    ]
    for values, reason in refused_updates:
        with pytest.raises((IntegrityError, DBAPIError), match=reason):
            async with migrated_database.transaction() as session:
                await session.execute(
                    update(ImmuneMemoryRecord)
                    .where(ImmuneMemoryRecord.id == memory_id)
                    .values(**values)
                )
    with pytest.raises(DBAPIError, match="append-only"):
        async with migrated_database.transaction() as session:
            await session.execute(
                update(ImmuneMemoryEncounterRecord).values(classification="false_positive")
            )
    prefix = "immune_memory_encounters"
    refused_rows: list[tuple[dict[str, Any], str]] = [
        ({"memory_revision": 1}, f"uq_{prefix}_revision"),
        ({"sequence": 1, "memory_revision": 7}, f"uq_{prefix}_threat_sequence"),
        (
            {"classification": "verified_threat", "threat_status": "open"},
            f"ck_{prefix}_classification_of_status",
        ),
        (
            {
                "classification": "retracted",
                "threat_status": "open",
                "response_id": first.response_id,
                "action": "block",
                "action_outcome": "simulated",
            },
            f"ck_{prefix}_retracted_bare",
        ),
        ({"response_id": first.response_id, "action": "block"}, f"ck_{prefix}_response_evidence"),
        (
            {"action": "shutdown", "action_outcome": "simulated", "response_id": first.response_id},
            f"ck_{prefix}_action",
        ),
        (
            {
                "response_id": first.response_id,
                "action": "block",
                "action_outcome": "verified_success",
                "action_success": False,
            },
            f"ck_{prefix}_action_success_rule",
        ),
        (
            {
                "response_id": first.response_id,
                "action": "block",
                "action_outcome": "simulated",
                "action_success": True,
            },
            f"ck_{prefix}_action_success_rule",
        ),
        ({"evidence_sha256": "XYZ"}, f"ck_{prefix}_evidence_sha256_format"),
        ({"outcome_rule": "action-outcome-v9"}, f"ck_{prefix}_outcome_rule"),
        ({"threat_id": uuid4()}, f"fk_{prefix}_threat_id_threats"),
    ]
    for change, constraint in refused_rows:
        values = {**_row(memory_id, opened, sequence=50, revision=60), **change}
        with pytest.raises(IntegrityError, match=constraint):
            async with migrated_database.transaction() as session:
                await session.execute(insert(ImmuneMemoryEncounterRecord).values(**values))
    async with migrated_database.session() as session:
        indexes: set[str] = set(
            (
                await session.execute(
                    text(
                        "SELECT indexname FROM pg_indexes WHERE schemaname = 'adis' "
                        "AND tablename IN ('immune_memory', 'immune_memory_encounters')"
                    )
                )
            ).scalars()
        )
    assert indexes == {
        "pk_immune_memory",
        "uq_immune_memory_fingerprint",
        "pk_immune_memory_encounters",
        "uq_immune_memory_encounters_threat_sequence",
        "uq_immune_memory_encounters_revision",
        "ix_immune_memory_encounters_threat_id",
    }
