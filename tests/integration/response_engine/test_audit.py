"""Step 4.5 on real PostgreSQL: a persistent, append-only, redacted and complete audit trail."""

import asyncio
from pathlib import Path

import pytest
from sqlalchemy import select, text
from sqlalchemy.exc import DBAPIError

from apps.response_engine.engine import record_configuration
from packages.database import Database
from packages.database.models import (
    AnomalyResultRecord,
    AuditLogRecord,
    FeatureVectorRecord,
    PolicyDecisionRecord,
    ResponseApprovalRecord,
    SecurityEventRecord,
    ThreatAnomalyRecord,
)
from packages.database.repositories import AuditRepository, ResponseRepository
from packages.execution.operations import OperatorPolicy, ResponseOperations
from tests.integration.response_engine.support import (
    LAB_HOST,
    OPERATORS,
    TRACE,
    FaultyLab,
    audit_events,
    audit_rows,
    build_engine,
    count,
    engine_settings,
    lab_settings,
    make_decision,
    phase3_decision,
    response_for,
)

pytestmark = pytest.mark.integration
# A fake secret the redaction must catch.
SECRET_REASON = (
    "Approved; Authorization: Bearer abcdefghijklmnopqrstuvwxyz0123 password=hunter2 for the lab"  # noqa: S105
)


def operations(database: Database) -> ResponseOperations:
    return ResponseOperations(database, OperatorPolicy(roles=OPERATORS, config_version="test"))


async def test_a_full_lab_response_is_traceable_from_the_security_event_to_its_rollback(
    migrated_database: Database, tmp_path: Path
) -> None:
    """The whole lineage of a lab response, under the request's trace id.

    Event → vector → anomaly → threat → decision → response → approval → execution →
    verification → rollback → audit.
    """
    decision = await phase3_decision(migrated_database, action="block")
    lab = FaultyLab()
    engine = build_engine(migrated_database, lab_settings(tmp_path), lab=lab)
    await engine.run_once()
    response = await response_for(migrated_database, decision.decision_id)
    await operations(migrated_database).approve(response.id, actor="alice", reason="Lab drill 42")
    await engine.run_once()
    await operations(migrated_database).request_rollback(
        response.id, actor="alice", reason="Drill finished, restore"
    )
    await engine.run_once()

    async with migrated_database.session() as session:
        lineage = await ResponseRepository(session).lineage(response.id)
        assert lineage is not None
        event = (
            await session.execute(
                select(SecurityEventRecord).where(SecurityEventRecord.event_id == decision.event_id)
            )
        ).scalar_one_or_none()
        vector = (
            await session.execute(
                select(FeatureVectorRecord).where(FeatureVectorRecord.event_id == decision.event_id)
            )
        ).scalar_one()
        anomaly = await session.get(AnomalyResultRecord, decision.anomaly_result_id)
        link = await session.get(ThreatAnomalyRecord, decision.anomaly_result_id)
        policy = await session.get(PolicyDecisionRecord, decision.decision_id)
        approval = (
            await session.execute(
                select(ResponseApprovalRecord).where(
                    ResponseApprovalRecord.response_id == response.id
                )
            )
        ).scalar_one()
    assert event is not None
    assert anomaly is not None
    assert link is not None
    assert policy is not None
    assert lineage["security_event_id"] == str(event.event_id)
    assert lineage["feature_vector_id"] == str(vector.id)
    assert anomaly.feature_vector_id == vector.id
    assert lineage["threat_id"] == str(link.threat_id) == str(policy.threat_id)
    assert lineage["approval_id"] == str(approval.id)
    assert {anomaly.trace_id, policy.trace_id, lineage["trace_id"]} == {TRACE}

    rows = await audit_rows(migrated_database, response.id)
    assert [row.event_type for row in rows] == [
        "response.requested",
        "response.validated",
        "approval.requested",
        "approval.approved",
        "execution.started",
        "verification.succeeded",
        "execution.succeeded",
        "rollback.requested",
        "rollback.started",
        "rollback.succeeded",
    ]
    assert {row.trace_id for row in rows} == {TRACE}
    assert {row.decision_id for row in rows} == {decision.decision_id}
    assert {row.threat_id for row in rows} == {decision.threat_id}
    assert {row.host_id for row in rows} == {LAB_HOST}
    assert [row.seq for row in rows] == sorted(row.seq for row in rows)
    by_event = {row.event_type: row for row in rows}
    # Who requested, who approved and with which role, what changed.
    assert by_event["response.requested"].actor_id == "system:response-engine"
    approved = by_event["approval.approved"]
    assert (approved.actor_type, approved.actor_id) == ("operator", "alice")
    assert approved.event_metadata["role"] == "analyst"
    assert (approved.before_state, approved.after_state) == (
        {"status": "pending_approval"},
        {"status": "approved"},
    )
    assert by_event["response.requested"].event_metadata["dry_run"] is False
    assert by_event["execution.started"].event_metadata["pre_state"] == []
    # Which configuration governed it.
    assert {row.config_version for row in rows if row.actor_type == "system"} == {
        response.config_version
    }


async def test_denials_failures_and_expiry_are_audited(
    migrated_database: Database, tmp_path: Path
) -> None:
    denied = await make_decision(
        migrated_database, action="isolate", eligible=False, blockers=["DEGRADED_DETECTION"], seed=1
    )
    lab = FaultyLab()
    lab.partial = True
    lab.fail_remove = True
    failing = await make_decision(migrated_database, action="block", seed=2)
    engine = build_engine(migrated_database, lab_settings(tmp_path), lab=lab)
    await engine.run_once()
    failing_response = await response_for(migrated_database, failing.decision_id)
    await operations(migrated_database).approve(
        failing_response.id, actor="alice", reason="Drill on a broken lab"
    )
    await engine.run_once()

    denied_rows = await audit_rows(
        migrated_database, (await response_for(migrated_database, denied.decision_id)).id
    )
    gate = next(row for row in denied_rows if row.event_type == "safety_gate.denied")
    assert "eligibility" in gate.event_metadata["failed_gates"]
    assert gate.event_metadata["blockers"] == ["DEGRADED_DETECTION"]
    assert denied_rows[-1].after_state == {"status": "cancelled"}

    events = await audit_events(migrated_database, failing_response.id)
    assert events[-3:] == ["execution.failed", "rollback.started", "rollback.failed"]


async def test_repeated_cycles_add_no_duplicate_audit_entries(
    migrated_database: Database, tmp_path: Path
) -> None:
    decision = await make_decision(migrated_database, action="alert")
    engine = build_engine(migrated_database)

    for _ in range(10):
        await engine.run_once()

    response = await response_for(migrated_database, decision.decision_id)
    assert len(await audit_events(migrated_database, response.id)) == 5


async def test_audit_entries_cannot_be_updated_or_deleted(migrated_database: Database) -> None:
    decision = await make_decision(migrated_database, action="alert")
    await build_engine(migrated_database).run_once()
    response = await response_for(migrated_database, decision.decision_id)
    entries = await count(migrated_database, AuditLogRecord)

    for statement in (
        "UPDATE adis.audit_log SET actor_id = 'system:someone-else'",
        "DELETE FROM adis.audit_log",
        "TRUNCATE adis.audit_log",
    ):
        with pytest.raises(DBAPIError, match="append-only"):
            async with migrated_database.transaction() as session:
                await session.execute(text(statement))
    async with migrated_database.session() as session:
        repo = AuditRepository(session)
        row = (await repo.for_response(response.id))[0]
        with pytest.raises(PermissionError):
            await repo.delete(row)
        with pytest.raises(PermissionError):
            repo.add(row)
    assert await count(migrated_database, AuditLogRecord) == entries

    # Only an explicit retention job (session setting) may delete.
    async with migrated_database.transaction() as session:
        await session.execute(text("SET LOCAL adis.audit_retention = 'on'"))
        await session.execute(
            text("DELETE FROM adis.audit_log WHERE response_id = :id"), {"id": response.id}
        )
    assert await count(migrated_database, AuditLogRecord) == entries - 5


async def test_the_database_refuses_to_rewrite_a_finished_response(
    migrated_database: Database, tmp_path: Path
) -> None:
    """ADIS-P45-009: a verified outcome cannot be rewritten behind the state machine.

    Immune memory learns from these rows, so a failed verification turned into a success
    by any SQL writer would become false evidence. Only the engine's transitions pass.
    """
    decision = await make_decision(migrated_database, action="block")
    lab = FaultyLab()
    engine = build_engine(migrated_database, lab_settings(tmp_path), lab=lab)
    await engine.run_once()
    response = await response_for(migrated_database, decision.decision_id)
    with pytest.raises(DBAPIError, match="cannot go from pending_approval to successful"):
        async with migrated_database.transaction() as session:
            await session.execute(
                text("UPDATE adis.response_actions SET status = 'successful' WHERE id = :id"),
                {"id": response.id},
            )
    await operations(migrated_database).approve(
        response.id, actor="alice", reason="Approved for the lab test"
    )
    await engine.run_once()
    assert (await response_for(migrated_database, decision.decision_id)).status == "successful"
    for statement, refusal in (
        ("SET status = 'failed'", "cannot go from successful to failed"),
        ("SET verification_result = '{}'::jsonb", "finished execution"),
        ("SET execution_result = '{}'::jsonb", "finished execution"),
        ("SET approved_by = 'olivia'", "finished execution"),
        ("SET action_type = 'isolate'", "identity is immutable"),
        ("SET dry_run = true", "identity is immutable"),
    ):
        with pytest.raises(DBAPIError, match=refusal):
            async with migrated_database.transaction() as session:
                await session.execute(
                    text(f"UPDATE adis.response_actions {statement} WHERE id = :id"),
                    {"id": response.id},
                )
    # The engine's own path still works, and a rolled-back response is final.
    await operations(migrated_database).request_rollback(
        response.id, actor="alice", reason="The lab test is over"
    )
    await engine.run_once()
    assert (await response_for(migrated_database, decision.decision_id)).status == "rolled_back"
    with pytest.raises(DBAPIError, match="rolled_back response is final"):
        async with migrated_database.transaction() as session:
            await session.execute(
                text("UPDATE adis.response_actions SET status_reason = NULL WHERE id = :id"),
                {"id": response.id},
            )


async def test_approvals_and_defensive_events_are_append_only(
    migrated_database: Database, tmp_path: Path
) -> None:
    decision = await make_decision(migrated_database, action="block")
    await build_engine(migrated_database, lab_settings(tmp_path), lab=FaultyLab()).run_once()
    response = await response_for(migrated_database, decision.decision_id)
    await operations(migrated_database).approve(response.id, actor="alice", reason="Lab drill 7")

    for table in ("response_approvals", "defensive_events"):
        with pytest.raises(DBAPIError, match="append-only"):
            async with migrated_database.transaction() as session:
                await session.execute(
                    text(f"UPDATE adis.{table} SET created_at = now()")  # noqa: S608 - fixed names
                )


async def test_secrets_never_reach_the_audit_trail_or_the_approval(
    migrated_database: Database, tmp_path: Path
) -> None:
    decision = await make_decision(migrated_database, action="block")
    await build_engine(migrated_database, lab_settings(tmp_path), lab=FaultyLab()).run_once()
    response = await response_for(migrated_database, decision.decision_id)

    await operations(migrated_database).approve(response.id, actor="alice", reason=SECRET_REASON)

    async with migrated_database.session() as session:
        approval = (
            await session.execute(
                select(ResponseApprovalRecord).where(
                    ResponseApprovalRecord.response_id == response.id
                )
            )
        ).scalar_one()
        dump: str = (
            await session.execute(
                text("SELECT string_agg(metadata::text, ' ') FROM adis.audit_log")
            )
        ).scalar_one()
    for secret in ("hunter2", "abcdefghijklmnopqrstuvwxyz0123"):
        assert secret not in approval.reason
        assert secret not in dump
    assert "[REDACTED]" in approval.reason


async def test_concurrent_work_keeps_one_ordered_trail_per_response(
    migrated_database: Database,
) -> None:
    decisions = [
        await make_decision(migrated_database, action="monitor", seed=seed) for seed in range(8)
    ]
    engines = [build_engine(migrated_database) for _ in range(5)]

    await asyncio.gather(*(engine.run_once() for engine in engines))
    await asyncio.gather(*(engine.run_once() for engine in engines))

    async with migrated_database.session() as session:
        seqs = list((await session.execute(select(AuditLogRecord.seq))).scalars())
    assert len(seqs) == len(set(seqs))
    for decision in decisions:
        response = await response_for(migrated_database, decision.decision_id)
        rows = await audit_rows(migrated_database, response.id)
        assert [row.event_type for row in rows] == [
            "response.requested",
            "response.validated",
            "execution.started",
            "verification.succeeded",
            "execution.succeeded",
        ]


async def test_configuration_changes_are_audited(migrated_database: Database) -> None:
    first = engine_settings()
    changed = engine_settings(response_enabled_actions="monitor,alert,block")

    assert await record_configuration(migrated_database, first) is False
    assert await record_configuration(migrated_database, first) is False
    assert await record_configuration(migrated_database, changed) is True

    async with migrated_database.session() as session:
        rows = list(
            (
                await session.execute(
                    select(AuditLogRecord)
                    .where(AuditLogRecord.resource_type == "configuration")
                    .order_by(AuditLogRecord.seq)
                )
            ).scalars()
        )
    assert [row.event_type for row in rows] == ["config.loaded", "config.loaded", "config.changed"]
    assert rows[-1].before_state == {"config_version": rows[0].resource_id}
    assert rows[-1].event_metadata["enabled_actions"] == ["alert", "block", "monitor"]
    assert rows[-1].event_metadata["dry_run"] is True
