"""Step 4.1 on real PostgreSQL: the Phase 3 → Phase 4 contract, intake and idempotency."""

import asyncio
from uuid import UUID

import pytest
from sqlalchemy import select, text
from sqlalchemy.exc import DBAPIError

from packages.database import Database
from packages.database.models import (
    PolicyDecisionRecord,
    ResponseActionRecord,
)
from packages.execution.contracts import ResponseTarget
from packages.execution.identity import idempotency_key, response_id
from tests.integration.immune_engine.support import always, processor, registered_dqn
from tests.integration.response_engine.support import (
    LAB_HOST,
    TRACE,
    audit_events,
    build_engine,
    count,
    engine_settings,
    final,
    make_decision,
    phase3_decision,
    response_for,
)

pytestmark = pytest.mark.integration


async def test_a_phase3_alert_becomes_one_verified_response(migrated_database: Database) -> None:
    decision = await phase3_decision(migrated_database, action="alert", calibrated=False)
    engine = build_engine(migrated_database)

    summary = await engine.run_once()

    response = await response_for(migrated_database, decision.decision_id)
    assert summary.created == 1
    assert response.id == response_id(decision.decision_id)
    assert response.idempotency_key == idempotency_key(
        decision.decision_id, "alert", ResponseTarget(target_id=LAB_HOST)
    )
    assert (response.status, response.action_type, response.impact) == (
        "successful",
        "alert",
        "safe",
    )
    assert (response.dry_run, response.lab_mode, response.approval_mode) == (
        True,
        False,
        "automatic",
    )
    assert response.trace_id == TRACE
    assert response.threat_id == decision.threat_id
    assert response.anomaly_result_id == decision.anomaly_result_id
    assert await audit_events(migrated_database, response.id) == [
        "response.requested",
        "response.validated",
        "execution.started",
        "verification.succeeded",
        "execution.succeeded",
    ]


async def test_no_action_and_shadow_decisions_get_no_response(migrated_database: Database) -> None:
    from tests.integration.immune_engine.support import stored

    anomaly = await stored(
        migrated_database,
        host=LAB_HOST,
        at=__import__("datetime").datetime.now(__import__("datetime").UTC),
        score=0.05,
    )
    model = await registered_dqn(migrated_database)
    from apps.immune_engine.processor import LoadedDQN

    worker = processor(
        migrated_database,
        dqn=LoadedDQN(policy=always("isolate"), registry_version_id=model),
    )
    outcome = await worker.process(await final(migrated_database, anomaly.anomaly_id))
    assert outcome.rule_decision == "no_action"
    assert outcome.dqn_decision == "isolate"

    await build_engine(migrated_database).run_once()

    assert await count(migrated_database, PolicyDecisionRecord) == 2
    assert await count(migrated_database, ResponseActionRecord) == 0


@pytest.mark.parametrize("runs", [1, 2, 10])
async def test_repeated_cycles_create_one_response(migrated_database: Database, runs: int) -> None:
    decision = await make_decision(migrated_database, action="monitor")
    engine = build_engine(migrated_database)

    for _ in range(runs):
        await engine.run_once()

    assert await count(migrated_database, ResponseActionRecord) == 1
    response = await response_for(migrated_database, decision.decision_id)
    assert response.status == "successful"
    assert (await audit_events(migrated_database, response.id)).count("response.requested") == 1


async def test_concurrent_engines_create_and_complete_one_response(
    migrated_database: Database,
) -> None:
    decisions = [
        await make_decision(migrated_database, action="alert", seed=seed) for seed in range(5)
    ]
    engines = [build_engine(migrated_database) for _ in range(6)]

    await asyncio.gather(*(engine.run_once() for engine in engines))
    await asyncio.gather(*(engine.run_once() for engine in engines))

    assert await count(migrated_database, ResponseActionRecord) == len(decisions)
    for decision in decisions:
        response = await response_for(migrated_database, decision.decision_id)
        events = await audit_events(migrated_database, response.id)
        assert response.status == "successful"
        assert events.count("response.requested") == 1
        assert events.count("execution.succeeded") == 1


async def test_a_decision_with_invalid_recorded_inputs_is_refused(
    migrated_database: Database,
) -> None:
    decision = await make_decision(migrated_database, action="alert")
    async with migrated_database.transaction() as session:
        # Simulate a broken contract (the append-only trigger must be bypassed to do it).
        await session.execute(text("ALTER TABLE adis.policy_decisions DISABLE TRIGGER USER"))
        await session.execute(
            text(
                'UPDATE adis.policy_decisions SET state = \'{"inputs": {"anomaly_score": 7}}\' '
                "WHERE id = :id"
            ),
            {"id": decision.decision_id},
        )
        await session.execute(text("ALTER TABLE adis.policy_decisions ENABLE TRIGGER USER"))

    await build_engine(migrated_database).run_once()

    response = await response_for(migrated_database, decision.decision_id)
    assert (response.status, response.status_reason) == ("failed", "invalid_request")
    assert await audit_events(migrated_database, response.id) == [
        "response.requested",
        "response.invalid",
    ]


async def test_the_engine_never_changes_a_phase3_decision(migrated_database: Database) -> None:
    decision = await make_decision(migrated_database, action="alert")
    async with migrated_database.session() as session:
        before = (
            await session.execute(
                select(PolicyDecisionRecord).where(PolicyDecisionRecord.id == decision.decision_id)
            )
        ).scalar_one()
        snapshot = {c.name: getattr(before, c.key) for c in PolicyDecisionRecord.__mapper__.columns}

    await build_engine(migrated_database).run_once()

    async with migrated_database.session() as session:
        after = await session.get(PolicyDecisionRecord, decision.decision_id)
        assert after is not None
        assert {c.name: getattr(after, c.key) for c in PolicyDecisionRecord.__mapper__.columns} == (
            snapshot
        )
    with pytest.raises(DBAPIError, match="append-only"):
        async with migrated_database.transaction() as session:
            await session.execute(
                text("UPDATE adis.policy_decisions SET decision = 'isolate' WHERE id = :id"),
                {"id": decision.decision_id},
            )


async def test_one_response_per_decision_is_enforced_by_the_database(
    migrated_database: Database,
) -> None:
    decision = await make_decision(migrated_database, action="alert")
    await build_engine(migrated_database).run_once()
    response = await response_for(migrated_database, decision.decision_id)

    with pytest.raises(DBAPIError, match="uq_response_actions"):
        async with migrated_database.transaction() as session:
            await session.execute(
                text(
                    "INSERT INTO adis.response_actions (id, decision_id, generation, "
                    "anomaly_result_id, host_id, action_type, impact, target_id, status, "
                    "approval_mode, dry_run, lab_mode, requested_by, policy_version, "
                    "config_version, idempotency_key, parameters, plan, trace_id, observed_at) "
                    "SELECT gen_random_uuid(), decision_id, generation, anomaly_result_id, "
                    "host_id, action_type, impact, target_id, 'recommended', approval_mode, "
                    "dry_run, lab_mode, requested_by, policy_version, config_version, "
                    "idempotency_key, parameters, plan, trace_id, observed_at "
                    "FROM adis.response_actions WHERE id = :id"
                ),
                {"id": response.id},
            )
    assert isinstance(response.id, UUID)
    assert engine_settings().dry_run is True
