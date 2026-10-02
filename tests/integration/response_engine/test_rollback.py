"""Step 4.4 on real PostgreSQL: explicit, verified, authorized and idempotent rollback.

Also recovery from a crash at every point between the lab and the database.
"""

from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from uuid import UUID

import pytest
from sqlalchemy.exc import OperationalError

from apps.response_engine.engine import ResponseEngine
from packages.database import Database
from packages.execution.errors import InvalidRequestError
from packages.execution.identity import execution_id
from packages.execution.operations import OperatorPolicy, ResponseOperations
from packages.security.authorization import AuthorizationError
from tests.integration.response_engine.support import (
    LAB_HOST,
    OPERATORS,
    TRACE,
    FaultyLab,
    age_response,
    audit_events,
    audit_rows,
    build_engine,
    engine_settings,
    json_of,
    lab_settings,
    make_decision,
    response_for,
)

pytestmark = pytest.mark.integration
REASON = "Rolling back after analyst review"


def operations(database: Database) -> ResponseOperations:
    return ResponseOperations(database, OperatorPolicy(roles=OPERATORS, config_version="test"))


async def executed(
    database: Database,
    tmp_path: Path,
    lab: FaultyLab,
    *,
    action: str = "block",
    **settings: Any,  # noqa: ANN401 - settings overrides of any type
) -> tuple[ResponseEngine, UUID]:
    """A high-impact response approved and run once against ``lab``."""
    decision = await make_decision(database, action=action)  # type: ignore[arg-type]
    engine = build_engine(database, lab_settings(tmp_path, **settings), lab=lab)
    await engine.run_once()
    response = await response_for(database, decision.decision_id)
    approver = "olivia" if action == "isolate" else "alice"
    await operations(database).approve(response.id, actor=approver, reason=REASON)
    await engine.run_once()
    return engine, decision.decision_id


async def control_ids(lab: FaultyLab) -> list[str]:
    return [control.execution_id for control in (await lab.describe(LAB_HOST)).controls]


async def stale(database: Database, response: UUID) -> None:
    """Make a response look stuck (older than the execution timeout)."""
    await age_response(database, response, seconds=3_600, column="updated_at")


# ------------------------------------------------------------- operator-requested rollback


@pytest.mark.parametrize("action", ["rate_limit", "block", "isolate", "deploy_honeypot"])
async def test_an_executed_action_is_rolled_back_and_the_restore_verified(
    migrated_database: Database, tmp_path: Path, action: str
) -> None:
    lab = FaultyLab()
    engine, decision = await executed(migrated_database, tmp_path, lab, action=action)
    response = await response_for(migrated_database, decision)
    assert response.status == "successful"
    assert await control_ids(lab) == [execution_id(response.id)]

    await operations(migrated_database).request_rollback(response.id, actor="olivia", reason=REASON)
    await engine.run_once()

    response = await response_for(migrated_database, decision)
    assert (response.status, response.status_reason) == ("rolled_back", "rollback_requested")
    assert await control_ids(lab) == []
    assert json_of(response.rollback_result)["verification"]["outcome"] == "verified"
    assert json_of(response.rollback_result)["removed"] is True
    rows = await audit_rows(migrated_database, response.id)
    tail = [(row.event_type, row.actor_id) for row in rows[-3:]]
    assert tail == [
        ("rollback.requested", "olivia"),
        ("rollback.started", "olivia"),
        ("rollback.succeeded", "olivia"),
    ]
    assert {row.trace_id for row in rows} == {TRACE}


async def test_the_pre_state_and_rollback_plan_are_persisted_before_mutation(
    migrated_database: Database, tmp_path: Path
) -> None:
    lab = FaultyLab()
    _, decision = await executed(migrated_database, tmp_path, lab)

    metadata = (await response_for(migrated_database, decision)).rollback_metadata

    assert metadata is not None
    assert metadata["pre_state"] == []
    assert metadata["execution_id"].startswith("adis-response-")
    assert metadata["reversibility"] == "reversible"
    assert metadata["controller"] == "simulated"
    assert metadata["observed"]["inbound_blocked"] is False
    assert "captured_at" in metadata


async def test_a_rollback_request_is_idempotent(
    migrated_database: Database, tmp_path: Path
) -> None:
    lab = FaultyLab()
    engine, decision = await executed(migrated_database, tmp_path, lab)
    response = await response_for(migrated_database, decision)
    ops = operations(migrated_database)

    await ops.request_rollback(response.id, actor="alice", reason=REASON)
    with pytest.raises(InvalidRequestError, match="rollback_pending"):
        await ops.request_rollback(response.id, actor="alice", reason=REASON)
    for _ in range(3):
        await engine.run_once()
    with pytest.raises(InvalidRequestError, match="rolled_back"):
        await ops.request_rollback(response.id, actor="alice", reason=REASON)

    assert lab.removes == [execution_id(response.id)]
    assert (await response_for(migrated_database, decision)).status == "rolled_back"


async def test_unauthorized_rollbacks_are_refused_and_audited(
    migrated_database: Database, tmp_path: Path
) -> None:
    lab = FaultyLab()
    engine, decision = await executed(migrated_database, tmp_path, lab)
    response = await response_for(migrated_database, decision)
    ops = operations(migrated_database)

    for actor in ("victor", "mallory"):
        with pytest.raises(AuthorizationError):
            await ops.request_rollback(response.id, actor=actor, reason=REASON)
    await engine.run_once()

    assert (await response_for(migrated_database, decision)).status == "successful"
    assert lab.removes == []
    assert (await audit_events(migrated_database, response.id)).count("authorization.denied") == 2


async def test_safe_and_dry_run_responses_have_nothing_to_roll_back(
    migrated_database: Database, tmp_path: Path
) -> None:
    alert = await make_decision(migrated_database, action="alert", seed=1)
    lab = FaultyLab()
    _, simulated = await executed(migrated_database, tmp_path, lab, dry_run=True)
    await build_engine(migrated_database).run_once()
    ops = operations(migrated_database)

    for decision in (alert.decision_id, simulated):
        response = await response_for(migrated_database, decision)
        assert response.status == "successful"
        with pytest.raises(InvalidRequestError, match="only an executed lab action"):
            await ops.request_rollback(response.id, actor="olivia", reason=REASON)
    assert lab.applies == []
    assert lab.removes == []


async def test_the_safety_gate_also_guards_a_rollback(
    migrated_database: Database, tmp_path: Path
) -> None:
    lab = FaultyLab()
    _, decision = await executed(migrated_database, tmp_path, lab)
    response = await response_for(migrated_database, decision)
    await operations(migrated_database).request_rollback(response.id, actor="alice", reason=REASON)

    # Lab mode switched off meanwhile: the rollback is a mutation too, so it is denied.
    await build_engine(
        migrated_database, lab_settings(tmp_path, response_lab_mode=False), lab=lab
    ).run_once()

    response = await response_for(migrated_database, decision)
    assert (response.status, response.status_reason) == ("rollback_failed", "safety_gate_denied")
    assert lab.removes == []
    assert await control_ids(lab) == [execution_id(response.id)]

    # Retrying a failed rollback is an emergency: analysts may not, admins may.
    with pytest.raises(AuthorizationError, match="emergency_rollback"):
        await operations(migrated_database).request_rollback(
            response.id, actor="alice", reason=REASON
        )
    await operations(migrated_database).request_rollback(response.id, actor="olivia", reason=REASON)
    await build_engine(migrated_database, lab_settings(tmp_path), lab=lab).run_once()

    response = await response_for(migrated_database, decision)
    assert response.status == "rolled_back"
    assert await control_ids(lab) == []


async def test_dry_run_switched_on_blocks_a_real_rollback(
    migrated_database: Database, tmp_path: Path
) -> None:
    lab = FaultyLab()
    _, decision = await executed(migrated_database, tmp_path, lab)
    response = await response_for(migrated_database, decision)
    await operations(migrated_database).request_rollback(response.id, actor="alice", reason=REASON)

    await build_engine(migrated_database, lab_settings(tmp_path, dry_run=True), lab=lab).run_once()

    response = await response_for(migrated_database, decision)
    assert response.status == "rollback_failed"
    assert "dry_run" in json_of(response.rollback_result)["gate"]["failed"]
    assert lab.removes == []


# ------------------------------------------------------- automatic (compensating) rollback


async def test_a_partial_effect_is_compensated(migrated_database: Database, tmp_path: Path) -> None:
    lab = FaultyLab()
    lab.partial = True
    _, decision = await executed(migrated_database, tmp_path, lab)

    response = await response_for(migrated_database, decision)
    assert (response.status, response.status_reason) == ("rolled_back", "partial_effect")
    assert await control_ids(lab) == []
    events = await audit_events(migrated_database, response.id)
    assert events[-3:] == ["execution.failed", "rollback.started", "rollback.succeeded"]
    assert [row.actor_id for row in (await audit_rows(migrated_database, response.id))[-2:]] == [
        "system:response-engine",
        "system:response-engine",
    ]


async def test_a_failed_verification_is_compensated_never_successful(
    migrated_database: Database, tmp_path: Path
) -> None:
    lab = FaultyLab()
    lab.lie = True  # apply "succeeds" but nothing is in force
    _, decision = await executed(migrated_database, tmp_path, lab)

    response = await response_for(migrated_database, decision)
    assert (response.status, response.status_reason) == ("rolled_back", "verification_failed")
    events = await audit_events(migrated_database, response.id)
    assert "verification.failed" in events
    assert "execution.succeeded" not in events


async def test_a_rollback_that_fails_is_reported_as_failed(
    migrated_database: Database, tmp_path: Path
) -> None:
    lab = FaultyLab()
    lab.partial = True
    lab.fail_remove = True
    _, decision = await executed(migrated_database, tmp_path, lab)

    response = await response_for(migrated_database, decision)
    assert (response.status, response.status_reason) == (
        "rollback_failed",
        "rollback_execution_failed",
    )
    assert "rollback.succeeded" not in await audit_events(migrated_database, response.id)


async def test_a_rollback_whose_restore_is_not_observed_is_not_rolled_back(
    migrated_database: Database, tmp_path: Path
) -> None:
    lab = FaultyLab()
    engine, decision = await executed(migrated_database, tmp_path, lab)
    response = await response_for(migrated_database, decision)
    lab.keep_after_remove = True  # the controller claims success but keeps the control
    await operations(migrated_database).request_rollback(response.id, actor="alice", reason=REASON)

    await engine.run_once()

    response = await response_for(migrated_database, decision)
    assert (response.status, response.status_reason) == (
        "rollback_failed",
        "rollback_verification_failed",
    )
    assert json_of(response.rollback_result)["verification"]["observed"]["control_present"] is True


async def test_a_transient_rollback_failure_is_retried_by_reconciliation(
    migrated_database: Database, tmp_path: Path
) -> None:
    lab = FaultyLab()
    engine, decision = await executed(migrated_database, tmp_path, lab)
    response = await response_for(migrated_database, decision)
    lab.transient_removes = 1
    await operations(migrated_database).request_rollback(response.id, actor="alice", reason=REASON)

    await engine.run_once()
    assert (await response_for(migrated_database, decision)).status == "rolling_back"

    await stale(migrated_database, response.id)
    await engine.run_once()

    assert (await response_for(migrated_database, decision)).status == "rolled_back"
    assert await control_ids(lab) == []


async def test_a_later_control_of_another_response_does_not_fail_a_rollback(
    migrated_database: Database, tmp_path: Path
) -> None:
    """Rollback undoes this response's control only (ADIS-P4-005).

    Block A runs; its temporary block lapses; block B then runs on the same host. Rolling
    back A removes A's control and is verified, although B's block is now in force.
    """
    now = datetime.now(UTC)
    clock = {"now": now}
    lab = FaultyLab(clock=lambda: clock["now"])
    engine = build_engine(migrated_database, lab_settings(tmp_path), lab=lab)
    ops = operations(migrated_database)
    first = await make_decision(migrated_database, action="block", seed=1)
    await engine.run_once()
    a = await response_for(migrated_database, first.decision_id)
    await ops.approve(a.id, actor="alice", reason=REASON)
    await engine.run_once()
    assert (await response_for(migrated_database, first.decision_id)).status == "successful"

    clock["now"] = now + timedelta(hours=2)  # A's block lapsed (one hour)
    second = await make_decision(migrated_database, action="block", seed=2)
    await engine.run_once()
    b = await response_for(migrated_database, second.decision_id)
    await ops.approve(b.id, actor="alice", reason=REASON)
    await engine.run_once()
    assert (await response_for(migrated_database, second.decision_id)).status == "successful"

    await ops.request_rollback(a.id, actor="alice", reason=REASON)
    await engine.run_once()

    a = await response_for(migrated_database, first.decision_id)
    assert (a.status, a.status_reason) == ("rolled_back", "rollback_requested")
    assert await control_ids(lab) == [execution_id(b.id)]  # B's block untouched
    observed = json_of(a.rollback_result)["verification"]["observed"]
    assert (observed["pre_state"], observed["added_since"]) == ([], [execution_id(b.id)])


# --------------------------------------------------------------------- crash recovery


async def test_crash_before_execution_recovers_by_executing_once(
    migrated_database: Database, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Crash point 1: the claim is committed (executing), nothing was applied."""
    lab = FaultyLab()

    async def crash(self: ResponseEngine, claim: Any, summary: Any) -> None:  # noqa: ANN401
        raise RuntimeError("injected crash before apply")

    original = ResponseEngine._apply
    monkeypatch.setattr(ResponseEngine, "_apply", crash)
    with pytest.raises(RuntimeError):
        await executed(migrated_database, tmp_path, lab)
    monkeypatch.setattr(ResponseEngine, "_apply", original)
    response = await _only_response(migrated_database)
    assert response.status == "executing"
    assert lab.applies == []

    await stale(migrated_database, response.id)
    await build_engine(migrated_database, lab_settings(tmp_path), lab=lab).run_once()

    response = await _only_response(migrated_database)
    assert response.status == "successful"
    assert lab.applies == [execution_id(response.id)]


async def test_crash_after_mutation_before_the_status_update_never_reapplies(
    migrated_database: Database, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Crash point 2: the lab changed, then the database failed before recording it."""
    lab = FaultyLab()

    async def outage(self: ResponseEngine, claim: Any, applied: Any, summary: Any) -> None:  # noqa: ANN401
        raise OperationalError("UPDATE response_actions", {}, ConnectionError("database down"))

    original = ResponseEngine._verify_execution
    monkeypatch.setattr(ResponseEngine, "_verify_execution", outage)
    with pytest.raises(OperationalError):
        await executed(migrated_database, tmp_path, lab)
    monkeypatch.setattr(ResponseEngine, "_verify_execution", original)
    response = await _only_response(migrated_database)
    assert response.status == "executing"
    assert await control_ids(lab) == [execution_id(response.id)]

    engine = build_engine(migrated_database, lab_settings(tmp_path), lab=lab)
    await engine.run_once()  # not stale yet: nothing happens
    assert (await _only_response(migrated_database)).status == "executing"
    await stale(migrated_database, response.id)
    summary = await engine.run_once()

    response = await _only_response(migrated_database)
    assert summary.reconciled == 1
    assert response.status == "successful"
    assert lab.applies == [execution_id(response.id)]  # applied once, before the outage
    assert json_of(response.execution_result)["reconciled"] is True


async def test_crash_after_the_update_before_verification_verifies_on_recovery(
    migrated_database: Database, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Crash point 3: the lab call returned; verification never ran."""
    lab = FaultyLab()

    async def crash(self: ResponseEngine, claim: Any, applied: Any, summary: Any) -> None:  # noqa: ANN401
        raise RuntimeError("injected crash before verification")

    original = ResponseEngine._verify_execution
    monkeypatch.setattr(ResponseEngine, "_verify_execution", crash)
    with pytest.raises(RuntimeError):
        await executed(migrated_database, tmp_path, lab)
    monkeypatch.setattr(ResponseEngine, "_verify_execution", original)
    response = await _only_response(migrated_database)
    await stale(migrated_database, response.id)

    await build_engine(migrated_database, lab_settings(tmp_path), lab=lab).run_once()

    response = await _only_response(migrated_database)
    assert response.status == "successful"
    assert json_of(response.verification_result)["effects"][-1]["outcome"] != "not_verified"
    assert json_of(response.execution_result)["verification"]["outcome"] == "verified"
    assert lab.applies == [execution_id(response.id)]


async def test_crash_during_rollback_completes_it_on_recovery(
    migrated_database: Database, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Crash point 4: rolling back, the control is still in force."""
    lab = FaultyLab()
    engine, decision = await executed(migrated_database, tmp_path, lab)
    response = await response_for(migrated_database, decision)
    await operations(migrated_database).request_rollback(response.id, actor="alice", reason=REASON)

    async def crash(self: ResponseEngine, claim: Any, summary: Any) -> None:  # noqa: ANN401
        raise RuntimeError("injected crash during rollback")

    original = ResponseEngine._perform_rollback
    monkeypatch.setattr(ResponseEngine, "_perform_rollback", crash)
    with pytest.raises(RuntimeError):
        await engine.run_once()
    monkeypatch.setattr(ResponseEngine, "_perform_rollback", original)
    assert (await response_for(migrated_database, decision)).status == "rolling_back"
    assert await control_ids(lab) == [execution_id(response.id)]

    await stale(migrated_database, response.id)
    await build_engine(migrated_database, lab_settings(tmp_path), lab=lab).run_once()

    assert (await response_for(migrated_database, decision)).status == "rolled_back"
    assert await control_ids(lab) == []


async def test_crash_after_rollback_before_the_update_is_recognized(
    migrated_database: Database, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Crash point 5: the control is gone but the response still says rolling_back."""
    lab = FaultyLab()
    engine, decision = await executed(migrated_database, tmp_path, lab)
    response = await response_for(migrated_database, decision)
    await operations(migrated_database).request_rollback(response.id, actor="alice", reason=REASON)

    async def crash(self: ResponseEngine, claim: Any, summary: Any) -> None:  # noqa: ANN401
        lab._controls.pop(claim.execution_id)  # the removal happened ...
        raise RuntimeError("injected crash after removal")  # ... and was never recorded

    original = ResponseEngine._perform_rollback
    monkeypatch.setattr(ResponseEngine, "_perform_rollback", crash)
    with pytest.raises(RuntimeError):
        await engine.run_once()
    monkeypatch.setattr(ResponseEngine, "_perform_rollback", original)
    await stale(migrated_database, response.id)

    await build_engine(migrated_database, lab_settings(tmp_path), lab=lab).run_once()

    response = await response_for(migrated_database, decision)
    assert response.status == "rolled_back"
    assert json_of(response.rollback_result)["removed"] is False  # nothing left to remove: verified
    assert json_of(response.rollback_result)["verification"]["outcome"] == "verified"


async def test_a_transient_lab_failure_is_retried_then_succeeds(
    migrated_database: Database, tmp_path: Path
) -> None:
    lab = FaultyLab()
    lab.transient_applies = 1
    engine, decision = await executed(migrated_database, tmp_path, lab)
    response = await response_for(migrated_database, decision)
    assert response.status == "executing"
    assert response.last_error == {"category": "transient", "type": "TransientInfrastructureError"}

    await stale(migrated_database, response.id)
    await engine.run_once()

    response = await response_for(migrated_database, decision)
    assert response.status == "successful"
    assert json_of(response.execution_result)["apply_attempts"] == 2
    assert await control_ids(lab) == [execution_id(response.id)]


async def test_a_lab_that_never_answers_fails_after_the_attempt_budget(
    migrated_database: Database, tmp_path: Path
) -> None:
    lab = FaultyLab()
    lab.transient_applies = 99
    engine, decision = await executed(migrated_database, tmp_path, lab, response_max_attempts=2)
    response = await response_for(migrated_database, decision)

    for _ in range(3):
        await stale(migrated_database, response.id)
        await engine.run_once()

    response = await response_for(migrated_database, decision)
    assert (response.status, response.status_reason) == ("failed", "attempts_exhausted")
    assert await control_ids(lab) == []


async def test_an_action_disabled_while_executing_is_not_retried(
    migrated_database: Database, tmp_path: Path
) -> None:
    """Reconciliation re-applies the gate with the configuration in force (ADIS-P4-002)."""
    lab = FaultyLab()
    lab.transient_applies = 1  # the first apply never reached the lab
    _, decision = await executed(migrated_database, tmp_path, lab)
    response = await response_for(migrated_database, decision)
    assert response.status == "executing"

    await stale(migrated_database, response.id)
    disabled = lab_settings(tmp_path, response_enabled_actions="monitor,alert")
    await build_engine(migrated_database, disabled, lab=lab).run_once()

    response = await response_for(migrated_database, decision)
    assert (response.status, response.status_reason) == ("failed", "action_disabled")
    assert lab.applies == [execution_id(response.id)]  # only the attempt that failed
    assert await control_ids(lab) == []


async def test_with_lab_mode_off_a_stuck_response_is_looked_at_once_per_timeout(
    migrated_database: Database, tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    """No warning flood on every cycle (ADIS-P4-014); nothing resolves it without the lab."""
    lab = FaultyLab()
    lab.transient_applies = 1
    _, decision = await executed(migrated_database, tmp_path, lab)
    response = await response_for(migrated_database, decision)
    assert response.status == "executing"
    await stale(migrated_database, response.id)
    engine = build_engine(migrated_database, engine_settings(), lab=None)  # lab mode off
    caplog.set_level("WARNING", logger="adis.response_engine")

    for _ in range(3):
        await engine.run_once()

    stuck = [r for r in caplog.records if r.getMessage().startswith("a response is stuck")]
    assert len(stuck) == 1
    after = await response_for(migrated_database, decision)
    assert (after.status, after.attempts) == ("executing", response.attempts)


async def _only_response(database: Database) -> Any:  # noqa: ANN401
    from sqlalchemy import select

    from packages.database.models import ResponseActionRecord

    async with database.session() as session:
        rows = list((await session.execute(select(ResponseActionRecord))).scalars())
    assert len(rows) == 1
    return rows[0]
