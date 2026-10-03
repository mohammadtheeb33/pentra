"""Step 4.3 on real PostgreSQL: no high-impact mutation unless every safety gate passes.

Every lab here is the simulated controller (``FaultyLab``), which records each mutation
call; "no mutation" means it was never asked to apply anything and holds no control.
"""

import asyncio
from pathlib import Path
from typing import Any

import pytest
from sqlalchemy import select, text

from apps.response_engine.lab import TargetState
from packages.database import Database
from packages.database.models import AlertRecord, ResponseApprovalRecord
from packages.execution.errors import InvalidRequestError, PermanentActionError
from packages.execution.identity import execution_id
from packages.execution.operations import (
    ApprovalExpiredError,
    OperatorPolicy,
    ResponseOperations,
)
from packages.security.authorization import AuthorizationError, Role
from packages.threats import ThreatStatus
from tests.integration.response_engine.support import (
    LAB_HOST,
    OPERATORS,
    OTHER_HOST,
    FaultyLab,
    age_response,
    audit_events,
    audit_rows,
    build_engine,
    count,
    engine_settings,
    json_of,
    lab_settings,
    make_decision,
    phase3_decision,
    response_for,
    set_threat_status,
)

pytestmark = pytest.mark.integration
REASON = "Reviewed in the lab runbook"


def operations(database: Database, roles: dict[str, Role] | None = None) -> ResponseOperations:
    return ResponseOperations(
        database,
        OperatorPolicy(roles=roles or OPERATORS, config_version="test"),
    )


async def untouched(lab: FaultyLab) -> bool:
    """The lab was never asked to mutate and holds no control."""
    state = await lab.describe(LAB_HOST)
    return lab.applies == [] and lab.removes == [] and state.controls == ()


# ------------------------------------------------------------------- the positive path


async def test_with_every_gate_open_the_lab_action_runs_exactly_once(
    migrated_database: Database, tmp_path: Path
) -> None:
    decision = await make_decision(migrated_database, action="block")
    lab = FaultyLab()
    engine = build_engine(migrated_database, lab_settings(tmp_path), lab=lab)

    await engine.run_once()
    response = await response_for(migrated_database, decision.decision_id)
    assert response.status == "pending_approval"
    assert await untouched(lab)

    await operations(migrated_database).approve(response.id, actor="alice", reason=REASON)
    for _ in range(5):
        await engine.run_once()

    response = await response_for(migrated_database, decision.decision_id)
    state = await lab.describe(LAB_HOST)
    assert (response.status, response.dry_run, response.approved_by) == (
        "successful",
        False,
        "alice",
    )
    assert lab.applies == [execution_id(response.id)]
    assert state.summary()["inbound_blocked"] is True
    assert response.rollback_metadata is not None
    assert json_of(response.rollback_metadata)["pre_state"] == []
    assert json_of(response.verification_result)["effects"][-1]["outcome"] == "verified"
    assert await audit_events(migrated_database, response.id) == [
        "response.requested",
        "response.validated",
        "approval.requested",
        "approval.approved",
        "execution.started",
        "verification.succeeded",
        "execution.succeeded",
    ]


async def test_an_eligible_phase3_rate_limit_runs_automatically_when_configured(
    migrated_database: Database, tmp_path: Path
) -> None:
    """The real Phase 3 contract: trusted evidence, approved calibration, eligible verdict."""
    decision = await phase3_decision(migrated_database, action="rate_limit")
    lab = FaultyLab()
    settings = lab_settings(tmp_path, response_automatic_actions="monitor,alert,rate_limit")

    await build_engine(migrated_database, settings, lab=lab).run_once()

    response = await response_for(migrated_database, decision.decision_id)
    assert (response.status, response.approval_mode, response.approved_by) == (
        "successful",
        "automatic",
        None,
    )
    assert lab.applies == [execution_id(response.id)]
    assert (await lab.describe(LAB_HOST)).summary()["rate_limit_per_minute"] == 60
    assert "approval.automatic" in await audit_events(migrated_database, response.id)


# ---------------------------------------------------------- each gate alone denies it


async def test_dry_run_simulates_and_never_calls_the_lab(
    migrated_database: Database, tmp_path: Path
) -> None:
    decision = await make_decision(migrated_database, action="block")
    lab = FaultyLab()
    engine = build_engine(migrated_database, lab_settings(tmp_path, dry_run=True), lab=lab)

    await engine.run_once()
    response = await response_for(migrated_database, decision.decision_id)
    await operations(migrated_database).approve(response.id, actor="alice", reason=REASON)
    await engine.run_once()

    response = await response_for(migrated_database, decision.decision_id)
    assert (response.status, response.dry_run) == ("successful", True)
    simulated = json_of(response.execution_result)["effects"][-1]
    assert (simulated["effect"], simulated["outcome"], simulated["dry_run"]) == (
        "block",
        "simulated",
        True,
    )
    assert json_of(response.verification_result)["effects"][-1]["outcome"] == "not_applicable"
    assert response.rollback_metadata is None
    assert await untouched(lab)
    events = await audit_events(migrated_database, response.id)
    assert "execution.simulated" in events


@pytest.mark.parametrize(
    ("overrides", "host", "failed_gate", "reason"),
    [
        ({"response_lab_mode": False}, LAB_HOST, "lab_mode", "safety_gate_denied"),
        ({}, OTHER_HOST, "target_allowlisted", "safety_gate_denied"),
        (
            {"response_enabled_actions": "monitor,alert"},
            LAB_HOST,
            "action_enabled",
            "action_disabled",
        ),
    ],
    ids=["lab mode off", "target not allowlisted", "action disabled"],
)
async def test_a_single_closed_gate_cancels_without_touching_the_lab(
    migrated_database: Database,
    tmp_path: Path,
    overrides: dict[str, Any],
    host: str,
    failed_gate: str,
    reason: str,
) -> None:
    decision = await make_decision(migrated_database, action="block", host=host)
    lab = FaultyLab()
    engine = build_engine(migrated_database, lab_settings(tmp_path, **overrides), lab=lab)

    for _ in range(3):
        await engine.run_once()

    response = await response_for(migrated_database, decision.decision_id)
    assert (response.status, response.status_reason) == ("cancelled", reason)
    # The approval was not given yet either; it is reported, but it is not what denied it.
    hard = [gate for gate in json_of(response.gate_report)["failed"] if gate != "approval"]
    assert hard == [failed_gate]
    assert await untouched(lab)
    # Operators were still told: the alert says why the containment will not run.
    async with migrated_database.session() as session:
        alert = await session.get(AlertRecord, _alert_id(response.id))
    assert alert is not None
    assert failed_gate in alert.summary
    assert await audit_events(migrated_database, response.id) == [
        "response.requested",
        "response.validated",
        "safety_gate.denied",
        "response.cancelled",
    ]


def _alert_id(response: Any) -> Any:  # noqa: ANN401
    from packages.execution.identity import effect_record_id

    return effect_record_id(response, "create_alert")


async def test_the_default_configuration_denies_on_five_gates(migrated_database: Database) -> None:
    """A fresh deployment cannot change a target: every safe default denies it."""
    decision = await make_decision(migrated_database, action="isolate", eligible=False)
    lab = FaultyLab()

    await build_engine(migrated_database, engine_settings(), lab=lab).run_once()

    response = await response_for(migrated_database, decision.decision_id)
    assert response.status == "cancelled"
    assert set(json_of(response.gate_report)["failed"]) - {"approval"} == {
        "action_enabled",
        "eligibility",
        "lab_mode",
        "target_allowlisted",
        "dry_run",
    }
    assert json_of(response.gate_report)["blockers"] == ["DETECTION_NOT_CALIBRATED"]
    assert await untouched(lab)


async def test_an_ineligible_decision_is_never_executed(
    migrated_database: Database, tmp_path: Path
) -> None:
    decision = await make_decision(
        migrated_database,
        action="isolate",
        eligible=False,
        blockers=["UNTRUSTED_SOURCE_IN_EVIDENCE"],
    )
    lab = FaultyLab()

    await build_engine(migrated_database, lab_settings(tmp_path), lab=lab).run_once()

    response = await response_for(migrated_database, decision.decision_id)
    assert (response.status, response.status_reason) == ("cancelled", "not_eligible")
    assert json_of(response.gate_report)["blockers"] == ["UNTRUSTED_SOURCE_IN_EVIDENCE"]
    assert await untouched(lab)


async def test_a_decision_without_an_eligibility_record_is_not_eligible(
    migrated_database: Database, tmp_path: Path
) -> None:
    decision = await make_decision(migrated_database, action="block", eligibility_record=False)
    lab = FaultyLab()

    await build_engine(migrated_database, lab_settings(tmp_path), lab=lab).run_once()

    response = await response_for(migrated_database, decision.decision_id)
    assert (response.status, response.status_reason) == ("cancelled", "not_eligible")
    assert json_of(response.gate_report)["blockers"] == ["NO_ELIGIBILITY_RECORD"]
    assert await untouched(lab)


async def test_a_stale_recommendation_is_not_executed(
    migrated_database: Database, tmp_path: Path
) -> None:
    from datetime import timedelta

    decision = await make_decision(migrated_database, action="block", age=timedelta(hours=2))
    lab = FaultyLab()

    await build_engine(migrated_database, lab_settings(tmp_path), lab=lab).run_once()

    response = await response_for(migrated_database, decision.decision_id)
    assert (response.status, response.status_reason) == ("cancelled", "stale_recommendation")
    assert await untouched(lab)


async def test_a_closed_threat_is_no_longer_acted_on(
    migrated_database: Database, tmp_path: Path
) -> None:
    decision = await make_decision(migrated_database, action="block")
    lab = FaultyLab()
    engine = build_engine(migrated_database, lab_settings(tmp_path), lab=lab)
    await engine.run_once()
    response = await response_for(migrated_database, decision.decision_id)
    await operations(migrated_database).approve(response.id, actor="alice", reason=REASON)
    assert decision.threat_id is not None
    await set_threat_status(migrated_database, decision.threat_id, ThreatStatus.FALSE_POSITIVE)

    await engine.run_once()

    response = await response_for(migrated_database, decision.decision_id)
    assert (response.status, response.status_reason) == ("cancelled", "threat_closed")
    assert await untouched(lab)


async def test_a_target_unknown_to_the_lab_is_refused(
    migrated_database: Database, tmp_path: Path
) -> None:
    decision = await make_decision(migrated_database, action="block")
    lab = FaultyLab(targets=("another-lab-host",))
    engine = build_engine(migrated_database, lab_settings(tmp_path), lab=lab)
    await engine.run_once()
    response = await response_for(migrated_database, decision.decision_id)
    await operations(migrated_database).approve(response.id, actor="alice", reason=REASON)

    await engine.run_once()

    response = await response_for(migrated_database, decision.decision_id)
    assert (response.status, response.status_reason) == ("cancelled", "unknown_target")
    assert lab.applies == []


class RefusingLab(FaultyLab):
    """A lab controller that refuses to describe the target, for good."""

    async def describe(self, target_id: str) -> TargetState:
        raise PermanentActionError("injected: the controller refused the request")


async def test_a_lab_refusing_a_target_fails_that_response_without_mutation(
    migrated_database: Database, tmp_path: Path
) -> None:
    """A permanent lab error fails the response; the worker carries on (ADIS-P4-010)."""
    decision = await make_decision(migrated_database, action="block")
    lab = RefusingLab()
    engine = build_engine(migrated_database, lab_settings(tmp_path), lab=lab)
    await engine.run_once()
    response = await response_for(migrated_database, decision.decision_id)
    await operations(migrated_database).approve(response.id, actor="alice", reason=REASON)

    summary = await engine.run_once()

    response = await response_for(migrated_database, decision.decision_id)
    assert (response.status, response.status_reason) == ("failed", "execution_failed")
    assert summary.failed == 1
    assert lab.applies == []
    assert response.rollback_metadata is None  # never claimed for execution


async def test_an_invalid_target_is_refused_at_intake(
    migrated_database: Database, tmp_path: Path
) -> None:
    decision = await make_decision(migrated_database, action="block")
    async with migrated_database.transaction() as session:
        await session.execute(text("ALTER TABLE adis.policy_decisions DISABLE TRIGGER USER"))
        await session.execute(
            text("UPDATE adis.policy_decisions SET host_id = 'lab host; rm -rf /' WHERE id = :id"),
            {"id": decision.decision_id},
        )
        await session.execute(text("ALTER TABLE adis.policy_decisions ENABLE TRIGGER USER"))
    lab = FaultyLab()

    await build_engine(migrated_database, lab_settings(tmp_path), lab=lab).run_once()

    response = await response_for(migrated_database, decision.decision_id)
    assert (response.status, response.status_reason) == ("failed", "invalid_request")
    assert await untouched(lab)


# ------------------------------------------- the configuration in force governs (P4-002)


async def test_disabling_an_action_stops_responses_already_approved(
    migrated_database: Database, tmp_path: Path
) -> None:
    """The kill switch: an action disabled after its approval never reaches the lab."""
    decision = await make_decision(migrated_database, action="block")
    lab = FaultyLab()
    await build_engine(migrated_database, lab_settings(tmp_path), lab=lab).run_once()
    response = await response_for(migrated_database, decision.decision_id)
    await operations(migrated_database).approve(response.id, actor="alice", reason=REASON)

    # The operator disables block and restarts the engine before it runs.
    disabled = lab_settings(tmp_path, response_enabled_actions="monitor,alert")
    for _ in range(3):
        await build_engine(migrated_database, disabled, lab=lab).run_once()

    response = await response_for(migrated_database, decision.decision_id)
    assert (response.status, response.status_reason) == ("cancelled", "action_disabled")
    assert response.approval_mode == "disabled"
    gate = json_of(response.gate_report)
    assert (gate["purpose"], gate["approval_mode"]) == ("execution", "disabled")
    assert "action_enabled" in gate["failed"]
    assert await untouched(lab)
    events = await audit_events(migrated_database, response.id)
    assert events[-2:] == ["safety_gate.denied", "response.cancelled"]


async def test_an_action_no_longer_automatic_never_runs_without_a_human(
    migrated_database: Database, tmp_path: Path
) -> None:
    """Withdrawing automatic approval applies to a response approved automatically."""
    decision = await make_decision(migrated_database, action="rate_limit")
    lab = FaultyLab()
    lab.unavailable_describes = 1  # admitted and approved, but not executed in that cycle
    automatic = lab_settings(tmp_path, response_automatic_actions="monitor,alert,rate_limit")
    await build_engine(migrated_database, automatic, lab=lab).run_once()
    response = await response_for(migrated_database, decision.decision_id)
    assert (response.status, response.approval_mode) == ("approved", "automatic")

    for _ in range(3):
        await build_engine(migrated_database, lab_settings(tmp_path), lab=lab).run_once()

    response = await response_for(migrated_database, decision.decision_id)
    assert (response.status, response.status_reason) == ("cancelled", "approval_required")
    assert response.approval_mode == "human_required"
    assert json_of(response.gate_report)["approval"] == "missing"
    assert await untouched(lab)


async def test_a_looser_configuration_never_removes_a_requirement(
    migrated_database: Database, tmp_path: Path
) -> None:
    """A rate limit created under human approval still needs one once it is automatic."""
    decision = await make_decision(migrated_database, action="rate_limit")
    lab = FaultyLab()
    await build_engine(migrated_database, lab_settings(tmp_path), lab=lab).run_once()
    assert (await response_for(migrated_database, decision.decision_id)).status == (
        "pending_approval"
    )

    automatic = lab_settings(tmp_path, response_automatic_actions="monitor,alert,rate_limit")
    for _ in range(3):
        await build_engine(migrated_database, automatic, lab=lab).run_once()

    response = await response_for(migrated_database, decision.decision_id)
    assert (response.status, response.approval_mode) == ("pending_approval", "human_required")
    assert await untouched(lab)


# --------------------------------------------------------------------------- approval


async def test_the_status_gauge_follows_responses_out_of_a_status(
    migrated_database: Database, tmp_path: Path
) -> None:
    """A status that empties reads 0, not its last count (ADIS-P4-016)."""
    decision = await make_decision(migrated_database, action="block")
    engine = build_engine(migrated_database, lab_settings(tmp_path), lab=FaultyLab())

    def gauge(status: str) -> float | None:
        return engine.metrics.registry.get_sample_value("adis_response_status", {"status": status})

    await engine.run_once()
    assert (gauge("pending_approval"), gauge("successful")) == (1, 0)
    response = await response_for(migrated_database, decision.decision_id)
    await operations(migrated_database).approve(response.id, actor="alice", reason=REASON)
    await engine.run_once()
    assert (gauge("pending_approval"), gauge("successful")) == (0, 1)


async def test_without_an_approval_nothing_runs(
    migrated_database: Database, tmp_path: Path
) -> None:
    decision = await make_decision(migrated_database, action="block")
    lab = FaultyLab()
    engine = build_engine(migrated_database, lab_settings(tmp_path), lab=lab)

    for _ in range(5):
        await engine.run_once()

    response = await response_for(migrated_database, decision.decision_id)
    assert response.status == "pending_approval"
    assert response.expires_at is not None
    assert await untouched(lab)


async def test_unauthorized_operators_cannot_approve(
    migrated_database: Database, tmp_path: Path
) -> None:
    decision = await make_decision(migrated_database, action="isolate")
    lab = FaultyLab()
    engine = build_engine(migrated_database, lab_settings(tmp_path), lab=lab)
    await engine.run_once()
    response = await response_for(migrated_database, decision.decision_id)
    ops = operations(migrated_database)

    with pytest.raises(AuthorizationError, match=r"viewer|role does not grant"):
        await ops.approve(response.id, actor="victor", reason=REASON)
    with pytest.raises(AuthorizationError, match="unknown operator"):
        await ops.approve(response.id, actor="mallory", reason=REASON)
    with pytest.raises(AuthorizationError, match="approve_isolation"):
        await ops.approve(response.id, actor="alice", reason=REASON)  # analysts cannot isolate
    for _ in range(3):
        await engine.run_once()

    response = await response_for(migrated_database, decision.decision_id)
    assert response.status == "pending_approval"
    assert await count(migrated_database, ResponseApprovalRecord) == 0
    assert await untouched(lab)
    assert (await audit_events(migrated_database, response.id)).count("authorization.denied") == 3

    await ops.approve(response.id, actor="olivia", reason=REASON)  # an admin may
    await engine.run_once()
    assert (await response_for(migrated_database, decision.decision_id)).status == "successful"


async def test_a_revoked_approver_no_longer_counts(
    migrated_database: Database, tmp_path: Path
) -> None:
    decision = await make_decision(migrated_database, action="block")
    lab = FaultyLab()
    await build_engine(migrated_database, lab_settings(tmp_path), lab=lab).run_once()
    response = await response_for(migrated_database, decision.decision_id)
    await operations(migrated_database).approve(response.id, actor="alice", reason=REASON)

    revoked = lab_settings(tmp_path, response_operators={"olivia": "admin"})
    await build_engine(migrated_database, revoked, lab=lab).run_once()

    response = await response_for(migrated_database, decision.decision_id)
    assert (response.status, response.status_reason) == ("cancelled", "safety_gate_denied")
    assert "authorized" in json_of(response.gate_report)["failed"]
    assert await untouched(lab)


async def test_self_approval_is_refused(migrated_database: Database, tmp_path: Path) -> None:
    decision = await make_decision(migrated_database, action="block")
    await build_engine(migrated_database, lab_settings(tmp_path), lab=FaultyLab()).run_once()
    response = await response_for(migrated_database, decision.decision_id)
    # Fabricated: only the engine requests responses today (operator requests arrive with
    # the API), and the database refuses to rewrite a response's requester (ADIS-P45-009),
    # so this setup lifts that guard for its one statement, inside the transaction.
    async with migrated_database.transaction() as session:
        await session.execute(
            text("ALTER TABLE adis.response_actions DISABLE TRIGGER guard_response_transition")
        )
        await session.execute(
            text("UPDATE adis.response_actions SET requested_by = 'alice' WHERE id = :id"),
            {"id": response.id},
        )
        await session.execute(
            text("ALTER TABLE adis.response_actions ENABLE TRIGGER guard_response_transition")
        )

    with pytest.raises(AuthorizationError, match="self-approval"):
        await operations(migrated_database).approve(response.id, actor="alice", reason=REASON)

    assert (await response_for(migrated_database, decision.decision_id)).status == (
        "pending_approval"
    )


async def test_two_concurrent_approvals_record_one(
    migrated_database: Database, tmp_path: Path
) -> None:
    decision = await make_decision(migrated_database, action="block")
    await build_engine(migrated_database, lab_settings(tmp_path), lab=FaultyLab()).run_once()
    response = await response_for(migrated_database, decision.decision_id)
    roles: dict[str, Role] = {**OPERATORS, "bob": "analyst"}

    outcomes = await asyncio.gather(
        operations(migrated_database, roles).approve(response.id, actor="alice", reason=REASON),
        operations(migrated_database, roles).approve(response.id, actor="bob", reason=REASON),
        operations(migrated_database, roles).reject(response.id, actor="olivia", reason=REASON),
        return_exceptions=True,
    )

    successes = [o for o in outcomes if not isinstance(o, BaseException)]
    assert len(successes) == 1
    assert all(isinstance(o, InvalidRequestError) for o in outcomes if isinstance(o, BaseException))
    assert await count(migrated_database, ResponseApprovalRecord) == 1


async def test_no_approval_after_cancellation_or_expiry(
    migrated_database: Database, tmp_path: Path
) -> None:
    first = await make_decision(migrated_database, action="block", seed=1)
    second = await make_decision(migrated_database, action="block", seed=2)
    lab = FaultyLab()
    engine = build_engine(migrated_database, lab_settings(tmp_path), lab=lab)
    await engine.run_once()
    ops = operations(migrated_database)
    cancelled = await response_for(migrated_database, first.decision_id)
    expired = await response_for(migrated_database, second.decision_id)

    await ops.cancel(cancelled.id, actor="alice", reason="Not needed, false alarm")
    with pytest.raises(InvalidRequestError, match="cancelled"):
        await ops.approve(cancelled.id, actor="alice", reason=REASON)

    await age_response(migrated_database, expired.id, seconds=7_200, column="expires_at")
    with pytest.raises(ApprovalExpiredError):
        await ops.approve(expired.id, actor="alice", reason=REASON)
    expired = await response_for(migrated_database, second.decision_id)
    assert (expired.status, expired.status_reason) == ("cancelled", "approval_expired")
    await engine.run_once()
    assert await untouched(lab)


async def test_operator_commands_record_the_database_time(
    migrated_database: Database, tmp_path: Path
) -> None:
    """Approval windows and timestamps never depend on the CLI host's clock (ADIS-P4-012)."""
    first = await make_decision(migrated_database, action="block", seed=1)
    second = await make_decision(migrated_database, action="block", seed=2)
    await build_engine(migrated_database, lab_settings(tmp_path), lab=FaultyLab()).run_once()
    ops = operations(migrated_database)
    approved = await response_for(migrated_database, first.decision_id)
    cancelled = await response_for(migrated_database, second.decision_id)

    await ops.approve(approved.id, actor="alice", reason=REASON)
    await ops.cancel(cancelled.id, actor="alice", reason="Not needed, false alarm")

    approved = await response_for(migrated_database, first.decision_id)
    cancelled = await response_for(migrated_database, second.decision_id)
    async with migrated_database.session() as session:
        approval = (
            await session.execute(
                select(ResponseApprovalRecord).where(
                    ResponseApprovalRecord.response_id == approved.id
                )
            )
        ).scalar_one()
    # One transaction, one database time.
    assert approved.approved_at == approval.created_at
    cancellation = (await audit_rows(migrated_database, cancelled.id))[-1]
    assert cancellation.event_type == "response.cancelled"
    assert cancelled.completed_at == cancellation.occurred_at


async def test_pending_approvals_expire_on_their_own(
    migrated_database: Database, tmp_path: Path
) -> None:
    decision = await make_decision(migrated_database, action="block")
    engine = build_engine(migrated_database, lab_settings(tmp_path), lab=FaultyLab())
    await engine.run_once()
    response = await response_for(migrated_database, decision.decision_id)

    await age_response(migrated_database, response.id, seconds=7_200, column="expires_at")
    summary = await engine.run_once()

    response = await response_for(migrated_database, decision.decision_id)
    assert summary.cancelled == 1
    assert (response.status, response.status_reason) == ("cancelled", "approval_expired")
    assert "approval.expired" in await audit_events(migrated_database, response.id)


async def test_an_approval_too_old_to_act_on_expires(
    migrated_database: Database, tmp_path: Path
) -> None:
    decision = await make_decision(migrated_database, action="block")
    lab = FaultyLab()
    await build_engine(migrated_database, lab_settings(tmp_path), lab=lab).run_once()
    response = await response_for(migrated_database, decision.decision_id)
    await operations(migrated_database).approve(response.id, actor="alice", reason=REASON)
    async with migrated_database.transaction() as session:
        await session.execute(text("ALTER TABLE adis.response_approvals DISABLE TRIGGER USER"))
        await session.execute(
            text(
                "UPDATE adis.response_approvals SET created_at = created_at - interval '2 hours' "
                "WHERE response_id = :id"
            ),
            {"id": response.id},
        )
        await session.execute(text("ALTER TABLE adis.response_approvals ENABLE TRIGGER USER"))

    await build_engine(migrated_database, lab_settings(tmp_path), lab=lab).run_once()

    response = await response_for(migrated_database, decision.decision_id)
    assert (response.status, response.status_reason) == ("cancelled", "approval_expired")
    assert await untouched(lab)


# ----------------------------------------------------------------- duplicates and races


async def test_concurrent_engines_apply_an_approved_action_once(
    migrated_database: Database, tmp_path: Path
) -> None:
    decision = await make_decision(migrated_database, action="isolate")
    lab = FaultyLab()
    settings = lab_settings(tmp_path)
    await build_engine(migrated_database, settings, lab=lab).run_once()
    response = await response_for(migrated_database, decision.decision_id)
    await operations(migrated_database).approve(response.id, actor="olivia", reason=REASON)

    engines = [build_engine(migrated_database, settings, lab=lab) for _ in range(6)]
    await asyncio.gather(*(engine.run_once() for engine in engines))
    await asyncio.gather(*(engine.run_once() for engine in engines))

    response = await response_for(migrated_database, decision.decision_id)
    assert response.status == "successful"
    assert lab.applies == [execution_id(response.id)]
    events = await audit_events(migrated_database, response.id)
    assert events.count("execution.started") == 1
    assert events.count("execution.succeeded") == 1


async def test_a_second_control_of_the_same_kind_is_a_conflict(
    migrated_database: Database, tmp_path: Path
) -> None:
    first = await make_decision(migrated_database, action="block", seed=1)
    second = await make_decision(migrated_database, action="block", seed=2)
    lab = FaultyLab()
    engine = build_engine(migrated_database, lab_settings(tmp_path), lab=lab)
    await engine.run_once()
    ops = operations(migrated_database)
    a = await response_for(migrated_database, first.decision_id)
    b = await response_for(migrated_database, second.decision_id)
    await ops.approve(a.id, actor="alice", reason=REASON)
    await engine.run_once()
    await ops.approve(b.id, actor="alice", reason=REASON)

    await engine.run_once()

    b = await response_for(migrated_database, second.decision_id)
    assert (b.status, b.status_reason) == ("cancelled", "conflicting_response")
    assert lab.applies == [execution_id(a.id)]


class LaggingLab(FaultyLab):
    """Answers ``describe`` with the state it read, a moment later (network latency)."""

    async def describe(self, target_id: str) -> TargetState:
        state = await super().describe(target_id)
        await asyncio.sleep(0.3)
        return state


async def test_concurrent_workers_never_place_two_controls_of_one_kind(
    migrated_database: Database, tmp_path: Path
) -> None:
    """Two approved blocks on one host, two workers at once: one runs, one conflicts.

    Without serialization each claim reads its preconditions before the other commits,
    and both pass (ADIS-P4-004).
    """
    first = await make_decision(migrated_database, action="block", seed=1)
    second = await make_decision(migrated_database, action="block", seed=2)
    lab = LaggingLab()
    settings = lab_settings(tmp_path)
    await build_engine(migrated_database, settings, lab=lab).run_once()
    for decision in (first, second):
        response = await response_for(migrated_database, decision.decision_id)
        await operations(migrated_database).approve(response.id, actor="alice", reason=REASON)

    engines = [build_engine(migrated_database, settings, lab=lab) for _ in range(2)]
    await asyncio.gather(*(engine.run_once() for engine in engines))

    outcomes = sorted(
        [
            (row.status, row.status_reason)
            for row in [
                await response_for(migrated_database, decision.decision_id)
                for decision in (first, second)
            ]
        ],
        key=str,
    )
    assert outcomes == [("cancelled", "conflicting_response"), ("successful", None)]
    assert len(lab.applies) == 1
    assert len((await lab.describe(LAB_HOST)).controls) == 1


async def test_a_restarted_engine_replays_nothing(
    migrated_database: Database, tmp_path: Path
) -> None:
    decision = await make_decision(migrated_database, action="block")
    state = tmp_path / "lab-state.json"
    lab = FaultyLab(state_path=state)
    settings = lab_settings(tmp_path)
    await build_engine(migrated_database, settings, lab=lab).run_once()
    response = await response_for(migrated_database, decision.decision_id)
    await operations(migrated_database).approve(response.id, actor="alice", reason=REASON)
    await build_engine(migrated_database, settings, lab=lab).run_once()

    restarted = FaultyLab(state_path=state)  # a new process: state from the lab's own file
    for _ in range(3):
        await build_engine(migrated_database, settings, lab=restarted).run_once()

    assert restarted.applies == []
    assert (await restarted.describe(LAB_HOST)).summary()["inbound_blocked"] is True
    assert (await response_for(migrated_database, decision.decision_id)).status == "successful"
