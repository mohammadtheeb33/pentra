"""Step 4.2 on real PostgreSQL: the safe actions and their verified, idempotent effects."""

from datetime import timedelta
from typing import Any

import pytest
from sqlalchemy import select
from sqlalchemy.exc import OperationalError

from apps.response_engine.effects import CreateAlert
from apps.response_engine.notifications import DeliveryReceipt, OutgoingNotification
from packages.database import Database
from packages.database.models import (
    AlertRecord,
    DefensiveEventRecord,
    MonitoringRequestRecord,
    OperatorNotificationRecord,
    ResponseActionRecord,
)
from packages.database.repositories import ResponseRepository
from packages.execution.contracts import VerificationResult
from packages.execution.errors import PermanentActionError
from packages.execution.operations import OperatorPolicy, ResponseOperations
from packages.security.authorization import AuthorizationError
from tests.integration.response_engine.support import (
    LAB_HOST,
    OPERATORS,
    TRACE,
    RecordingNotifier,
    audit_events,
    audit_rows,
    build_engine,
    count,
    engine_settings,
    json_of,
    make_decision,
    response_for,
)

pytestmark = pytest.mark.integration


async def _one(database: Database, model: type[Any]) -> Any:  # noqa: ANN401
    async with database.session() as session:
        rows: list[Any] = list((await session.execute(select(model))).scalars())
    assert len(rows) == 1, f"{model.__tablename__}: {len(rows)} rows"
    return rows[0]


async def test_monitor_logs_a_defensive_event_and_raises_monitoring(
    migrated_database: Database,
) -> None:
    decision = await make_decision(migrated_database, action="monitor")
    engine = build_engine(
        migrated_database, engine_settings(response_monitoring_duration_seconds=600)
    )

    await engine.run_once()

    response = await response_for(migrated_database, decision.decision_id)
    event = await _one(migrated_database, DefensiveEventRecord)
    request = await _one(migrated_database, MonitoringRequestRecord)
    assert response.status == "successful"
    assert (event.response_id, event.decision_id, event.threat_id) == (
        response.id,
        decision.decision_id,
        decision.threat_id,
    )
    assert (event.host_id, event.action_type, event.severity, event.trace_id) == (
        LAB_HOST,
        "monitor",
        "low",
        TRACE,
    )
    assert event.reason_codes == ["SCORE_IN_ALERT_BAND"]
    assert event.context["dry_run"] is True
    assert event.context["anomaly_result_id"] == str(decision.anomaly_result_id)
    assert (request.host_id, request.level, request.status) == (LAB_HOST, "enhanced", "active")
    assert request.expires_at - request.starts_at == timedelta(seconds=600)
    effects = [effect["effect"] for effect in json_of(response.execution_result)["effects"]]
    assert effects == ["log_event", "increase_monitoring"]
    assert {v["outcome"] for v in json_of(response.verification_result)["effects"]} == {"verified"}
    # Monitoring raises no alert and notifies nobody.
    assert await count(migrated_database, AlertRecord) == 0
    assert await count(migrated_database, OperatorNotificationRecord) == 0


async def test_alert_creates_an_alert_and_notifies_the_operator(
    migrated_database: Database,
) -> None:
    decision = await make_decision(migrated_database, action="alert")
    notifier = RecordingNotifier()

    await build_engine(migrated_database, notifier=notifier).run_once()

    response = await response_for(migrated_database, decision.decision_id)
    alert = await _one(migrated_database, AlertRecord)
    notification = await _one(migrated_database, OperatorNotificationRecord)
    assert response.status == "successful"
    assert (alert.response_id, alert.threat_id, alert.status, alert.severity) == (
        response.id,
        decision.threat_id,
        "open",
        "medium",
    )
    assert alert.reason_codes == ["SCORE_IN_ALERT_BAND"]
    assert LAB_HOST in alert.title
    assert (notification.alert_id, notification.kind, notification.status) == (
        alert.id,
        "alert",
        "delivered",
    )
    assert notification.external_reference == "ref-1"
    assert [n.response_id for n in notifier.delivered] == [response.id]
    assert notifier.delivered[0].trace_id == TRACE


@pytest.mark.parametrize("cycles", [1, 2, 10])
async def test_every_safe_effect_happens_once(migrated_database: Database, cycles: int) -> None:
    await make_decision(migrated_database, action="alert", seed=1)
    await make_decision(migrated_database, action="monitor", seed=2)
    notifier = RecordingNotifier()
    engine = build_engine(migrated_database, notifier=notifier)

    for _ in range(cycles):
        await engine.run_once()

    assert await count(migrated_database, ResponseActionRecord) == 2
    assert await count(migrated_database, DefensiveEventRecord) == 2
    assert await count(migrated_database, AlertRecord) == 1
    assert await count(migrated_database, OperatorNotificationRecord) == 1
    assert await count(migrated_database, MonitoringRequestRecord) == 1
    assert len(notifier.delivered) == 1


async def test_an_external_provider_is_simulated_in_dry_run(migrated_database: Database) -> None:
    await make_decision(migrated_database, action="alert")
    notifier = RecordingNotifier(external=True)

    await build_engine(migrated_database, notifier=notifier).run_once()

    notification = await _one(migrated_database, OperatorNotificationRecord)
    assert notification.status == "simulated"
    assert notifier.delivered == []


async def test_an_external_provider_delivers_outside_dry_run(migrated_database: Database) -> None:
    await make_decision(migrated_database, action="alert")
    notifier = RecordingNotifier(external=True)

    await build_engine(
        migrated_database, engine_settings(dry_run=False), notifier=notifier
    ).run_once()

    notification = await _one(migrated_database, OperatorNotificationRecord)
    assert notification.status == "delivered"
    assert len(notifier.delivered) == 1


async def test_a_transient_provider_failure_is_retried_without_duplicates(
    migrated_database: Database,
) -> None:
    decision = await make_decision(migrated_database, action="alert")
    notifier = RecordingNotifier(failures=1)
    engine = build_engine(migrated_database, notifier=notifier)

    first = await engine.run_once()
    response = await response_for(migrated_database, decision.decision_id)
    assert first.transient == 1
    assert (response.status, response.attempts) == ("recommended", 1)
    assert response.last_error == {"category": "transient", "type": "TransientInfrastructureError"}
    # The failed attempt left nothing behind: its transaction rolled back.
    assert await count(migrated_database, AlertRecord) == 0
    assert await count(migrated_database, DefensiveEventRecord) == 0

    await engine.run_once()

    response = await response_for(migrated_database, decision.decision_id)
    assert response.status == "successful"
    assert await count(migrated_database, AlertRecord) == 1
    assert len(notifier.delivered) == 1


async def test_a_provider_that_never_recovers_fails_the_response(
    migrated_database: Database,
) -> None:
    decision = await make_decision(migrated_database, action="alert")
    engine = build_engine(
        migrated_database,
        engine_settings(response_max_attempts=2),
        notifier=RecordingNotifier(failures=99),
    )

    await engine.run_once()
    await engine.run_once()

    response = await response_for(migrated_database, decision.decision_id)
    assert (response.status, response.status_reason) == ("failed", "attempts_exhausted")
    assert await count(migrated_database, AlertRecord) == 0
    assert "execution.failed" in await audit_events(migrated_database, response.id)


class RefusingNotifier(RecordingNotifier):
    """Refuses its first notification for good (not transient), then delivers."""

    def __init__(self) -> None:
        super().__init__()
        self.refused = 0

    async def deliver(self, notification: OutgoingNotification) -> DeliveryReceipt:
        if not self.refused:
            self.refused += 1
            raise PermanentActionError("injected: the provider refused this message")
        return await super().deliver(notification)


async def test_a_permanent_provider_refusal_fails_that_response_only(
    migrated_database: Database,
) -> None:
    """One response failing for good never stops the worker (ADIS-P4-010)."""
    decisions = [
        await make_decision(migrated_database, action="alert", seed=seed) for seed in (1, 2)
    ]
    notifier = RefusingNotifier()

    summary = await build_engine(migrated_database, notifier=notifier).run_once()

    # Whichever response came first was refused; the other one still completed.
    responses = sorted(
        [await response_for(migrated_database, d.decision_id) for d in decisions],
        key=lambda row: row.status,
    )
    failed, other = responses
    assert (failed.status, failed.status_reason) == ("failed", "execution_failed")
    assert failed.last_error == {"category": "permanent", "type": "PermanentActionError"}
    rows = await audit_rows(migrated_database, failed.id)
    assert rows[-1].event_type == "execution.failed"
    assert rows[-1].event_metadata == {"status_reason": "execution_failed", "category": "permanent"}
    assert other.status == "successful"
    assert (summary.failed, summary.succeeded) == (1, 1)
    assert len(notifier.delivered) == 1


async def test_a_persistence_failure_leaves_nothing_half_done(
    migrated_database: Database, monkeypatch: pytest.MonkeyPatch
) -> None:
    decision = await make_decision(migrated_database, action="alert")
    engine = build_engine(migrated_database)
    original = ResponseRepository.create_alert

    async def broken(self: ResponseRepository, values: Any) -> bool:  # noqa: ANN401
        raise OperationalError("INSERT alerts", {}, ConnectionError("database went away"))

    monkeypatch.setattr(ResponseRepository, "create_alert", broken)
    with pytest.raises(OperationalError):
        await engine.run_once()
    response = await response_for(migrated_database, decision.decision_id)
    assert response.status == "recommended"
    assert await count(migrated_database, DefensiveEventRecord) == 0

    monkeypatch.setattr(ResponseRepository, "create_alert", original)
    await engine.run_once()
    response = await response_for(migrated_database, decision.decision_id)
    assert response.status == "successful"
    assert await count(migrated_database, AlertRecord) == 1
    assert await count(migrated_database, DefensiveEventRecord) == 1


async def test_a_failed_verification_is_never_reported_as_success(
    migrated_database: Database, monkeypatch: pytest.MonkeyPatch
) -> None:
    decision = await make_decision(migrated_database, action="alert")

    async def not_seen(self: CreateAlert, ctx: Any, repo: Any) -> VerificationResult:  # noqa: ANN401
        return VerificationResult(
            effect="create_alert", outcome="not_verified", reason="injected: not observed"
        )

    monkeypatch.setattr(CreateAlert, "verify", not_seen)
    await build_engine(migrated_database).run_once()

    response = await response_for(migrated_database, decision.decision_id)
    assert (response.status, response.status_reason) == ("failed", "verification_failed")
    events = await audit_events(migrated_database, response.id)
    assert "verification.failed" in events
    assert "execution.succeeded" not in events


async def test_a_disabled_safe_action_does_nothing(migrated_database: Database) -> None:
    decision = await make_decision(migrated_database, action="alert")

    await build_engine(
        migrated_database,
        engine_settings(response_enabled_actions="monitor", response_automatic_actions="monitor"),
    ).run_once()

    response = await response_for(migrated_database, decision.decision_id)
    assert (response.status, response.status_reason, response.approval_mode) == (
        "cancelled",
        "action_disabled",
        "disabled",
    )
    assert await count(migrated_database, AlertRecord) == 0
    assert await audit_events(migrated_database, response.id) == [
        "response.requested",
        "response.validated",
        "safety_gate.denied",
        "response.cancelled",
    ]


async def test_an_operator_without_the_permission_cannot_act_on_a_response(
    migrated_database: Database,
) -> None:
    decision = await make_decision(migrated_database, action="alert")
    await build_engine(migrated_database).run_once()
    response = await response_for(migrated_database, decision.decision_id)
    alert = await _one(migrated_database, AlertRecord)
    operations = ResponseOperations(
        migrated_database, OperatorPolicy(roles=OPERATORS, config_version="test")
    )

    with pytest.raises(AuthorizationError, match="victor may not alerts:acknowledge"):
        await operations.acknowledge_alert(alert.id, actor="victor")
    with pytest.raises(AuthorizationError, match="unknown operator"):
        await operations.acknowledge_alert(alert.id, actor="mallory")
    acknowledged = await operations.acknowledge_alert(alert.id, actor="alice")

    assert acknowledged.status == "acknowledged"
    rows = await audit_rows(migrated_database, response.id)
    denied = [row for row in rows if row.event_type == "authorization.denied"]
    assert [row.actor_id for row in denied] == ["victor", "mallory"]
    assert rows[-1].event_type == "alert.acknowledged"
    assert rows[-1].actor_id == "alice"


async def test_the_lineage_reaches_back_to_the_security_event(migrated_database: Database) -> None:
    decision = await make_decision(migrated_database, action="alert")
    await build_engine(migrated_database).run_once()
    response = await response_for(migrated_database, decision.decision_id)

    async with migrated_database.session() as session:
        lineage = await ResponseRepository(session).lineage(response.id)

    assert lineage is not None
    assert lineage["anomaly_result_id"] == str(decision.anomaly_result_id)
    assert lineage["decision_id"] == str(decision.decision_id)
    assert lineage["threat_id"] == str(decision.threat_id)
    assert lineage["trace_id"] == TRACE
    assert {row.trace_id for row in await audit_rows(migrated_database, response.id)} == {TRACE}
