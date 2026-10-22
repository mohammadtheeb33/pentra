"""Phase 4 end to end: final anomaly → immune engine → response engine → lab → rollback.

The real immune engine (Kafka intake) and the real response engine worker
(``ResponseService``) run in-process against the test containers. The lab is the
simulated controller, in a temporary file: nothing outside the test database, the test
broker and temporary directories changes. The outage tests stop and restart the
PostgreSQL and Kafka containers (``TEST_DATABASE_CONTAINER``, ``TEST_KAFKA_CONTAINER``).

Opt-in with ``TEST_E2E=1`` (plus ``TEST_DATABASE_URL`` and
``TEST_KAFKA_BOOTSTRAP_SERVERS``), like the rest of ``tests/e2e``.
"""

import asyncio
import os
from collections.abc import Awaitable, Callable
from pathlib import Path
from typing import Any
from uuid import UUID

import pytest
from pydantic import JsonValue
from sqlalchemy import func, select

from apps.immune_engine.service import ImmuneService
from apps.immune_engine.settings import ImmuneServiceSettings
from apps.response_engine.engine import ResponseEngine
from apps.response_engine.lab import ControlAction, LabControl
from apps.response_engine.service import ResponseService
from apps.response_engine.settings import ResponseEngineServiceSettings
from packages.config import KafkaSettings, load_settings
from packages.database import Database
from packages.database.models import (
    AnomalyResultRecord,
    ExecutionEligibilityRecord,
    PolicyDecisionRecord,
    ResponseActionRecord,
)
from packages.database.repositories import AuditRepository, ResponseRepository
from packages.execution.identity import execution_id
from packages.execution.operations import OperatorPolicy, ResponseOperations
from packages.execution.safety import MutationPermit
from packages.fusion.contracts import FusionResult
from packages.kafka import KafkaProducer, Topic
from tests.e2e.phase1.infrastructure import Container
from tests.integration.kafka.helpers import commit_group_offsets, end_offsets
from tests.integration.response_engine.support import (
    LAB_HOST,
    OPERATORS,
    TRACE,
    FaultyLab,
    approve_calibration,
    make_decision,
    stored_anomaly,
)
from tests.services import require_variable

pytestmark = pytest.mark.e2e
WAIT_SECONDS = 120.0
HEALTHY_WITHIN_SECONDS = 120.0
REASON = "End-to-end lab verification"
# A score of 0.5 lands in the block band, nothing escalates it to isolation.
BLOCK_POLICY = {
    # These score bands select the scenario: the v1 rule policy reads them.
    "RESPONSE_POLICY_ALGORITHM": "baseline-rules-v1",
    "RESPONSE_POLICY_MONITOR_SCORE": "0.01",
    "RESPONSE_POLICY_ALERT_SCORE": "0.02",
    "RESPONSE_POLICY_RATE_LIMIT_SCORE": "0.03",
    "RESPONSE_POLICY_BLOCK_SCORE": "0.04",
    "RESPONSE_POLICY_ISOLATE_SCORE": "0.95",
}


@pytest.fixture(autouse=True)
def opted_in() -> None:
    """Some of these tests stop shared containers: they run only when requested."""
    require_variable("TEST_E2E", "set TEST_E2E=1: it stops and restarts the test containers")


def response_settings(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, *, lab: bool, **extra: str
) -> ResponseEngineServiceSettings:
    """The worker's settings from the environment, as in production."""
    values = {
        "RESPONSE_ENGINE_HEALTH_PORT": "0",
        "RESPONSE_ENGINE_POLL_INTERVAL_SECONDS": "0.1",
        "RESPONSE_OPERATORS": '{"alice": "analyst", "olivia": "admin"}',
    }
    if lab:
        values |= {
            "DRY_RUN": "false",
            "RESPONSE_LAB_MODE": "true",
            "RESPONSE_LAB_TARGETS": LAB_HOST,
            "RESPONSE_LAB_STATE_PATH": str(tmp_path / "lab-state.json"),
            "RESPONSE_ENABLED_ACTIONS": "monitor,alert,rate_limit,deploy_honeypot,block,isolate",
        }
    for name, value in {**values, **extra}.items():
        monkeypatch.setenv(name, value)
    return load_settings(ResponseEngineServiceSettings)


def operations(database: Database) -> ResponseOperations:
    """Operator commands, as the CLI runs them."""
    return ResponseOperations(database, OperatorPolicy(roles=OPERATORS, config_version="e2e"))


async def response_of(database: Database, decision: UUID) -> ResponseActionRecord | None:
    """The response of a decision, if it exists yet."""
    async with database.session() as session:
        return (
            await session.execute(
                select(ResponseActionRecord).where(ResponseActionRecord.decision_id == decision)
            )
        ).scalar_one_or_none()


async def count(database: Database, model: type[Any]) -> int:
    """Rows of a table."""
    async with database.session() as session:
        return int((await session.execute(select(func.count()).select_from(model))).scalar_one())


async def audit_trail(database: Database, response: UUID) -> list[str]:
    """The audit event types of a response, in order."""
    async with database.session() as session:
        return [entry.event_type for entry in await AuditRepository(session).for_response(response)]


async def wait_for(
    condition: Callable[[], Awaitable[bool]],
    tasks: list[asyncio.Task[Any]],
    *,
    seconds: float = WAIT_SECONDS,
) -> None:
    """Wait until ``condition`` holds, failing fast if a worker stopped."""
    async with asyncio.timeout(seconds):
        while not await condition():
            for task in tasks:
                if task.done():
                    task.result()
                    pytest.fail("a worker stopped")
            await asyncio.sleep(0.2)


async def stop_all(stop: asyncio.Event, tasks: list[asyncio.Task[Any]]) -> None:
    """Stop the workers and require clean exits."""
    stop.set()
    await asyncio.wait_for(asyncio.gather(*tasks), timeout=WAIT_SECONDS)


def has_status(database: Database, decision: UUID, *statuses: str) -> Callable[[], Awaitable[bool]]:
    """A condition: the decision's response is in one of ``statuses``."""

    async def check() -> bool:
        try:
            row = await response_of(database, decision)
        except Exception:  # the database may be down during an outage test
            return False
        return row is not None and row.status in statuses

    return check


async def restart_later(container: Container, delay: float) -> None:
    """Start a stopped container again after ``delay`` seconds and wait until healthy."""
    await asyncio.sleep(delay)
    await container.start()
    await container.wait_healthy(HEALTHY_WITHIN_SECONDS)


# ------------------------------------------------------------------- the full lab path


async def test_phase4_end_to_end_from_a_final_anomaly_to_a_verified_rollback(
    migrated_database: Database,
    kafka_settings: KafkaSettings,
    producer: KafkaProducer,
    unique_group: str,
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    """The full lab path under one trace id.

    Final anomaly (delivered three times) → one decision → one response → approval → lab
    execution, verified → operator rollback, verified.
    """
    database = migrated_database
    anomaly_id, event_id = await stored_anomaly(
        database, host=LAB_HOST, at=await _now(database), score=0.5, trusted=True
    )
    await approve_calibration(database, anomaly_id)
    for name, value in {
        **BLOCK_POLICY,
        "IMMUNE_CONSUMER_GROUP": f"{unique_group}-immune",
        "IMMUNE_HEALTH_PORT": "0",
        "IMMUNE_POLL_TIMEOUT_MS": "100",
        "IMMUNE_THREAT_MIN_SCORE": "0.1",
        "IMMUNE_CALIBRATION_CACHE_SECONDS": "0",
    }.items():
        monkeypatch.setenv(name, value)
    immune_settings = load_settings(ImmuneServiceSettings)
    await commit_group_offsets(
        kafka_settings,
        immune_settings.immune_consumer_group,
        await end_offsets(kafka_settings, [Topic.ANOMALIES]),
    )
    responses_topic = await end_offsets(kafka_settings, [Topic.RESPONSES])
    async with database.session() as session:
        anomaly = await session.get(AnomalyResultRecord, anomaly_id)
    assert anomaly is not None
    envelope = FusionResult.model_validate(anomaly.payload).to_envelope(
        producer="adis-fusion", trace_id=TRACE
    )
    for _ in range(3):  # the same final anomaly delivered three times
        await producer.publish(Topic.ANOMALIES, envelope, key=LAB_HOST)

    lab = FaultyLab(state_path=tmp_path / "lab-state.json")
    settings = response_settings(monkeypatch, tmp_path, lab=True)
    stop = asyncio.Event()
    tasks = [
        asyncio.create_task(ImmuneService.from_settings(immune_settings, database).run(stop)),
        asyncio.create_task(ResponseService.from_settings(settings, database, lab=lab).run(stop)),
    ]
    try:

        async def decided() -> bool:
            return await count(database, PolicyDecisionRecord) >= 1

        await wait_for(decided, tasks)
        async with database.session() as session:
            decision = (await session.execute(select(PolicyDecisionRecord))).scalar_one()
        assert (decision.decision, decision.role) == ("block", "authoritative")
        await wait_for(has_status(database, decision.id, "pending_approval"), tasks)
        assert lab.applies == []  # nothing happens before a human approves

        response = await response_of(database, decision.id)
        assert response is not None
        await operations(database).approve(response.id, actor="alice", reason=REASON)
        await wait_for(has_status(database, decision.id, "successful"), tasks)
        assert (await lab.describe(LAB_HOST)).summary()["inbound_blocked"] is True

        await operations(database).request_rollback(response.id, actor="alice", reason=REASON)
        await wait_for(has_status(database, decision.id, "rolled_back"), tasks)
        await asyncio.sleep(1)  # any duplicate work would show by now
    finally:
        await stop_all(stop, tasks)

    # One decision, one verdict, one response, one lab control placed and removed.
    assert await count(database, PolicyDecisionRecord) == 1
    assert await count(database, ExecutionEligibilityRecord) == 1
    assert await count(database, ResponseActionRecord) == 1
    response = await response_of(database, decision.id)
    assert response is not None
    exec_id = execution_id(response.id)
    assert (lab.applies, lab.removes) == ([exec_id], [exec_id])
    assert (await lab.describe(LAB_HOST)).controls == ()
    assert (response.dry_run, response.approved_by) == (False, "alice")
    # The trail answers who, what, which decision and threat, and under which trace.
    assert await audit_trail(database, response.id) == [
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
    async with database.session() as session:
        trail = await AuditRepository(session).for_response(response.id)
        lineage = await ResponseRepository(session).lineage(response.id)
    assert {entry.trace_id for entry in trail} == {TRACE}
    assert {entry.decision_id for entry in trail} == {decision.id}
    assert {entry.threat_id for entry in trail} == {decision.threat_id}
    assert lineage is not None
    assert lineage["security_event_id"] == str(event_id)
    assert lineage["anomaly_result_id"] == str(anomaly_id)
    assert {decision.trace_id, response.trace_id, lineage["trace_id"]} == {TRACE}
    # Responses are not published to Kafka in Phase 4 (OD-35).
    assert await end_offsets(kafka_settings, [Topic.RESPONSES]) == responses_topic


# ------------------------------------------------------------------ failure injection


class BlockingLab(FaultyLab):
    """A lab whose first ``apply`` hangs until the worker is killed."""

    def __init__(self, *, state_path: Path) -> None:
        super().__init__(state_path=state_path)
        self.entered = asyncio.Event()
        self.hang = True

    async def apply(
        self,
        permit: MutationPermit,
        *,
        action: ControlAction,
        target_id: str,
        execution_id: str,
        parameters: dict[str, JsonValue],
    ) -> LabControl:
        if self.hang:
            self.applies.append(execution_id)
            self.entered.set()
            await asyncio.Event().wait()  # never returns: the worker dies here
        return await super().apply(
            permit,
            action=action,
            target_id=target_id,
            execution_id=execution_id,
            parameters=parameters,
        )


async def approved_block(database: Database, settings: ResponseEngineServiceSettings) -> UUID:
    """A block decision admitted by one cycle (it waits for a human) and approved."""
    decision = await make_decision(database, action="block")
    await ResponseService.from_settings(settings, database, lab=FaultyLab()).engine.run_once()
    response = await response_of(database, decision.decision_id)
    assert response is not None
    assert response.status == "pending_approval"
    await operations(database).approve(response.id, actor="alice", reason=REASON)
    return decision.decision_id


async def test_a_database_outage_after_the_lab_mutation_never_applies_twice(
    migrated_database: Database,
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    """Crash point 2 with a real outage.

    PostgreSQL stops between the lab mutation and the status update. The worker backs
    off and recovers; reconciliation finds the control by its execution id: verified,
    recorded once, never applied again.
    """
    postgres = Container(os.environ.get("TEST_DATABASE_CONTAINER", "adis-postgres-test-1"))
    settings = response_settings(
        monkeypatch,
        tmp_path,
        lab=True,
        RESPONSE_ADAPTER_TIMEOUT_SECONDS="1",
        RESPONSE_EXECUTION_TIMEOUT_SECONDS="4",
        RESPONSE_ENGINE_MAX_TRANSIENT_ATTEMPTS="60",
    )
    decision = await approved_block(migrated_database, settings)
    lab = FaultyLab(state_path=tmp_path / "lab-state.json")
    restores: list[asyncio.Task[None]] = []
    original = ResponseEngine._verify_execution

    async def outage_after_mutation(
        self: ResponseEngine,
        claim: Any,  # noqa: ANN401
        applied: dict[str, JsonValue],
        summary: Any,  # noqa: ANN401
    ) -> None:
        if not restores:  # the control is in the lab; the database goes away now
            await postgres.stop()
            restores.append(asyncio.create_task(restart_later(postgres, 3)))
        await original(self, claim, applied, summary)

    monkeypatch.setattr(ResponseEngine, "_verify_execution", outage_after_mutation)
    service = ResponseService.from_settings(settings, migrated_database, lab=lab)
    stop = asyncio.Event()
    tasks = [asyncio.create_task(service.run(stop))]
    try:
        await wait_for(has_status(migrated_database, decision, "successful"), tasks)
    finally:
        await stop_all(stop, tasks)
        for task in restores:
            await task
        if await postgres.health() != "healthy":
            await postgres.start()
            await postgres.wait_healthy(HEALTHY_WITHIN_SECONDS)

    response = await response_of(migrated_database, decision)
    assert response is not None
    assert restores, "the outage was never injected"
    assert lab.applies == [execution_id(response.id)]  # applied once, before the outage
    assert len((await lab.describe(LAB_HOST)).controls) == 1
    assert response.execution_result is not None
    assert response.execution_result["reconciled"] is True
    retries = service.engine.metrics.registry.get_sample_value(
        "adis_response_transient_failures_total", {"dependency": "database"}
    )
    assert (retries or 0) >= 1
    trail = await audit_trail(migrated_database, response.id)
    assert (trail.count("execution.started"), trail.count("execution.succeeded")) == (1, 1)


async def test_a_worker_killed_mid_execution_never_applies_twice(
    migrated_database: Database,
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    """A worker killed inside the lab call never makes the control apply twice.

    Its claim is committed and nothing was applied; a new worker reconciles and applies
    the control exactly once.
    """
    settings = response_settings(
        monkeypatch,
        tmp_path,
        lab=True,
        RESPONSE_ADAPTER_TIMEOUT_SECONDS="1",
        RESPONSE_EXECUTION_TIMEOUT_SECONDS="4",
    )
    decision = await approved_block(migrated_database, settings)
    lab = BlockingLab(state_path=tmp_path / "lab-state.json")
    stop = asyncio.Event()
    first = asyncio.create_task(
        ResponseService.from_settings(settings, migrated_database, lab=lab).run(stop)
    )
    async with asyncio.timeout(WAIT_SECONDS):
        await lab.entered.wait()
    first.cancel()  # killed mid-execution
    with pytest.raises(asyncio.CancelledError):
        await first
    response = await response_of(migrated_database, decision)
    assert response is not None
    assert response.status == "executing"
    assert response.rollback_metadata is not None  # the pre-state was captured first
    assert (await lab.describe(LAB_HOST)).controls == ()

    lab.hang = False  # the restarted worker's lab answers
    tasks = [
        asyncio.create_task(
            ResponseService.from_settings(settings, migrated_database, lab=lab).run(stop)
        )
    ]
    try:
        await wait_for(has_status(migrated_database, decision, "successful"), tasks)
    finally:
        await stop_all(stop, tasks)

    exec_id = execution_id(response.id)
    assert lab.applies == [exec_id, exec_id]  # the killed call, then the reconciled one
    assert [control.execution_id for control in (await lab.describe(LAB_HOST)).controls] == [
        exec_id
    ]
    final = await response_of(migrated_database, decision)
    assert final is not None
    assert final.execution_result is not None
    assert final.execution_result["apply_attempts"] == 2


async def test_the_response_engine_needs_no_kafka(
    migrated_database: Database,
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    """Intake reads PostgreSQL (OD-33): with the broker down, responses still complete."""
    kafka = Container(os.environ.get("TEST_KAFKA_CONTAINER", "adis-kafka-1"))
    decision = await make_decision(migrated_database, action="alert")
    settings = response_settings(monkeypatch, tmp_path, lab=False)
    await kafka.stop()
    try:
        stop = asyncio.Event()
        service = ResponseService.from_settings(settings, migrated_database)
        tasks = [asyncio.create_task(service.run(stop))]
        try:
            await wait_for(has_status(migrated_database, decision.decision_id, "successful"), tasks)
        finally:
            await stop_all(stop, tasks)
    finally:
        await kafka.start()
        await kafka.wait_healthy(HEALTHY_WITHIN_SECONDS)

    response = await response_of(migrated_database, decision.decision_id)
    assert response is not None
    assert (response.dry_run, response.status_reason) == (True, None)
    assert "execution.succeeded" in await audit_trail(migrated_database, response.id)


async def _now(database: Database) -> Any:  # noqa: ANN401
    async with database.session() as session:
        return (await session.execute(select(func.now()))).scalar_one()
