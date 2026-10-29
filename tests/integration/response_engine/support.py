"""Decisions, engines, lab controllers and notifiers for response engine tests.

Two ways to get an authoritative decision:

- :func:`phase3_decision` runs the real immune processor on a stored final anomaly, so the
  decision and its eligibility verdict are exactly what Phase 3 records (the contract);
- :func:`make_decision` writes a decision and its verdict directly, for precise control
  over the action, eligibility, threat and age in gate tests.

Every lab used here is the simulated controller (in memory, or in a temporary file):
nothing outside the test database changes.
"""

import hashlib
import random
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, Literal
from uuid import UUID, uuid4

from pydantic import JsonValue
from sqlalchemy import func, select, text

from apps.response_engine.engine import EngineConfig, ResponseEngine
from apps.response_engine.lab import (
    ControlAction,
    LabControl,
    LabUnavailableError,
    SimulatedLabController,
    TargetState,
)
from apps.response_engine.notifications import DeliveryReceipt, OutgoingNotification
from apps.response_engine.settings import ResponseEngineServiceSettings
from packages.calibration import (
    RESPONSE_TIERS,
    CalibrationResult,
    CalibrationTargets,
    TierCalibration,
)
from packages.config import Environment
from packages.database import Database
from packages.database.models import (
    AnomalyResultRecord,
    AuditLogRecord,
    ResponseActionRecord,
    WorkspaceMemberRecord,
    WorkspaceRecord,
)
from packages.database.repositories import (
    AuditRepository,
    CalibrationRepository,
    FeatureVectorRepository,
    ImmuneRepository,
    SecurityEventRepository,
    ThreatRepository,
    decision_id,
)
from packages.database.repositories.anomaly_results import AnomalyResultRepository
from packages.events.canonical import parse_canonical_event
from packages.execution.errors import PartialEffectError, TransientInfrastructureError
from packages.execution.safety import MutationPermit
from packages.fusion.contracts import contribution
from packages.fusion.engine import fuse
from packages.response import ResponsePolicy
from packages.security import Role
from packages.threats import ThreatCreate, ThreatSeverity, ThreatStatus
from tests.integration.database.cluster_support import feature_vector
from tests.integration.immune_engine.support import final, processor
from tests.unit.clustering.samples import brute_force
from tests.unit.events.canonical.samples import authentication
from tests.unit.fusion.helpers import policy as fusion_policy
from tests.unit.fusion.helpers import results, version

TRACE = "0af7651916cd43dd8448eb211c80319c"
LAB_HOST = "lab-host-01"
OTHER_HOST = "corp-host-77"
OPERATORS: dict[str, Role] = {"alice": "analyst", "olivia": "admin", "victor": "viewer"}
Action = Literal["monitor", "alert", "rate_limit", "deploy_honeypot", "block", "isolate"]


@dataclass(frozen=True, slots=True)
class Decision:
    """An authoritative decision written for a test."""

    decision_id: UUID
    anomaly_result_id: UUID
    event_id: UUID
    threat_id: UUID | None
    host_id: str


async def lab_workspace(database: Database, *members: str) -> str:
    """The lab workspace (unattributed telemetry), with ``members`` as its analysts.

    Test data has no network, so it belongs to the lab only; operators see it there.
    """
    async with database.transaction() as session:
        lab = await session.scalar(select(WorkspaceRecord).where(WorkspaceRecord.kind == "lab"))
        if lab is None:
            lab = WorkspaceRecord(id=uuid4(), name="Lab", kind="lab", created_by="system:test")
            session.add(lab)
            await session.flush()
        for member in members:
            if await session.get(WorkspaceMemberRecord, (lab.id, member)) is None:
                session.add(
                    WorkspaceMemberRecord(
                        workspace_id=lab.id, user_id=member, role="analyst", added_by="system:test"
                    )
                )
        return str(lab.id)


async def database_now(database: Database) -> datetime:
    """The database's clock."""
    async with database.session() as session:
        now: datetime = (await session.execute(select(func.now()))).scalar_one()
    return now


async def stored_anomaly(
    database: Database,
    *,
    host: str,
    at: datetime,
    score: float,
    trusted: bool = False,
    warmup: bool = False,
    seed: int = 1,
) -> tuple[UUID, UUID]:
    """A stored event, vector and final fused result.

    ``trusted`` marks the event as submitted by a client bound to this host alone
    (``host_scope = exclusive``).
    """
    metadata: dict[str, JsonValue] = {}
    if trusted:
        metadata = {
            "adis_ingestion": {"host_scope": "exclusive", "ingest_client": f"agent-{uuid4()}"}
        }
    event = parse_canonical_event(
        authentication(
            host_id=host,
            timestamp=at.isoformat(),
            received_at=at.isoformat(),
            metadata=metadata,
        )
    )
    vector = feature_vector(event.event_id, host, at, brute_force(random.Random(seed)))
    async with database.transaction() as session:
        await SecurityEventRepository(session).store_events_batch([event])
        await FeatureVectorRepository(session).store_vectors([vector])
    signals = {
        name: contribution(name, result, vector, expected_version=version(result))
        for name, result in results(vector, (score, score, score), warmup=warmup).items()
    }
    fused = fuse(vector, signals, fusion_policy())
    async with database.transaction() as session:
        row = await AnomalyResultRepository(session).store(
            fused, producer="response-test", trace_id=TRACE
        )
    return row.id, event.event_id


async def approve_calibration(
    database: Database, anomaly_id: UUID, *, threshold: float = 0.0
) -> UUID:
    """An approved lab calibration matching the anomaly's fusion version and detectors."""
    async with database.session() as session:
        anomaly = await session.get(AnomalyResultRecord, anomaly_id)
    assert anomaly is not None
    tiers = {
        tier: TierCalibration(
            tier=tier,
            target_false_positive_rate=0.01,
            threshold=threshold,
            reason="calibrated",
            benign=1_000,
            false_positives=0,
            false_positive_rate=0.0,
            false_positive_rate_upper=0.003,
            malicious=100,
            true_positives=100,
            recall=1.0,
        )
        for tier in RESPONSE_TIERS
    }
    result = CalibrationResult(
        fusion_version=anomaly.fusion_version,
        model_versions=dict(anomaly.model_versions),
        environment="lab",
        label_sources=(("lab_scenario", "response-test"),),
        dataset_sha256=hashlib.sha256(str(uuid4()).encode()).hexdigest(),
        benign_count=1_000,
        malicious_count=100,
        targets=CalibrationTargets(),
        tiers=tiers,
    )
    async with database.transaction() as session:
        repo = CalibrationRepository(session)
        await repo.store(result, created_by="response-test")
        await repo.approve(
            result.id,
            actor="response-test",
            reason="Calibration fixture for response tests",
            now=datetime.now(UTC),
        )
    return result.id


def forcing_policy(action: Action) -> ResponsePolicy:
    """A rule policy whose bands make a score of 0.5 recommend ``action`` (no escalation)."""
    starts = {"monitor": 1, "alert": 2, "rate_limit": 3, "block": 4}[action]
    thresholds = [0.01 * index if index <= starts else 0.9 + 0.01 * index for index in range(1, 6)]
    return ResponsePolicy(
        monitor_score=thresholds[0],
        alert_score=thresholds[1],
        rate_limit_score=thresholds[2],
        block_score=thresholds[3],
        isolate_score=thresholds[4],
        repeat_alert_count=1_000_000,
    )


async def phase3_decision(
    database: Database,
    *,
    action: Action,
    host: str = LAB_HOST,
    trusted: bool = True,
    calibrated: bool = True,
    seed: int = 1,
) -> Decision:
    """The real immune processor's authoritative decision (and eligibility) on a fresh anomaly."""
    at = await database_now(database)
    anomaly_id, event_id = await stored_anomaly(
        database, host=host, at=at, score=0.5, trusted=trusted, seed=seed
    )
    if calibrated:
        await approve_calibration(database, anomaly_id)
    policy = forcing_policy(action)
    worker = processor(
        database,
        rule_policy=policy,
        immune_threat_min_score=0.1,
        immune_calibration_cache_seconds=0,
    )
    outcome = await worker.process(await final(database, anomaly_id, trace_id=TRACE))
    assert outcome.rule_decision == action
    return Decision(
        decision_id=decision_id(anomaly_id, "rule", policy.version),
        anomaly_result_id=anomaly_id,
        event_id=event_id,
        threat_id=outcome.threat_id,
        host_id=host,
    )


async def make_decision(
    database: Database,
    *,
    action: Action,
    host: str = LAB_HOST,
    eligible: bool | None = None,
    blockers: Sequence[str] | None = None,
    with_threat: bool = True,
    age: timedelta = timedelta(0),
    seed: int = 1,
    trace_id: str = TRACE,
    eligibility_record: bool = True,
) -> Decision:
    """An authoritative decision written directly, with the eligibility verdict asked for.

    ``eligible`` defaults to ``True`` for high-impact actions (with an approved calibration)
    and is always ``False`` for passive ones, as the CHECK constraint demands.
    """
    now = await database_now(database)
    at = now - age
    anomaly_id, event_id = await stored_anomaly(database, host=host, at=at, score=0.5, seed=seed)
    active = action in {"rate_limit", "deploy_honeypot", "block", "isolate"}
    verdict = active if eligible is None else eligible and active
    calibration_id = await approve_calibration(database, anomaly_id) if verdict else None
    threat_id: UUID | None = None
    async with database.transaction() as session:
        if with_threat:
            threat = await ThreatRepository(session).create(
                ThreatCreate(
                    first_event_id=event_id,
                    threat_type="anomaly",
                    severity=ThreatSeverity.HIGH,
                    anomaly_score=0.5,
                    confidence=1.0,
                )
            )
            threat_id = threat.id
        row = await ImmuneRepository(session).record_decision(
            {
                "anomaly_result_id": anomaly_id,
                "threat_id": threat_id,
                "host_id": host,
                "observed_at": at,
                "policy_type": "rule",
                "role": "authoritative",
                "policy_version": "v1:response-test",
                "model_version_id": None,
                "decision": action,
                "disruptive": action in {"block", "isolate", "deploy_honeypot"},
                "execution": "recommendation_only",
                "reason_codes": ["SCORE_IN_ALERT_BAND"],
                "constraint_violations": [],
                "state_version": "rule-state-v1",
                "state": {
                    "inputs": {
                        "anomaly_score": 0.5,
                        "confidence": 1.0,
                        "known_threat": False,
                        "asset_criticality": "medium",
                        "recent_alert_count": 0,
                    }
                },
                "trace_id": trace_id,
            }
        )
        if eligibility_record:
            reasons = (
                list(blockers)
                if blockers is not None
                else ([] if verdict or not active else ["DETECTION_NOT_CALIBRATED"])
            )
            await ImmuneRepository(session).record_eligibility(
                {
                    "decision_id": row.id,
                    "anomaly_result_id": anomaly_id,
                    "host_id": host,
                    "decision": action,
                    "eligible": verdict,
                    "blockers": reasons,
                    "calibration_id": calibration_id,
                    "assessment_version": "eligibility-v1",
                    "evidence": {"test": True},
                }
            )
    return Decision(row.id, anomaly_id, event_id, threat_id, host)


def json_of(value: dict[str, Any] | None) -> dict[str, Any]:
    """A JSON column that the test expects to be set."""
    assert value is not None
    return value


def engine_settings(**overrides: Any) -> ResponseEngineServiceSettings:  # noqa: ANN401
    """Central defaults with explicit test overrides (the database URL is unused)."""
    values: dict[str, Any] = {
        "app_env": Environment.TEST,
        "supabase_db_url": "postgresql://unused:unused@127.0.0.1:1/unused",
        "response_operators": OPERATORS,
        **overrides,
    }
    return ResponseEngineServiceSettings.model_validate(values)


def lab_settings(tmp_path: Path | None = None, **overrides: Any) -> ResponseEngineServiceSettings:  # noqa: ANN401
    """Every gate open for ``LAB_HOST``: real mode, lab mode, allowlisted, all actions enabled."""
    values: dict[str, Any] = {
        "dry_run": False,
        "response_lab_mode": True,
        "response_lab_targets": LAB_HOST,
        "response_lab_state_path": (tmp_path or Path("unused")) / "lab-state.json",
        "response_enabled_actions": "monitor,alert,rate_limit,deploy_honeypot,block,isolate",
        **overrides,
    }
    return engine_settings(**values)


@dataclass
class FaultyLab(SimulatedLabController):
    """The simulated lab with call counting and injected faults."""

    applies: list[str] = field(default_factory=list)
    removes: list[str] = field(default_factory=list)
    transient_applies: int = 0
    transient_removes: int = 0
    unavailable_describes: int = 0
    partial: bool = False
    lie: bool = False
    fail_remove: bool = False
    keep_after_remove: bool = False

    def __init__(
        self,
        targets: Sequence[str] = (LAB_HOST,),
        *,
        state_path: Path | None = None,
        clock: Callable[[], datetime] | None = None,
    ) -> None:
        if clock is None:
            super().__init__(targets, state_path=state_path)
        else:
            super().__init__(targets, state_path=state_path, clock=clock)
        self.applies = []
        self.removes = []
        self.transient_applies = 0
        self.transient_removes = 0
        self.unavailable_describes = 0
        self.partial = False
        self.lie = False
        self.fail_remove = False
        self.keep_after_remove = False

    async def describe(self, target_id: str) -> TargetState:
        if self.unavailable_describes:
            self.unavailable_describes -= 1
            raise LabUnavailableError("injected: lab unreachable")
        return await super().describe(target_id)

    async def apply(
        self,
        permit: MutationPermit,
        *,
        action: ControlAction,
        target_id: str,
        execution_id: str,
        parameters: dict[str, JsonValue],
    ) -> LabControl:
        self.applies.append(execution_id)
        if self.transient_applies:
            self.transient_applies -= 1
            raise TransientInfrastructureError("injected: lab unreachable")
        control = await super().apply(
            permit,
            action=action,
            target_id=target_id,
            execution_id=execution_id,
            parameters=parameters,
        )
        if self.partial:
            async with self._lock:
                self._controls[execution_id] = control.model_copy(update={"status": "partial"})
            raise PartialEffectError("injected: half applied")
        if self.lie:
            async with self._lock:
                self._controls.pop(execution_id, None)
        return control

    async def remove(
        self, permit: MutationPermit, *, action: ControlAction, target_id: str, execution_id: str
    ) -> bool:
        self.removes.append(execution_id)
        if self.transient_removes:
            self.transient_removes -= 1
            raise TransientInfrastructureError("injected: lab unreachable")
        if self.fail_remove:
            raise PartialEffectError("injected: remove failed")
        if self.keep_after_remove:
            return True  # claims success but leaves the control in place
        return await super().remove(
            permit, action=action, target_id=target_id, execution_id=execution_id
        )


class RecordingNotifier:
    """A notification provider that records deliveries and can fail transiently."""

    def __init__(self, *, external: bool = False, failures: int = 0) -> None:
        self._external = external
        self.failures = failures
        self.delivered: list[OutgoingNotification] = []

    @property
    def name(self) -> str:
        return "test"

    @property
    def external(self) -> bool:
        return self._external

    async def deliver(self, notification: OutgoingNotification) -> DeliveryReceipt:
        if self.failures:
            self.failures -= 1
            raise TransientInfrastructureError("injected: provider down")
        self.delivered.append(notification)
        return DeliveryReceipt(delivered=True, external_reference=f"ref-{len(self.delivered)}")


def build_engine(
    database: Database,
    settings: ResponseEngineServiceSettings | None = None,
    *,
    lab: SimulatedLabController | None = None,
    notifier: RecordingNotifier | None = None,
) -> ResponseEngine:
    """An engine over the real database, with a recording notifier."""
    resolved = settings or engine_settings()
    return ResponseEngine(
        database,
        EngineConfig.from_settings(resolved),
        lab=lab,
        notifier=notifier or RecordingNotifier(),
        adapter_timeout_seconds=resolved.response_adapter_timeout_seconds,
    )


async def response_for(database: Database, decision: UUID) -> ResponseActionRecord:
    """The response of a decision (there must be exactly one)."""
    async with database.session() as session:
        rows = list(
            (
                await session.execute(
                    select(ResponseActionRecord).where(ResponseActionRecord.decision_id == decision)
                )
            ).scalars()
        )
    assert len(rows) == 1, f"expected one response, found {len(rows)}"
    return rows[0]


async def audit_events(database: Database, response: UUID) -> list[str]:
    """The audit event types of a response, in order."""
    async with database.session() as session:
        return [entry.event_type for entry in await AuditRepository(session).for_response(response)]


async def audit_rows(database: Database, response: UUID) -> list[AuditLogRecord]:
    """The audit entries of a response, in order."""
    async with database.session() as session:
        return await AuditRepository(session).for_response(response)


async def count(database: Database, model: type[Any], *conditions: Any) -> int:  # noqa: ANN401
    """Rows of a table."""
    async with database.session() as session:
        statement = select(func.count()).select_from(model).where(*conditions)
        return int((await session.execute(statement)).scalar_one())


async def set_threat_status(database: Database, threat_id: UUID, status: ThreatStatus) -> None:
    """Move a threat (an analyst's action)."""
    async with database.transaction() as session:
        await ThreatRepository(session).update_status(threat_id, status)


async def age_response(database: Database, response: UUID, *, seconds: int, column: str) -> None:
    """Move a response's timestamp into the past (simulates elapsed time)."""
    async with database.transaction() as session:
        await session.execute(
            text(
                f"UPDATE adis.response_actions SET {column} = {column} "  # noqa: S608 - test columns
                "- make_interval(secs => :s) WHERE id = :id"
            ),
            {"s": seconds, "id": response},
        )


__all__ = [
    "LAB_HOST",
    "OPERATORS",
    "OTHER_HOST",
    "TRACE",
    "Decision",
    "FaultyLab",
    "RecordingNotifier",
    "age_response",
    "approve_calibration",
    "audit_events",
    "audit_rows",
    "build_engine",
    "count",
    "database_now",
    "engine_settings",
    "final",
    "forcing_policy",
    "json_of",
    "lab_settings",
    "make_decision",
    "phase3_decision",
    "response_for",
    "set_threat_status",
    "stored_anomaly",
]
