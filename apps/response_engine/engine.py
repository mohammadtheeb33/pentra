"""The response engine: authoritative decisions to controlled, verified, audited responses.

One :meth:`ResponseEngine.run_once` cycle, each step bounded by the batch size:

1. **Intake.** Authoritative actionable decisions without a response get one
   (``recommended``), validated against the Phase 3 contract; invalid ones are recorded as
   ``failed`` (``invalid_request``). Idempotent: one response per decision and generation.
2. **Admission.** A safe action (``monitor``, ``alert``) runs its effects in the same
   transaction and is verified (``successful``) unless disabled. A high-impact action
   runs its awareness effects (journal, alert, notification), then the safety gate
   decides: ``cancelled`` (denied, every failed gate recorded), ``pending_approval``
   (operators notified) or, for an automatic ``rate_limit``, ``approved``.
3. **Expiry.** Approvals not given within the TTL are ``cancelled`` (``approval_expired``).
4. **Execution.** An ``approved`` response is re-gated with fresh facts. Dry-run records a
   simulated result (``successful``, ``dry_run``). Otherwise the pre-state is captured and
   the claim committed (``executing``), the lab control applied with a gate-issued permit,
   and the observed state verified: ``successful``, or a compensating rollback.
5. **Rollbacks** requested by operators (``rollback_pending``) are performed through the
   same gate and verified (``rolled_back`` or ``rollback_failed``).
6. **Reconciliation.** Responses stuck in ``executing`` or ``rolling_back`` (a crash or an
   outage between the lab and the database) are compared with the lab by execution id:
   nothing is ever applied twice.

Every state change appends its audit entry in the same transaction. Database outages
propagate to the service, which backs off and retries; nothing is lost because every step
starts from what is committed.
"""

import logging
import time
from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any, Literal, Self, cast
from uuid import UUID

from pydantic import JsonValue, ValidationError
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from apps.response_engine.effects import (
    CreateAlert,
    IncreaseMonitoring,
    LabAction,
    LogEvent,
    NotifyOperator,
    SafeEffect,
)
from apps.response_engine.lab import LabController, UnknownLabTargetError
from apps.response_engine.metrics import ResponseMetrics
from apps.response_engine.notifications import NotificationProvider
from apps.response_engine.settings import (
    ResponseEngineServiceSettings,
    config_version,
    safety_configuration,
)
from packages.database import Database
from packages.database.models import ResponseActionRecord
from packages.database.repositories import (
    AuditRepository,
    PendingDecision,
    ResponseRepository,
)
from packages.execution.auditing import response_entry
from packages.execution.contracts import (
    ACTION_TYPES,
    RESPONSE_STATUSES,
    ActionParameters,
    ActionType,
    ApprovalMode,
    EffectName,
    EffectResult,
    ResponseContext,
    ResponseStatus,
    ResponseTarget,
    StatusReason,
    VerificationResult,
)
from packages.execution.errors import (
    IntegrityError,
    PartialEffectError,
    ResponseError,
    TransientInfrastructureError,
    classify,
)
from packages.execution.identity import FIRST_GENERATION, execution_id, idempotency_key, response_id
from packages.execution.plans import ActionSpec, parameters_for, resolve_action, severity_of
from packages.execution.safety import (
    GateFacts,
    GateReport,
    Precondition,
    evaluate,
    governing_approval_mode,
    issue_permit,
)
from packages.execution.states import ensure_transition
from packages.observability import log_context
from packages.response import PolicyInput
from packages.security.audit import AuditEntry, AuditEventType
from packages.security.authorization import (
    RESPONSE_ENGINE_ACTOR,
    Principal,
    Role,
    operator_principal,
    system_principal,
)

logger = logging.getLogger("adis.response_engine")

OPEN_THREAT_STATUSES = frozenset({"open", "investigating"})
_TRACE_LENGTH = 32


class SupersededError(Exception):
    """Another worker changed the response first (the compare-and-set did not apply)."""


@dataclass(frozen=True, slots=True)
class EngineConfig:
    """What the engine needs from the configuration, resolved once at start-up."""

    dry_run: bool
    lab_mode: bool
    lab_targets: frozenset[str]
    approval_modes: Mapping[ActionType, ApprovalMode]
    parameters: Mapping[ActionType, ActionParameters]
    roles: Mapping[str, Role]
    approval_ttl: timedelta
    max_decision_age: timedelta
    execution_timeout: timedelta
    max_attempts: int
    batch_size: int
    config_version: str

    @classmethod
    def from_settings(cls, settings: ResponseEngineServiceSettings) -> Self:
        """Resolve the engine configuration from the service settings."""
        return cls(
            dry_run=settings.dry_run,
            lab_mode=settings.response_lab_mode,
            lab_targets=settings.lab_targets(),
            approval_modes={action: settings.approval_mode_of(action) for action in ACTION_TYPES},
            parameters={
                action: parameters_for(
                    action,
                    rate_limit_per_minute=settings.response_rate_limit_per_minute,
                    block_duration_seconds=settings.response_block_duration_seconds,
                    honeypot_template=settings.response_honeypot_template,
                    monitoring_seconds=settings.response_monitoring_duration_seconds,
                )
                for action in ACTION_TYPES
            },
            roles=dict(settings.response_operators),
            approval_ttl=timedelta(seconds=settings.response_approval_ttl_seconds),
            max_decision_age=timedelta(seconds=settings.response_decision_max_age_seconds),
            execution_timeout=timedelta(seconds=settings.response_execution_timeout_seconds),
            max_attempts=settings.response_max_attempts,
            batch_size=settings.response_engine_batch_size,
            config_version=config_version(settings),
        )


@dataclass
class CycleSummary:
    """What one cycle did (for logs, metrics and tests)."""

    created: int = 0
    succeeded: int = 0
    simulated: int = 0
    awaiting_approval: int = 0
    cancelled: int = 0
    failed: int = 0
    executed: int = 0
    rolled_back: int = 0
    rollback_failed: int = 0
    reconciled: int = 0
    transient: int = 0
    statuses: dict[str, int] = field(default_factory=dict)

    @property
    def did_work(self) -> bool:
        """Whether anything changed."""
        return any(
            (
                self.created,
                self.succeeded,
                self.simulated,
                self.awaiting_approval,
                self.cancelled,
                self.failed,
                self.executed,
                self.rolled_back,
                self.rollback_failed,
                self.reconciled,
            )
        )


@dataclass(frozen=True, slots=True)
class _Claim:
    """A response this worker moved to ``executing`` or ``rolling_back`` (committed)."""

    response_id: UUID
    attempts: int
    ctx: ResponseContext
    execution_id: str
    pre_facet: list[str]
    principal: Principal
    report: GateReport | None


_GATE_REASONS: dict[str, StatusReason] = {
    "action_enabled": "action_disabled",
    "target_valid": "invalid_request",
    "eligibility": "not_eligible",
    "fresh_recommendation": "stale_recommendation",
    "lab_mode": "safety_gate_denied",
    "target_allowlisted": "safety_gate_denied",
    "authorized": "safety_gate_denied",
    "approval": "approval_required",
    "idempotency": "safety_gate_denied",
}


def denial_reason(report: GateReport) -> StatusReason:
    """The status reason of a denied response: its first failed gate, made specific."""
    if report.approval == "rejected":
        return "approval_rejected"
    if report.approval == "expired":
        return "approval_expired"
    for gate in report.failed:
        if gate == "preconditions" and report.preconditions:
            return cast(StatusReason, report.preconditions[0])
        if gate in _GATE_REASONS:
            return _GATE_REASONS[gate]
    return "safety_gate_denied"


def _note(spec: ActionSpec, report: GateReport, blockers: list[str]) -> str:
    """What the alert says will happen to a high-impact recommendation."""
    if report.outcome == "deny":
        hard = [gate for gate in report.failed if gate not in {"approval", "dry_run"}]
        why = ", ".join(hard) or f"approval {report.approval}"
        extra = f" (eligibility blockers: {', '.join(blockers)})" if blockers else ""
        return f"Automated {spec.action} will NOT run: denied by {why}{extra}."
    if report.outcome == "await_approval":
        return f"Automated {spec.action} awaits a human approval."
    mode = "in dry-run (simulated)" if report.outcome == "simulate" else "in the lab"
    return f"Automated {spec.action} is approved by configuration and will run {mode}."


async def _database_now(session: AsyncSession) -> datetime:
    """The database's clock: the one time source for every deadline."""
    now: datetime = (await session.execute(select(func.now()))).scalar_one()
    return now


class ResponseEngine:
    """Applies the cycle in the module documentation; owns no connection."""

    def __init__(
        self,
        database: Database,
        config: EngineConfig,
        *,
        lab: LabController | None,
        notifier: NotificationProvider,
        metrics: ResponseMetrics | None = None,
        adapter_timeout_seconds: float = 10.0,
    ) -> None:
        self._database = database
        self._config = config
        self._metrics = metrics or ResponseMetrics()
        self._lab = None if lab is None else LabAction(lab, timeout_seconds=adapter_timeout_seconds)
        safe: list[SafeEffect] = [
            LogEvent(),
            CreateAlert(),
            NotifyOperator(notifier),
            IncreaseMonitoring(),
        ]
        self._safe: dict[EffectName, SafeEffect] = {effect.name: effect for effect in safe}
        self._approval_notice = NotifyOperator(notifier, kind="approval_requested")
        self._system = system_principal(RESPONSE_ENGINE_ACTOR)
        self._metrics.dry_run.set(1 if config.dry_run else 0)
        self._metrics.lab_mode.set(1 if config.lab_mode else 0)

    @property
    def config(self) -> EngineConfig:
        """The engine's configuration."""
        return self._config

    @property
    def metrics(self) -> ResponseMetrics:
        """The engine's metrics."""
        return self._metrics

    async def run_once(self) -> CycleSummary:
        """One cycle (see the module documentation)."""
        summary = CycleSummary()
        started = time.perf_counter()
        await self._intake(summary)
        await self._admit(summary)
        await self._expire(summary)
        await self._execute(summary)
        await self._rollbacks(summary)
        await self._reconcile(summary)
        async with self._database.session() as session:
            summary.statuses = await ResponseRepository(session).count_by_status()
        # Every status, so one that empties reads 0 instead of its last count (ADIS-P4-016).
        for status in RESPONSE_STATUSES:
            self._metrics.in_status.labels(status).set(summary.statuses.get(status, 0))
        self._metrics.cycle_seconds.observe(time.perf_counter() - started)
        return summary

    # --- shared helpers ---------------------------------------------------------------

    def _mode(self, action: ActionType) -> ApprovalMode:
        return self._config.approval_modes[action]

    async def _context(
        self, repo: ResponseRepository, row: ResponseActionRecord
    ) -> ResponseContext:
        decision = await repo.decision(row.decision_id)
        if decision is None:  # pragma: no cover - the foreign key keeps it
            raise IntegrityError("the response's decision is missing")
        inputs = decision.state.get("inputs", {})
        spec = resolve_action(row.action_type)
        action = spec.action
        return ResponseContext(
            response_id=row.id,
            decision_id=row.decision_id,
            anomaly_result_id=row.anomaly_result_id,
            threat_id=row.threat_id,
            trace_id=row.trace_id,
            action_type=action,
            target=ResponseTarget(target_id=row.target_id),
            parameters=ActionParameters.model_validate(row.parameters),
            requested_by=row.requested_by,
            approved_by=row.approved_by,
            # The stricter of the recorded and the configured mode governs (ADIS-P4-002).
            approval_mode=governing_approval_mode(
                cast(ApprovalMode, row.approval_mode), self._mode(action), impact=spec.impact
            ),
            dry_run=row.dry_run or self._config.dry_run,
            lab_mode=self._config.lab_mode,
            policy_version=row.policy_version,
            config_version=row.config_version,
            reason_codes=tuple(decision.reason_codes)[:16],
            anomaly_score=float(inputs.get("anomaly_score", 0.0)),
            observed_at=row.observed_at,
            severity=severity_of(action),
        )

    async def _audit(
        self,
        session: AsyncSession,
        event: AuditEventType,
        row: ResponseActionRecord,
        *,
        principal: Principal | None = None,
        before: str | None = None,
        after: str | None = None,
        metadata: Mapping[str, Any] | None = None,
    ) -> None:
        await AuditRepository(session).append(
            response_entry(
                event,
                row,
                principal or self._system,
                config_version=self._config.config_version,
                before=before,
                after=after,
                metadata=metadata,
            )
        )

    async def _move(
        self,
        session: AsyncSession,
        row: ResponseActionRecord,
        current: ResponseStatus,
        target: ResponseStatus,
        *,
        attempts: int,
        values: Mapping[str, Any] | None = None,
    ) -> None:
        """Apply ``current → target`` with a compare-and-set, or raise ``SupersededError``."""
        ensure_transition(current, target)
        applied = await ResponseRepository(session).update_if(
            row.id, status=current, attempts=attempts, values={"status": target, **(values or {})}
        )
        if not applied:
            raise SupersededError(str(row.id))

    def _log(
        self, row: ResponseActionRecord, status: str, message: str, **extra: JsonValue
    ) -> None:
        with log_context(
            trace_id=row.trace_id,
            host_id=row.host_id,
            threat_id=None if row.threat_id is None else str(row.threat_id),
        ):
            logger.info(
                message,
                extra={
                    "action": f"response_{status}",
                    "response_id": str(row.id),
                    "decision_id": str(row.decision_id),
                    "response_action": row.action_type,
                    "status": status,
                    "dry_run": row.dry_run or self._config.dry_run,
                    "approval_mode": row.approval_mode,
                    **extra,
                },
            )

    # --- 1. intake --------------------------------------------------------------------

    async def _intake(self, summary: CycleSummary) -> None:
        created: list[str] = []
        async with self._database.transaction() as session:
            repo = ResponseRepository(session)
            audit = AuditRepository(session)
            now = await _database_now(session)
            for decision in await repo.pending_decisions(self._config.batch_size):
                values, problem = self._new_response(decision, now)
                if not await repo.create(values):
                    continue  # another worker created it first
                created.append(decision.decision)
                lineage = {
                    "actor_type": "system",
                    "actor_id": self._system.actor_id,
                    "resource_type": "response",
                    "resource_id": str(values["id"]),
                    "trace_id": decision.trace_id if self._trace_ok(decision.trace_id) else None,
                    "threat_id": decision.threat_id,
                    "decision_id": decision.decision_id,
                    "response_id": values["id"],
                    "host_id": decision.host_id[:255],
                    "config_version": self._config.config_version,
                }
                await audit.append(
                    AuditEntry(
                        event_type="response.requested",
                        after_state={"status": values["status"]},
                        metadata={
                            "action": decision.decision,
                            "approval_mode": values["approval_mode"],
                            "dry_run": values["dry_run"],
                            "lab_mode": values["lab_mode"],
                            "policy_version": decision.policy_version,
                            "eligible": decision.eligible,
                        },
                        **lineage,
                    )
                )
                await audit.append(
                    AuditEntry(
                        event_type="response.invalid" if problem else "response.validated",
                        metadata={"problem": problem} if problem else {"plan": values["plan"]},
                        **lineage,
                    )
                )
        for action in created:
            self._metrics.created.labels(action).inc()
        summary.created += len(created)

    @staticmethod
    def _trace_ok(trace_id: str) -> bool:
        return len(trace_id) == _TRACE_LENGTH and all(c in "0123456789abcdef" for c in trace_id)

    def _new_response(
        self, decision: PendingDecision, now: datetime
    ) -> tuple[dict[str, Any], str | None]:
        """The new response row, and the contract problem that makes it invalid, if any."""
        spec = resolve_action(decision.decision)  # the CHECK on decisions makes it known
        action = spec.action
        problem: str | None = None
        if (decision.policy_type, decision.role, decision.execution) != (
            "rule",
            "authoritative",
            "recommendation_only",
        ):
            problem = "not an authoritative recommendation"
        try:
            PolicyInput.model_validate(decision.state.get("inputs"))
        except ValidationError:
            problem = problem or "the decision's recorded inputs are invalid"
        try:
            target = ResponseTarget(target_id=decision.host_id)
        except ValidationError:
            problem = problem or "the target is not a canonical host id"
            target = ResponseTarget.model_construct(target_id=decision.host_id)
        if not self._trace_ok(decision.trace_id):
            problem = problem or "the trace id is not a W3C trace id"
        identity = response_id(decision.decision_id, FIRST_GENERATION)
        values: dict[str, Any] = {
            "id": identity,
            "decision_id": decision.decision_id,
            "generation": FIRST_GENERATION,
            "anomaly_result_id": decision.anomaly_result_id,
            "threat_id": decision.threat_id,
            "host_id": decision.host_id,
            "action_type": action,
            "impact": spec.impact,
            "target_type": "host",
            "target_id": decision.host_id,
            "status": "failed" if problem else "recommended",
            "status_reason": "invalid_request" if problem else None,
            "approval_mode": self._mode(action),
            "dry_run": self._config.dry_run,
            "lab_mode": self._config.lab_mode,
            "requested_by": self._system.actor_id,
            "policy_version": decision.policy_version,
            "config_version": self._config.config_version,
            "idempotency_key": idempotency_key(decision.decision_id, action, target),
            "parameters": self._config.parameters[action].model_dump(
                mode="json", exclude_none=True
            ),
            "plan": spec.describe(),
            "trace_id": decision.trace_id[:_TRACE_LENGTH],
            "observed_at": decision.observed_at,
            "completed_at": now if problem else None,
        }
        return values, problem

    # --- 2. admission -----------------------------------------------------------------

    async def _admit(self, summary: CycleSummary) -> None:
        seen: set[UUID] = set()
        for _ in range(self._config.batch_size):
            claimed: UUID | None = None
            try:
                async with self._database.transaction() as session:
                    rows = await ResponseRepository(session).claim(["recommended"], 1, exclude=seen)
                    if not rows:
                        return
                    claimed = rows[0].id
                    seen.add(claimed)
                    outcome = await self._admit_one(session, rows[0])
            except SupersededError:
                continue
            except TransientInfrastructureError as error:
                summary.transient += 1
                self._metrics.transient.labels("notification").inc()
                if claimed is not None:
                    await self._record_attempt_failure(claimed, "recommended", error, summary)
                continue
            except (IntegrityError, ValidationError) as error:
                if claimed is not None:
                    await self._fail_integrity(claimed, "recommended", error, summary)
                continue
            except ResponseError as error:
                if claimed is not None:
                    await self._fail_permanent(claimed, "recommended", error, summary)
                continue
            self._count(summary, outcome)

    def _count(self, summary: CycleSummary, outcome: str) -> None:
        if outcome == "successful":
            summary.succeeded += 1
        elif outcome == "simulated":
            summary.simulated += 1
        elif outcome == "pending_approval":
            summary.awaiting_approval += 1
        elif outcome == "cancelled":
            summary.cancelled += 1
        elif outcome == "failed":
            summary.failed += 1

    async def _run_safe_effects(
        self,
        repo: ResponseRepository,
        spec: ActionSpec,
        ctx: ResponseContext,
        now: datetime,
        note: str,
    ) -> tuple[list[EffectResult], list[VerificationResult]]:
        results: list[EffectResult] = []
        verifications: list[VerificationResult] = []
        for effect_spec in spec.safe_effects:
            effect = self._safe[effect_spec.name]
            results.append(await effect.execute(ctx, repo, now=now, note=note))
            verifications.append(await effect.verify(ctx, repo))
        return results, verifications

    def _record_effect_metrics(
        self, results: list[EffectResult], verifications: list[VerificationResult]
    ) -> None:
        for result in results:
            self._metrics.effects.labels(result.effect, result.outcome).inc()
        for verification in verifications:
            self._metrics.verifications.labels("effect", verification.outcome).inc()

    async def _admit_one(self, session: AsyncSession, row: ResponseActionRecord) -> str:
        repo = ResponseRepository(session)
        now = await _database_now(session)
        ctx = await self._context(repo, row)
        spec = resolve_action(row.action_type)
        if spec.impact == "safe":
            return await self._admit_safe(session, repo, row, spec, ctx, now)
        return await self._admit_high(session, repo, row, spec, ctx, now)

    async def _admit_safe(
        self,
        session: AsyncSession,
        repo: ResponseRepository,
        row: ResponseActionRecord,
        spec: ActionSpec,
        ctx: ResponseContext,
        now: datetime,
    ) -> str:
        report = evaluate(
            GateFacts(
                purpose="admission",
                impact="safe",
                approval_mode=ctx.approval_mode,
                target_valid=True,
                eligible=True,
                fresh=True,
                precondition_failures=(),
                lab_mode=self._config.lab_mode,
                target_allowlisted=False,
                authorized=self._system.can("responses:execute"),
                approval="not_required",
                claimed=True,
                dry_run=ctx.dry_run,
            )
        )
        governing = {"approval_mode": ctx.approval_mode}
        if report.outcome == "deny":
            return await self._deny(
                session, row, "recommended", report, blockers=[], extra=governing
            )
        await self._move(
            session,
            row,
            "recommended",
            "executing",
            attempts=row.attempts,
            values={"started_at": now, "gate_report": report.to_json(), **governing},
        )
        await self._audit(
            session, "execution.started", row, before="recommended", after="executing"
        )
        results, verifications = await self._run_safe_effects(repo, spec, ctx, now, note="")
        verified = all(v.verified for v in verifications)
        target: ResponseStatus = "successful" if verified else "failed"
        await self._move(
            session,
            row,
            "executing",
            target,
            attempts=row.attempts,
            values={
                "execution_result": {"effects": [r.model_dump(mode="json") for r in results]},
                "verification_result": {
                    "effects": [v.model_dump(mode="json") for v in verifications]
                },
                "completed_at": now,
                "status_reason": None if verified else "verification_failed",
            },
        )
        await self._audit(
            session,
            "verification.succeeded" if verified else "verification.failed",
            row,
            metadata={"effects": [v.model_dump(mode="json") for v in verifications]},
        )
        await self._audit(
            session,
            "execution.succeeded" if verified else "execution.failed",
            row,
            before="executing",
            after=target,
            metadata={"effects": [r.model_dump(mode="json") for r in results]},
        )
        self._record_effect_metrics(results, verifications)
        self._metrics.transitions.labels(row.action_type, target).inc()
        self._log(row, target, "response completed")
        return target

    async def _admission_facts(
        self,
        repo: ResponseRepository,
        row: ResponseActionRecord,
        ctx: ResponseContext,
        now: datetime,
    ) -> tuple[GateFacts, list[str]]:
        eligibility = await repo.eligibility(row.decision_id)
        blockers = ["NO_ELIGIBILITY_RECORD"] if eligibility is None else list(eligibility.blockers)
        preconditions = await self._preconditions(repo, row)
        return (
            GateFacts(
                purpose="admission",
                impact="high",
                approval_mode=ctx.approval_mode,
                target_valid=True,
                eligible=eligibility is not None and eligibility.eligible,
                fresh=now - row.observed_at <= self._config.max_decision_age,
                precondition_failures=tuple(preconditions),
                lab_mode=self._config.lab_mode,
                target_allowlisted=row.target_id in self._config.lab_targets,
                authorized=self._system.can("responses:execute"),
                approval="not_required" if ctx.approval_mode == "automatic" else "missing",
                claimed=True,
                dry_run=ctx.dry_run,
            ),
            blockers,
        )

    async def _preconditions(
        self, repo: ResponseRepository, row: ResponseActionRecord
    ) -> list[Precondition]:
        failures: list[Precondition] = []
        if row.threat_id is not None:
            status = await repo.threat_status(row.threat_id)
            if status not in OPEN_THREAT_STATUSES:
                failures.append("threat_closed")
        if await repo.live_controls(row.target_id, row.action_type, excluding=row.id):
            failures.append("conflicting_response")
        return failures

    async def _admit_high(
        self,
        session: AsyncSession,
        repo: ResponseRepository,
        row: ResponseActionRecord,
        spec: ActionSpec,
        ctx: ResponseContext,
        now: datetime,
    ) -> str:
        facts, blockers = await self._admission_facts(repo, row, ctx, now)
        report = evaluate(facts)
        results, verifications = await self._run_safe_effects(
            repo, spec, ctx, now, note=_note(spec, report, blockers)
        )
        effects = {
            "execution_result": {"effects": [r.model_dump(mode="json") for r in results]},
            "verification_result": {"effects": [v.model_dump(mode="json") for v in verifications]},
            "gate_report": {**report.to_json(), "blockers": cast(JsonValue, blockers)},
            "approval_mode": ctx.approval_mode,
        }
        self._record_effect_metrics(results, verifications)
        if not all(v.verified for v in verifications):
            await self._move(
                session,
                row,
                "recommended",
                "failed",
                attempts=row.attempts,
                values={**effects, "status_reason": "verification_failed", "completed_at": now},
            )
            await self._audit(
                session,
                "verification.failed",
                row,
                before="recommended",
                after="failed",
                metadata={"effects": [v.model_dump(mode="json") for v in verifications]},
            )
            self._metrics.transitions.labels(row.action_type, "failed").inc()
            return "failed"
        if report.outcome == "deny":
            return await self._deny(
                session, row, "recommended", report, blockers=blockers, extra=effects, now=now
            )
        if report.outcome == "await_approval":
            expires = now + self._config.approval_ttl
            await self._move(
                session,
                row,
                "recommended",
                "pending_approval",
                attempts=row.attempts,
                values={**effects, "expires_at": expires},
            )
            notice = await self._approval_notice.execute(
                ctx, repo, now=now, note=f"Approve before {expires.isoformat()}."
            )
            await self._audit(
                session,
                "approval.requested",
                row,
                before="recommended",
                after="pending_approval",
                metadata={
                    "expires_at": expires.isoformat(),
                    "approve_permission": spec.approve_permission,
                    "notification": notice.model_dump(mode="json"),
                },
            )
            self._metrics.transitions.labels(row.action_type, "pending_approval").inc()
            self._log(row, "pending_approval", "response awaits approval")
            return "pending_approval"
        await self._move(
            session, row, "recommended", "approved", attempts=row.attempts, values=effects
        )
        await self._audit(
            session,
            "approval.automatic",
            row,
            before="recommended",
            after="approved",
            metadata={"approval_mode": "automatic", "gate": report.to_json()},
        )
        self._metrics.transitions.labels(row.action_type, "approved").inc()
        return "approved"

    async def _deny(
        self,
        session: AsyncSession,
        row: ResponseActionRecord,
        current: ResponseStatus,
        report: GateReport,
        *,
        blockers: list[str],
        extra: Mapping[str, Any] | None = None,
        now: datetime | None = None,
        attempts: int | None = None,
        reason: StatusReason | None = None,
    ) -> str:
        reason = reason or denial_reason(report)
        completed = now or await _database_now(session)
        gate = {**report.to_json(), "blockers": blockers}
        await self._move(
            session,
            row,
            current,
            "cancelled",
            attempts=row.attempts if attempts is None else attempts,
            values={
                **(extra or {}),
                "gate_report": gate,
                "status_reason": reason,
                "completed_at": completed,
            },
        )
        await self._audit(
            session,
            "approval.expired" if reason == "approval_expired" else "safety_gate.denied",
            row,
            metadata={
                "failed_gates": list(report.failed),
                "blockers": blockers,
                "preconditions": list(report.preconditions),
                "purpose": report.purpose,
                "approval_mode": report.approval_mode,
                "recorded_approval_mode": row.approval_mode,
            },
        )
        await self._audit(
            session,
            "response.cancelled",
            row,
            before=current,
            after="cancelled",
            metadata={"status_reason": reason},
        )
        for gate_name in report.failed:
            if gate_name not in {"approval", "dry_run"}:
                self._metrics.gate_denials.labels(gate_name).inc()
        self._metrics.transitions.labels(row.action_type, "cancelled").inc()
        self._log(row, "cancelled", "response denied by the safety gate", status_reason=reason)
        return "cancelled"

    async def _record_attempt_failure(
        self, response: UUID, expected: ResponseStatus, error: BaseException, summary: CycleSummary
    ) -> None:
        """Count a transient failure; give up (``failed``) after the maximum attempts."""
        async with self._database.transaction() as session:
            repo = ResponseRepository(session)
            row = await repo.locked(response)
            if row is None or row.status != expected:
                return
            attempts = row.attempts + 1
            last_error = {"category": classify(error), "type": type(error).__name__}
            if attempts < self._config.max_attempts:
                await repo.update_if(
                    row.id,
                    status=expected,
                    attempts=row.attempts,
                    values={"attempts": attempts, "last_error": last_error},
                )
                return
            now = await _database_now(session)
            await self._move(
                session,
                row,
                expected,
                "failed",
                attempts=row.attempts,
                values={
                    "attempts": attempts,
                    "last_error": last_error,
                    "status_reason": "attempts_exhausted",
                    "completed_at": now,
                },
            )
            await self._audit(
                session,
                "execution.failed",
                row,
                before=expected,
                after="failed",
                metadata={"status_reason": "attempts_exhausted", **last_error},
            )
        self._metrics.transitions.labels(row.action_type, "failed").inc()
        summary.failed += 1

    async def _fail_integrity(
        self, response: UUID, expected: ResponseStatus, error: BaseException, summary: CycleSummary
    ) -> None:
        """A broken contract: the response fails and nothing else happens to it."""
        await self._fail_response(
            response, expected, error, summary, reason="integrity_failure", category="integrity"
        )

    async def _fail_permanent(
        self, response: UUID, expected: ResponseStatus, error: ResponseError, summary: CycleSummary
    ) -> None:
        """A permanent failure of this response only (ADIS-P4-010).

        For example a notification provider refusing a message, or a lab controller
        refusing to describe a target. The response fails, audited with the error's
        category; the worker goes on with the others instead of stopping on it again and
        again.
        """
        await self._fail_response(
            response, expected, error, summary, reason="execution_failed", category=classify(error)
        )

    async def _fail_response(
        self,
        response: UUID,
        expected: ResponseStatus,
        error: BaseException,
        summary: CycleSummary,
        *,
        reason: StatusReason,
        category: str,
    ) -> None:
        logger.error(
            "response failed",
            extra={
                "action": "response_failed",
                "response_id": str(response),
                "status_reason": reason,
                "error_category": category,
                "error_type": type(error).__name__,
            },
        )
        async with self._database.transaction() as session:
            repo = ResponseRepository(session)
            row = await repo.locked(response)
            if row is None or row.status != expected:
                return
            now = await _database_now(session)
            await self._move(
                session,
                row,
                expected,
                "failed",
                attempts=row.attempts,
                values={
                    "status_reason": reason,
                    "completed_at": now,
                    "last_error": {"category": category, "type": type(error).__name__},
                },
            )
            await self._audit(
                session,
                "execution.failed",
                row,
                before=expected,
                after="failed",
                metadata={"status_reason": reason, "category": category},
            )
        self._metrics.transitions.labels(row.action_type, "failed").inc()
        summary.failed += 1

    # --- 3. expiry --------------------------------------------------------------------

    async def _expire(self, summary: CycleSummary) -> None:
        async with self._database.transaction() as session:
            rows = await ResponseRepository(session).claim(
                ["pending_approval"], self._config.batch_size, expired=True
            )
            now = await _database_now(session)
            for row in rows:
                await self._move(
                    session,
                    row,
                    "pending_approval",
                    "cancelled",
                    attempts=row.attempts,
                    values={"status_reason": "approval_expired", "completed_at": now},
                )
                await self._audit(
                    session,
                    "approval.expired",
                    row,
                    before="pending_approval",
                    after="cancelled",
                    metadata={
                        "expires_at": None if row.expires_at is None else row.expires_at.isoformat()
                    },
                )
                await self._audit(
                    session,
                    "response.cancelled",
                    row,
                    before="pending_approval",
                    after="cancelled",
                    metadata={"status_reason": "approval_expired"},
                )
                self._metrics.transitions.labels(row.action_type, "cancelled").inc()
                summary.cancelled += 1

    # --- 4. execution -----------------------------------------------------------------

    async def _execution_facts(
        self,
        repo: ResponseRepository,
        row: ResponseActionRecord,
        spec: ActionSpec,
        ctx: ResponseContext,
        now: datetime,
        *,
        claimed: bool,
    ) -> tuple[GateFacts, list[str], list[str] | None, dict[str, JsonValue] | None]:
        """Fresh facts for executing a response, its blockers, and the lab pre-state."""
        approval_state: Literal["not_required", "missing", "approved", "rejected", "expired"]
        authorized = self._system.can("responses:execute")
        if ctx.approval_mode == "automatic":
            approval_state = "not_required"
        else:
            approval = await repo.approval_for(row.id)
            if approval is None:
                approval_state = "missing"
            elif approval.decision != "approved":
                approval_state = "rejected"
            elif now - approval.created_at > self._config.approval_ttl:
                approval_state = "expired"
            else:
                approval_state = "approved"
            if approval is not None:
                # The approver must still hold the permission: a revoked role no longer
                # counts. A missing approval is the approval gate's to report.
                authorized = (
                    authorized
                    and spec.approve_permission is not None
                    and operator_principal(approval.actor_id, self._config.roles).can(
                        spec.approve_permission
                    )
                )
        eligibility = await repo.eligibility(row.decision_id)
        blockers = ["NO_ELIGIBILITY_RECORD"] if eligibility is None else list(eligibility.blockers)
        preconditions = await self._preconditions(repo, row)
        allowlisted = row.target_id in self._config.lab_targets
        pre_facet: list[str] | None = None
        observed: dict[str, JsonValue] | None = None
        if self._config.lab_mode and allowlisted and self._lab is not None:
            try:
                pre_facet, observed = await self._lab.facet(ctx)
            except UnknownLabTargetError:
                preconditions.append("unknown_target")
            else:
                if pre_facet and "conflicting_response" not in preconditions:
                    # Another response's control of this action is in force on the target.
                    preconditions.append("conflicting_response")
        return (
            GateFacts(
                purpose="execution",
                impact="high",
                approval_mode=ctx.approval_mode,
                target_valid=True,
                eligible=eligibility is not None and eligibility.eligible,
                fresh=True,
                precondition_failures=tuple(preconditions),
                lab_mode=self._config.lab_mode,
                target_allowlisted=allowlisted,
                authorized=authorized,
                approval=approval_state,
                claimed=claimed,
                dry_run=ctx.dry_run,
            ),
            blockers,
            pre_facet,
            observed,
        )

    async def _execute(self, summary: CycleSummary) -> None:
        seen: set[UUID] = set()
        for _ in range(self._config.batch_size):
            claimed: UUID | None = None
            try:
                claim, outcome = None, ""
                async with self._database.transaction() as session:
                    rows = await ResponseRepository(session).claim(["approved"], 1, exclude=seen)
                    if not rows:
                        return
                    claimed = rows[0].id
                    seen.add(claimed)
                    claim, outcome = await self._claim_execution(session, rows[0])
            except SupersededError:
                continue
            except TransientInfrastructureError as error:
                summary.transient += 1
                self._metrics.transient.labels("lab").inc()
                if claimed is not None:
                    await self._record_attempt_failure(claimed, "approved", error, summary)
                continue
            except (IntegrityError, ValidationError) as error:
                if claimed is not None:
                    await self._fail_integrity(claimed, "approved", error, summary)
                continue
            except ResponseError as error:
                if claimed is not None:
                    await self._fail_permanent(claimed, "approved", error, summary)
                continue
            self._count(summary, outcome)
            if claim is not None:
                summary.executed += 1
                await self._apply(claim, summary)

    async def _claim_execution(
        self, session: AsyncSession, row: ResponseActionRecord
    ) -> tuple[_Claim | None, str]:
        repo = ResponseRepository(session)
        now = await _database_now(session)
        ctx = await self._context(repo, row)
        spec = resolve_action(row.action_type)
        if spec.impact != "high":
            raise IntegrityError("a safe action never waits for execution")
        # One claim at a time per target and action, so the conflict precondition sees
        # every other worker's claim (ADIS-P4-004).
        await repo.lock_target(row.target_id, row.action_type)
        facts, blockers, pre_facet, observed = await self._execution_facts(
            repo, row, spec, ctx, now, claimed=True
        )
        report = evaluate(facts)
        governing = {"approval_mode": ctx.approval_mode}
        if report.outcome == "await_approval":
            if row.approval_mode != "automatic":
                raise IntegrityError("an approved response has no recorded approval")
            # Approved automatically, but the action now needs a human (ADIS-P4-002). An
            # approved response cannot wait again: it is cancelled, never executed.
            return None, await self._deny(
                session,
                row,
                "approved",
                report,
                blockers=blockers,
                now=now,
                extra=governing,
                reason="approval_required",
            )
        if report.outcome == "deny":
            return None, await self._deny(
                session, row, "approved", report, blockers=blockers, now=now, extra=governing
            )
        if report.outcome == "simulate":
            return None, await self._simulate(session, row, spec, ctx, report, now)
        if pre_facet is None or self._lab is None:  # pragma: no cover - the gate needs lab mode
            raise IntegrityError("no lab pre-state for an executable response")
        attempts = row.attempts + 1
        identity = execution_id(row.id)
        execution = dict(row.execution_result or {})
        execution["apply_attempts"] = int(execution.get("apply_attempts", 0)) + 1
        await self._move(
            session,
            row,
            "approved",
            "executing",
            attempts=row.attempts,
            values={
                "attempts": attempts,
                "started_at": now,
                "gate_report": {**report.to_json(), "blockers": blockers},
                "approval_mode": ctx.approval_mode,
                "execution_result": execution,
                "rollback_metadata": {
                    "execution_id": identity,
                    "pre_state": cast(JsonValue, pre_facet),
                    "observed": observed,
                    "reversibility": spec.reversibility,
                    "controller": self._lab.controller,
                    "captured_at": now.isoformat(),
                },
            },
        )
        await self._audit(
            session,
            "execution.started",
            row,
            before="approved",
            after="executing",
            metadata={"execution_id": identity, "pre_state": pre_facet, "gate": report.to_json()},
        )
        self._metrics.transitions.labels(row.action_type, "executing").inc()
        principal = self._system
        return (
            _Claim(
                response_id=row.id,
                attempts=attempts,
                ctx=ctx,
                execution_id=identity,
                pre_facet=list(pre_facet),
                principal=principal,
                report=report,
            ),
            "executing",
        )

    async def _simulate(
        self,
        session: AsyncSession,
        row: ResponseActionRecord,
        spec: ActionSpec,
        ctx: ResponseContext,
        report: GateReport,
        now: datetime,
    ) -> str:
        """Dry-run: record what would have happened; no adapter is called."""
        simulated = EffectResult(
            effect=cast(EffectName, spec.action),
            outcome="simulated",
            dry_run=True,
            detail={
                "would_apply": ctx.parameters.model_dump(mode="json", exclude_none=True),
                "target": ctx.target.target_id,
                "controller": None if self._lab is None else self._lab.controller,
            },
        )
        verification = VerificationResult(
            effect=cast(EffectName, spec.action),
            outcome="not_applicable",
            reason="dry-run: nothing was changed, so there is nothing to observe",
        )
        execution = dict(row.execution_result or {})
        execution["effects"] = [*execution.get("effects", []), simulated.model_dump(mode="json")]
        verified = dict(row.verification_result or {})
        verified["effects"] = [*verified.get("effects", []), verification.model_dump(mode="json")]
        await self._move(
            session,
            row,
            "approved",
            "executing",
            attempts=row.attempts,
            values={
                "started_at": now,
                "dry_run": True,
                "gate_report": report.to_json(),
                "approval_mode": ctx.approval_mode,
            },
        )
        await self._audit(
            session,
            "execution.started",
            row,
            before="approved",
            after="executing",
            metadata={"dry_run": True},
        )
        await self._move(
            session,
            row,
            "executing",
            "successful",
            attempts=row.attempts,
            values={
                "execution_result": execution,
                "verification_result": verified,
                "completed_at": now,
            },
        )
        await self._audit(
            session,
            "execution.simulated",
            row,
            metadata={"effect": simulated.model_dump(mode="json")},
        )
        await self._audit(
            session,
            "execution.succeeded",
            row,
            before="executing",
            after="successful",
            metadata={"dry_run": True},
        )
        self._metrics.effects.labels(spec.action, "simulated").inc()
        self._metrics.verifications.labels("execution", "not_applicable").inc()
        self._metrics.transitions.labels(row.action_type, "successful").inc()
        self._log(row, "successful", "response simulated (dry-run)")
        return "simulated"

    async def _apply(self, claim: _Claim, summary: CycleSummary) -> None:
        """Apply the lab control with a fresh permit, then verify and record."""
        if self._lab is None or claim.report is None:  # pragma: no cover - checked at claim
            return
        started = time.perf_counter()
        permit = issue_permit(
            claim.report,
            response_id=claim.response_id,
            action=claim.ctx.action_type,
            target=claim.ctx.target,
            execution_id=claim.execution_id,
        )
        try:
            control = await self._lab.apply(permit, claim.ctx, claim.execution_id)
        except TransientInfrastructureError as error:
            summary.transient += 1
            self._metrics.transient.labels("lab").inc()
            await self._note_transient(claim, "executing", error)
            return
        except PartialEffectError as error:
            await self._compensate(
                claim, "partial_effect", {"error": type(error).__name__}, summary
            )
            return
        except ResponseError as error:
            await self._finish(
                claim,
                "failed",
                "execution_failed",
                {"error": type(error).__name__, "category": classify(error)},
                summary,
            )
            return
        await self._verify_execution(claim, {"control": control.model_dump(mode="json")}, summary)
        self._metrics.execution_seconds.labels(claim.ctx.action_type).observe(
            time.perf_counter() - started
        )

    async def _verify_execution(
        self, claim: _Claim, applied: dict[str, JsonValue], summary: CycleSummary
    ) -> None:
        if self._lab is None:  # pragma: no cover
            return
        try:
            verification = await self._lab.verify(claim.ctx, claim.execution_id)
        except TransientInfrastructureError as error:
            summary.transient += 1
            await self._note_transient(claim, "executing", error)
            return
        self._metrics.verifications.labels("execution", verification.outcome).inc()
        if verification.verified:
            await self._finish(
                claim,
                "successful",
                None,
                {**applied, "verification": verification.model_dump(mode="json")},
                summary,
            )
            return
        await self._compensate(
            claim,
            "verification_failed",
            {**applied, "verification": verification.model_dump(mode="json")},
            summary,
        )

    async def _record(
        self,
        claim: _Claim,
        current: ResponseStatus,
        target: ResponseStatus,
        *,
        reason: StatusReason | None,
        detail: Mapping[str, Any],
        events: list[tuple[AuditEventType, Mapping[str, Any]]],
        result_column: str,
        principal: Principal | None = None,
    ) -> ResponseActionRecord | None:
        """Record an outcome with a compare-and-set on the claim (fenced by ``attempts``)."""
        async with self._database.transaction() as session:
            repo = ResponseRepository(session)
            row = await repo.get(claim.response_id)
            if row is None or row.status != current or row.attempts != claim.attempts:
                logger.warning(
                    "response claim superseded; not recording",
                    extra={"action": "response_superseded", "response_id": str(claim.response_id)},
                )
                return None
            now = await _database_now(session)
            previous = dict(getattr(row, result_column) or {})
            values: dict[str, Any] = {result_column: {**previous, **detail}}
            if reason is not None:
                values["status_reason"] = reason
            if target in {"successful", "failed", "rolled_back", "rollback_failed"}:
                values["completed_at"] = now
            await self._move(session, row, current, target, attempts=claim.attempts, values=values)
            for index, (event, metadata) in enumerate(events):
                last = index == len(events) - 1  # the last event carries the transition
                await self._audit(
                    session,
                    event,
                    row,
                    principal=principal,
                    before=current if last else None,
                    after=target if last else None,
                    metadata=metadata,
                )
        self._metrics.transitions.labels(row.action_type, target).inc()
        self._log(row, target, f"response {target}", status_reason=reason)
        return row

    async def _finish(
        self,
        claim: _Claim,
        target: Literal["successful", "failed"],
        reason: StatusReason | None,
        detail: dict[str, JsonValue],
        summary: CycleSummary,
    ) -> None:
        events: list[tuple[AuditEventType, Mapping[str, Any]]] = []
        if target == "successful":
            events.append(("verification.succeeded", {"verification": detail.get("verification")}))
            events.append(("execution.succeeded", {"execution_id": claim.execution_id}))
        else:
            events.append(("execution.failed", {"status_reason": reason, **detail}))
        recorded = await self._record(
            claim,
            "executing",
            target,
            reason=reason,
            detail=detail,
            events=events,
            result_column="execution_result",
        )
        if recorded is not None:
            if target == "successful":
                summary.succeeded += 1
            else:
                summary.failed += 1

    async def _note_transient(
        self, claim: _Claim, current: ResponseStatus, error: BaseException
    ) -> None:
        """Leave the response where it is for reconciliation; record and audit the attempt."""
        async with self._database.transaction() as session:
            repo = ResponseRepository(session)
            row = await repo.get(claim.response_id)
            if row is None or row.status != current or row.attempts != claim.attempts:
                return
            last_error = {"category": classify(error), "type": type(error).__name__}
            await repo.update_if(
                row.id, status=current, attempts=claim.attempts, values={"last_error": last_error}
            )
            event: AuditEventType = (
                "execution.failed" if current == "executing" else "rollback.failed"
            )
            await self._audit(
                session, event, row, metadata={**last_error, "transient": True, "will_retry": True}
            )

    async def _compensate(
        self,
        claim: _Claim,
        reason: StatusReason,
        detail: dict[str, JsonValue],
        summary: CycleSummary,
    ) -> None:
        """A failed verification or a partial effect: roll back right away (system)."""
        events: list[tuple[AuditEventType, Mapping[str, Any]]] = [
            (
                "verification.failed" if reason == "verification_failed" else "execution.failed",
                {"status_reason": reason, **detail},
            ),
            ("rollback.started", {"trigger": reason, "automatic": True}),
        ]
        row = await self._record(
            claim,
            "executing",
            "rolling_back",
            reason=reason,
            detail=detail,
            events=events,
            result_column="execution_result",
        )
        if row is None:
            return
        rollback = _Claim(
            response_id=claim.response_id,
            attempts=claim.attempts,
            ctx=claim.ctx,
            execution_id=claim.execution_id,
            pre_facet=claim.pre_facet,
            principal=self._system,
            report=None,
        )
        await self._perform_rollback(rollback, summary)

    # --- 5. rollbacks -----------------------------------------------------------------

    async def _rollbacks(self, summary: CycleSummary) -> None:
        seen: set[UUID] = set()
        for _ in range(self._config.batch_size):
            claim: _Claim | None = None
            try:
                async with self._database.transaction() as session:
                    repo = ResponseRepository(session)
                    rows = await repo.claim(["rollback_pending"], 1, exclude=seen)
                    if not rows:
                        return
                    row = rows[0]
                    seen.add(row.id)
                    claim = await self._claim_rollback(session, row)
            except SupersededError:
                continue
            except (IntegrityError, ValidationError) as error:
                if claim is None:
                    logger.error(
                        "rollback claim failed",
                        extra={"action": "rollback_integrity", "error_type": type(error).__name__},
                    )
                continue
            if claim is not None:
                await self._perform_rollback(claim, summary)

    async def _claim_rollback(self, session: AsyncSession, row: ResponseActionRecord) -> _Claim:
        repo = ResponseRepository(session)
        ctx = await self._context(repo, row)
        metadata = row.rollback_metadata or {}
        identity = str(metadata.get("execution_id") or execution_id(row.id))
        pre = metadata.get("pre_state")
        attempts = row.attempts + 1
        rollback = dict(row.rollback_result or {})
        rollback["remove_attempts"] = int(rollback.get("remove_attempts", 0)) + 1
        requester = row.rollback_requested_by or self._system.actor_id
        principal = (
            self._system
            if requester.startswith("system:")
            else operator_principal(requester, self._config.roles)
        )
        await self._move(
            session,
            row,
            "rollback_pending",
            "rolling_back",
            attempts=row.attempts,
            values={
                "attempts": attempts,
                "rollback_result": rollback,
                "status_reason": "rollback_requested",
            },
        )
        await self._audit(
            session,
            "rollback.started",
            row,
            principal=principal,
            before="rollback_pending",
            after="rolling_back",
            metadata={"execution_id": identity, "requested_by": requester},
        )
        self._metrics.transitions.labels(row.action_type, "rolling_back").inc()
        return _Claim(
            response_id=row.id,
            attempts=attempts,
            ctx=ctx,
            execution_id=identity,
            pre_facet=[str(item) for item in pre] if isinstance(pre, list) else [],
            principal=principal,
            report=None,
        )

    async def _perform_rollback(self, claim: _Claim, summary: CycleSummary) -> None:
        """Remove the control through the gate, verify the restore, record the outcome."""
        ctx = claim.ctx
        report = evaluate(
            GateFacts(
                purpose="rollback",
                impact="high",
                approval_mode=ctx.approval_mode,
                target_valid=True,
                eligible=True,
                fresh=True,
                precondition_failures=(),
                lab_mode=self._config.lab_mode and self._lab is not None,
                target_allowlisted=ctx.target.target_id in self._config.lab_targets,
                authorized=claim.principal.can("responses:rollback"),
                approval="not_required",
                claimed=True,
                dry_run=ctx.dry_run,
            )
        )
        if report.outcome != "execute" or self._lab is None:
            for gate_name in report.failed:
                self._metrics.gate_denials.labels(gate_name).inc()
            await self._record(
                claim,
                "rolling_back",
                "rollback_failed",
                reason="safety_gate_denied",
                detail={"gate": report.to_json()},
                events=[
                    (
                        "safety_gate.denied",
                        {"failed_gates": list(report.failed), "purpose": "rollback"},
                    ),
                    ("rollback.failed", {"status_reason": "safety_gate_denied"}),
                ],
                result_column="rollback_result",
                principal=claim.principal,
            )
            summary.rollback_failed += 1
            return
        permit = issue_permit(
            report,
            response_id=claim.response_id,
            action=ctx.action_type,
            target=ctx.target,
            execution_id=claim.execution_id,
        )
        try:
            removed = await self._lab.remove(permit, ctx, claim.execution_id)
            verification = await self._lab.verify_rollback(ctx, claim.execution_id, claim.pre_facet)
        except TransientInfrastructureError as error:
            summary.transient += 1
            self._metrics.transient.labels("lab").inc()
            await self._note_transient(claim, "rolling_back", error)
            return
        except ResponseError as error:
            await self._record(
                claim,
                "rolling_back",
                "rollback_failed",
                reason="rollback_execution_failed",
                detail={"error": type(error).__name__, "category": classify(error)},
                events=[("rollback.failed", {"status_reason": "rollback_execution_failed"})],
                result_column="rollback_result",
                principal=claim.principal,
            )
            summary.rollback_failed += 1
            return
        self._metrics.verifications.labels("rollback", verification.outcome).inc()
        detail: dict[str, JsonValue] = {
            "removed": removed,
            "verification": verification.model_dump(mode="json"),
        }
        if verification.verified:
            recorded = await self._record(
                claim,
                "rolling_back",
                "rolled_back",
                reason=None,
                detail=detail,
                events=[("rollback.succeeded", detail)],
                result_column="rollback_result",
                principal=claim.principal,
            )
            if recorded is not None:
                summary.rolled_back += 1
            return
        recorded = await self._record(
            claim,
            "rolling_back",
            "rollback_failed",
            reason="rollback_verification_failed",
            detail=detail,
            events=[("rollback.failed", detail)],
            result_column="rollback_result",
            principal=claim.principal,
        )
        if recorded is not None:
            summary.rollback_failed += 1

    # --- 6. reconciliation ------------------------------------------------------------

    async def _reconcile(self, summary: CycleSummary) -> None:
        claims: list[tuple[str, _Claim, int]] = []
        async with self._database.transaction() as session:
            repo = ResponseRepository(session)
            rows = await repo.claim(
                ["executing", "rolling_back"],
                self._config.batch_size,
                stale_for=self._config.execution_timeout,
            )
            for row in rows:
                if self._lab is None:
                    logger.warning(
                        "a response is stuck but lab mode is off: it stays unreconciled",
                        extra={"action": "response_unreconciled", "response_id": str(row.id)},
                    )
                    # Looked at again after the execution timeout, not on every cycle
                    # (ADIS-P4-014); the attempt count, the fencing token, is unchanged.
                    await repo.update_if(
                        row.id, status=row.status, attempts=row.attempts, values={}
                    )
                    continue
                attempts = row.attempts + 1
                await repo.update_if(
                    row.id, status=row.status, attempts=row.attempts, values={"attempts": attempts}
                )
                ctx = await self._context(repo, row)
                metadata = row.rollback_metadata or {}
                pre = metadata.get("pre_state")
                requester = row.rollback_requested_by or self._system.actor_id
                principal = (
                    self._system
                    if requester.startswith("system:")
                    else operator_principal(requester, self._config.roles)
                )
                tries = (
                    int((row.execution_result or {}).get("apply_attempts", 0))
                    if row.status == "executing"
                    else int((row.rollback_result or {}).get("remove_attempts", 0))
                )
                claims.append(
                    (
                        row.status,
                        _Claim(
                            response_id=row.id,
                            attempts=attempts,
                            ctx=ctx,
                            execution_id=str(metadata.get("execution_id") or execution_id(row.id)),
                            pre_facet=[str(item) for item in pre] if isinstance(pre, list) else [],
                            principal=principal,
                            report=None,
                        ),
                        tries,
                    )
                )
        for status, claim, tries in claims:
            summary.reconciled += 1
            if status == "executing":
                await self._reconcile_execution(claim, tries, summary)
            else:
                await self._reconcile_rollback(claim, tries, summary)

    async def _reconcile_execution(self, claim: _Claim, tries: int, summary: CycleSummary) -> None:
        if self._lab is None:  # pragma: no cover - skipped when claiming
            return
        try:
            control = await self._lab.find(claim.execution_id)
        except TransientInfrastructureError:
            self._metrics.reconciled.labels("lab_unavailable").inc()
            return
        if control is not None:
            # The mutation happened before the crash or outage: verify it, never re-apply.
            self._metrics.reconciled.labels("found_applied").inc()
            await self._verify_execution(
                claim, {"control": control.model_dump(mode="json"), "reconciled": True}, summary
            )
            return
        if tries >= self._config.max_attempts:
            self._metrics.reconciled.labels("attempts_exhausted").inc()
            await self._finish(
                claim, "failed", "attempts_exhausted", {"apply_attempts": tries}, summary
            )
            return
        # Nothing was applied: retry, but only with a fresh gate evaluation.
        async with self._database.transaction() as session:
            repo = ResponseRepository(session)
            row = await repo.locked(claim.response_id)
            if row is None or row.status != "executing" or row.attempts != claim.attempts:
                return
            now = await _database_now(session)
            spec = resolve_action(row.action_type)
            await repo.lock_target(row.target_id, row.action_type)
            facts, blockers, _, _ = await self._execution_facts(
                repo, row, spec, claim.ctx, now, claimed=True
            )
            report = evaluate(facts)
            if report.outcome == "execute":
                execution = dict(row.execution_result or {})
                execution["apply_attempts"] = tries + 1
                await repo.update_if(
                    row.id,
                    status="executing",
                    attempts=claim.attempts,
                    values={
                        "execution_result": execution,
                        "gate_report": {**report.to_json(), "blockers": blockers},
                    },
                )
        if report.outcome != "execute":
            self._metrics.reconciled.labels("gate_denied").inc()
            await self._finish(
                claim, "failed", denial_reason(report), {"gate": report.to_json()}, summary
            )
            return
        self._metrics.reconciled.labels("retried").inc()
        retry = _Claim(
            response_id=claim.response_id,
            attempts=claim.attempts,
            ctx=claim.ctx,
            execution_id=claim.execution_id,
            pre_facet=claim.pre_facet,
            principal=claim.principal,
            report=report,
        )
        await self._apply(retry, summary)

    async def _reconcile_rollback(self, claim: _Claim, tries: int, summary: CycleSummary) -> None:
        if tries >= self._config.max_attempts:
            self._metrics.reconciled.labels("attempts_exhausted").inc()
            await self._record(
                claim,
                "rolling_back",
                "rollback_failed",
                reason="attempts_exhausted",
                detail={"remove_attempts": tries},
                events=[("rollback.failed", {"status_reason": "attempts_exhausted"})],
                result_column="rollback_result",
                principal=claim.principal,
            )
            summary.rollback_failed += 1
            return
        async with self._database.transaction() as session:
            repo = ResponseRepository(session)
            row = await repo.locked(claim.response_id)
            if row is None or row.status != "rolling_back" or row.attempts != claim.attempts:
                return
            rollback = dict(row.rollback_result or {})
            rollback["remove_attempts"] = tries + 1
            await repo.update_if(
                row.id,
                status="rolling_back",
                attempts=claim.attempts,
                values={"rollback_result": rollback},
            )
        self._metrics.reconciled.labels("rollback_retried").inc()
        await self._perform_rollback(claim, summary)


async def record_configuration(database: Database, settings: ResponseEngineServiceSettings) -> bool:
    """Audit the configuration in force at start-up; ``True`` if it changed since last time."""
    version = config_version(settings)
    summary = safety_configuration(settings)
    async with database.transaction() as session:
        audit = AuditRepository(session)
        previous = await audit.latest(("config.loaded", "config.changed"))
        changed = previous is not None and previous.resource_id != version
        await audit.append(
            AuditEntry(
                event_type="config.changed" if changed else "config.loaded",
                actor_type="system",
                actor_id=RESPONSE_ENGINE_ACTOR,
                resource_type="configuration",
                resource_id=version,
                before_state=None
                if not changed or previous is None
                else {"config_version": previous.resource_id},
                after_state={"config_version": version},
                metadata=summary,
                config_version=version,
            )
        )
    return changed
