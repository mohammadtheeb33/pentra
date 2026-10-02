"""The effects a response plan is made of: four safe ones and the gated lab effect.

Safe effects (``log_event``, ``create_alert``, ``notify_operator``,
``increase_monitoring``) write ADIS's own records inside the response's database
transaction. Each record's id is derived from the response, so running an effect again
inserts nothing (``already_applied``). Each effect is verified by reading its record back;
success is never assumed.

The gated effect (:class:`LabAction`) is the only path to the lab controller. It needs a
permit from the safety gate for every mutation, and it verifies against the controller's
observed state, never against the return value of ``apply``.
"""

import asyncio
from collections.abc import Awaitable, Iterable
from datetime import datetime, timedelta
from typing import Final, Protocol, TypeVar, cast

from pydantic import JsonValue

from apps.response_engine.lab import ControlAction, LabControl, LabController, LabUnavailableError
from apps.response_engine.notifications import (
    MAX_BODY,
    MAX_SUBJECT,
    NotificationProvider,
    OutgoingNotification,
    bounded,
)
from packages.database.repositories import ResponseRepository
from packages.execution.contracts import (
    EffectName,
    EffectOutcome,
    EffectResult,
    ResponseContext,
    VerificationResult,
)
from packages.execution.errors import IntegrityError, TransientInfrastructureError
from packages.execution.identity import effect_record_id, notification_id
from packages.execution.safety import MutationPermit, external_delivery_allowed

T = TypeVar("T")
MAX_NOTE: Final = 300


def _verification(
    effect: EffectName, ok: bool, *, missing: str, observed: dict[str, JsonValue] | None = None
) -> VerificationResult:
    return VerificationResult(
        effect=effect,
        outcome="verified" if ok else "not_verified",
        reason=None if ok else missing,
        observed=observed or {},
    )


def _ids(values: Iterable[str]) -> list[JsonValue]:
    """Sorted ids as JSON."""
    return [*sorted(values)]


def _outcome(created: bool) -> EffectOutcome:
    return "applied" if created else "already_applied"


class SafeEffect(Protocol):
    """An internal effect: one record in ADIS's database, verifiable by reading it back."""

    @property
    def name(self) -> EffectName:
        """The effect."""

    async def execute(
        self, ctx: ResponseContext, repo: ResponseRepository, *, now: datetime, note: str
    ) -> EffectResult:
        """Write the record once (``already_applied`` when it exists)."""

    async def verify(self, ctx: ResponseContext, repo: ResponseRepository) -> VerificationResult:
        """Read the record back."""


def summary_of(ctx: ResponseContext) -> str:
    """One line describing the recommendation (no telemetry, no secret)."""
    threat = "no threat" if ctx.threat_id is None else f"threat {ctx.threat_id}"
    return (
        f"{ctx.action_type} recommended for host {ctx.target.target_id} "
        f"(anomaly score {ctx.anomaly_score:.3f}, {threat})"
    )


class LogEvent:
    """``log_event``: the response's entry in the per-host defensive journal."""

    @property
    def name(self) -> EffectName:
        """``log_event``."""
        return "log_event"

    async def execute(
        self, ctx: ResponseContext, repo: ResponseRepository, *, now: datetime, note: str
    ) -> EffectResult:
        """Record the defensive event (references, reason codes, response context)."""
        record_id = effect_record_id(ctx.response_id, "log_event")
        created = await repo.record_defensive_event(
            {
                "id": record_id,
                "response_id": ctx.response_id,
                "decision_id": ctx.decision_id,
                "threat_id": ctx.threat_id,
                "host_id": ctx.target.target_id,
                "action_type": ctx.action_type,
                "severity": ctx.severity,
                "summary": bounded(summary_of(ctx), 500),
                "reason_codes": list(ctx.reason_codes),
                "context": {
                    "anomaly_result_id": str(ctx.anomaly_result_id),
                    "policy_version": ctx.policy_version,
                    "config_version": ctx.config_version,
                    "approval_mode": ctx.approval_mode,
                    "dry_run": ctx.dry_run,
                    "lab_mode": ctx.lab_mode,
                    "note": bounded(note, MAX_NOTE),
                },
                "trace_id": ctx.trace_id,
                "observed_at": ctx.observed_at,
            }
        )
        return EffectResult(
            effect="log_event",
            outcome=_outcome(created),
            dry_run=ctx.dry_run,
            reference=str(record_id),
        )

    async def verify(self, ctx: ResponseContext, repo: ResponseRepository) -> VerificationResult:
        """The event exists, for this response and trace."""
        row = await repo.defensive_event(effect_record_id(ctx.response_id, "log_event"))
        ok = row is not None and row.response_id == ctx.response_id and row.trace_id == ctx.trace_id
        return _verification("log_event", ok, missing="the defensive event is not stored")


class CreateAlert:
    """``create_alert``: an operator-facing alert (one per response)."""

    @property
    def name(self) -> EffectName:
        """``create_alert``."""
        return "create_alert"

    async def execute(
        self, ctx: ResponseContext, repo: ResponseRepository, *, now: datetime, note: str
    ) -> EffectResult:
        """Open the alert, saying what was recommended and what will happen to it."""
        alert_id = effect_record_id(ctx.response_id, "create_alert")
        created = await repo.create_alert(
            {
                "id": alert_id,
                "response_id": ctx.response_id,
                "decision_id": ctx.decision_id,
                "threat_id": ctx.threat_id,
                "host_id": ctx.target.target_id,
                "severity": ctx.severity,
                "title": bounded(
                    f"{ctx.severity.upper()}: {ctx.action_type} recommended for "
                    f"{ctx.target.target_id}",
                    MAX_SUBJECT,
                ),
                "summary": bounded(f"{summary_of(ctx)}. {note}".strip(), MAX_BODY),
                "reason_codes": list(ctx.reason_codes),
                "status": "open",
                "trace_id": ctx.trace_id,
            }
        )
        return EffectResult(
            effect="create_alert",
            outcome=_outcome(created),
            dry_run=ctx.dry_run,
            reference=str(alert_id),
        )

    async def verify(self, ctx: ResponseContext, repo: ResponseRepository) -> VerificationResult:
        """The alert row exists for this response."""
        row = await repo.alert(effect_record_id(ctx.response_id, "create_alert"))
        ok = row is not None and row.response_id == ctx.response_id
        observed: dict[str, JsonValue] = {} if row is None else {"status": row.status}
        return _verification(
            "create_alert", ok, missing="the alert is not stored", observed=observed
        )


class NotifyOperator:
    """``notify_operator``: record the notification, then hand it to the provider."""

    def __init__(self, provider: NotificationProvider, *, kind: str = "alert") -> None:
        self._provider = provider
        self._kind = kind

    @property
    def name(self) -> EffectName:
        """``notify_operator``."""
        return "notify_operator"

    async def execute(
        self, ctx: ResponseContext, repo: ResponseRepository, *, now: datetime, note: str
    ) -> EffectResult:
        """Record and deliver once; external delivery is simulated in dry-run."""
        identity = notification_id(ctx.response_id, self._kind, self._provider.name)
        subject = bounded(
            f"[ADIS {ctx.severity}] {ctx.action_type} for {ctx.target.target_id}"
            + (" (approval requested)" if self._kind == "approval_requested" else ""),
            MAX_SUBJECT,
        )
        body = bounded(f"{summary_of(ctx)}. {note} Response {ctx.response_id}.", MAX_BODY)
        created = await repo.record_notification(
            {
                "id": identity,
                "response_id": ctx.response_id,
                "alert_id": effect_record_id(ctx.response_id, "create_alert")
                if self._kind == "alert"
                else None,
                "kind": self._kind,
                "provider": self._provider.name,
                "subject": subject,
                "body": body,
                "status": "recorded",
            }
        )
        if not created:
            return EffectResult(
                effect="notify_operator",
                outcome="already_applied",
                dry_run=ctx.dry_run,
                reference=str(identity),
            )
        detail: dict[str, JsonValue] = {"provider": self._provider.name, "kind": self._kind}
        if self._provider.external and not external_delivery_allowed(dry_run=ctx.dry_run):
            await repo.set_notification_status(
                identity, status="simulated", delivered_at=None, external_reference=None
            )
            return EffectResult(
                effect="notify_operator",
                outcome="simulated",
                dry_run=True,
                reference=str(identity),
                detail=detail,
            )
        receipt = await self._provider.deliver(
            OutgoingNotification(
                notification_id=identity,
                response_id=ctx.response_id,
                kind=self._kind,
                subject=subject,
                body=body,
                trace_id=ctx.trace_id,
                host_id=ctx.target.target_id,
            )
        )
        if not receipt.delivered:
            raise TransientInfrastructureError("the notification provider did not accept it")
        await repo.set_notification_status(
            identity,
            status="delivered",
            delivered_at=now,
            external_reference=receipt.external_reference,
        )
        return EffectResult(
            effect="notify_operator",
            outcome="applied",
            dry_run=ctx.dry_run,
            reference=str(identity),
            detail=detail,
        )

    async def verify(self, ctx: ResponseContext, repo: ResponseRepository) -> VerificationResult:
        """The notification is recorded and was delivered (or simulated in dry-run)."""
        row = await repo.notification(
            notification_id(ctx.response_id, self._kind, self._provider.name)
        )
        ok = row is not None and row.status in {"delivered", "simulated"}
        observed: dict[str, JsonValue] = {} if row is None else {"status": row.status}
        return _verification(
            "notify_operator", ok, missing="the notification was not delivered", observed=observed
        )


class IncreaseMonitoring:
    """``increase_monitoring``: put the host under enhanced observation for a while."""

    @property
    def name(self) -> EffectName:
        """``increase_monitoring``."""
        return "increase_monitoring"

    async def execute(
        self, ctx: ResponseContext, repo: ResponseRepository, *, now: datetime, note: str
    ) -> EffectResult:
        """Record the monitoring request (an internal ADIS state change only)."""
        record_id = effect_record_id(ctx.response_id, "increase_monitoring")
        seconds = ctx.parameters.monitoring_seconds or 3_600
        created = await repo.request_monitoring(
            {
                "id": record_id,
                "response_id": ctx.response_id,
                "threat_id": ctx.threat_id,
                "host_id": ctx.target.target_id,
                "level": "enhanced",
                "reason": bounded(summary_of(ctx), 500),
                "status": "active",
                "starts_at": now,
                "expires_at": now + timedelta(seconds=seconds),
            }
        )
        return EffectResult(
            effect="increase_monitoring",
            outcome=_outcome(created),
            dry_run=ctx.dry_run,
            reference=str(record_id),
            detail={"monitoring_seconds": seconds},
        )

    async def verify(self, ctx: ResponseContext, repo: ResponseRepository) -> VerificationResult:
        """The request exists and is active."""
        row = await repo.monitoring_request(
            effect_record_id(ctx.response_id, "increase_monitoring")
        )
        ok = row is not None and row.status == "active"
        return _verification(
            "increase_monitoring", ok, missing="the monitoring request is not stored"
        )


class LabAction:
    """The gated effect of a high-impact action (see the module documentation)."""

    def __init__(self, lab: LabController, *, timeout_seconds: float) -> None:
        self._lab = lab
        self._timeout = timeout_seconds

    @property
    def controller(self) -> str:
        """The lab controller's name."""
        return self._lab.name

    async def _bounded(self, operation: Awaitable[T]) -> T:
        try:
            async with asyncio.timeout(self._timeout):
                return await operation
        except TimeoutError:
            raise LabUnavailableError("the lab controller did not answer in time") from None

    async def facet(self, ctx: ResponseContext) -> tuple[list[str], dict[str, JsonValue]]:
        """The target's controls of this action (the pre-state) and its observed summary."""
        state = await self._bounded(self._lab.describe(ctx.target.target_id))
        return state.facet(self._action(ctx)), state.summary()

    async def apply(
        self, permit: MutationPermit, ctx: ResponseContext, execution_id: str
    ) -> LabControl:
        """Place the control (idempotent on ``execution_id``)."""
        parameters = ctx.parameters.model_dump(mode="json", exclude_none=True)
        return await self._bounded(
            self._lab.apply(
                permit,
                action=self._action(ctx),
                target_id=ctx.target.target_id,
                execution_id=execution_id,
                parameters=parameters,
            )
        )

    async def verify(self, ctx: ResponseContext, execution_id: str) -> VerificationResult:
        """The control exists, is fully applied and is in force on the target."""
        control = await self._bounded(self._lab.find(execution_id))
        facet, summary = await self.facet(ctx)
        ok = control is not None and control.status == "applied" and execution_id in facet
        return _verification(
            cast(EffectName, ctx.action_type),
            ok,
            missing="the intended lab state was not observed",
            observed={
                "control": None if control is None else control.status,
                "in_force": execution_id in facet,
                "target": summary,
            },
        )

    async def remove(self, permit: MutationPermit, ctx: ResponseContext, execution_id: str) -> bool:
        """Remove this response's control (idempotent)."""
        return await self._bounded(
            self._lab.remove(
                permit,
                action=self._action(ctx),
                target_id=ctx.target.target_id,
                execution_id=execution_id,
            )
        )

    async def find(self, execution_id: str) -> LabControl | None:
        """The control, if it exists."""
        return await self._bounded(self._lab.find(execution_id))

    async def verify_rollback(
        self, ctx: ResponseContext, execution_id: str, pre_facet: list[str]
    ) -> VerificationResult:
        """This response's control is gone: the lab neither records it nor enforces it.

        A rollback undoes this response's change only. Other controls of the action on the
        target may have been placed or may have lapsed since the pre-state was captured
        (a temporary block expires; another response may then block again): they belong to
        other responses, are never removed here, and so do not decide whether this restore
        happened (ADIS-P4-005). They are recorded as evidence next to the pre-state.
        """
        control = await self.find(execution_id)
        facet, summary = await self.facet(ctx)
        ok = control is None and execution_id not in facet
        before = set(pre_facet)
        return _verification(
            cast(EffectName, ctx.action_type),
            ok,
            missing="this response's control is still present",
            observed={
                "control_present": control is not None,
                "facet": list(facet),
                "pre_state": _ids(before),
                "added_since": _ids(set(facet) - before - {execution_id}),
                "lapsed_since": _ids(before - set(facet)),
                "target": summary,
            },
        )

    @staticmethod
    def _action(ctx: ResponseContext) -> ControlAction:
        if ctx.action_type not in {"rate_limit", "deploy_honeypot", "block", "isolate"}:
            raise IntegrityError("not a lab action")  # pragma: no cover - plans forbid it
        return ctx.action_type
