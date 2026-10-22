"""Persistence of responses, approvals and safe-effect records; repositories never commit.

The response engine reads authoritative decisions through :meth:`pending_decisions` (an
anti-join on the partial index ``ix_policy_decisions_actionable``), creates one response
per decision and generation (``ON CONFLICT DO NOTHING``), claims work with ``FOR UPDATE
SKIP LOCKED``, and changes a response only with a compare-and-set on its status and
attempt count (:meth:`update_if`), so two workers can never both apply a transition. Every
effect record is inserted with ``ON CONFLICT DO NOTHING`` on its response-derived id, so a
repeated effect inserts nothing.
"""

from collections.abc import Collection, Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any, Final
from uuid import UUID

from sqlalchemy import and_, func, select, text, update
from sqlalchemy.dialects.postgresql import insert

from packages.database.models import (
    AlertRecord,
    DefensiveEventRecord,
    ExecutionEligibilityRecord,
    MonitoringRequestRecord,
    OperatorNotificationRecord,
    PolicyDecisionRecord,
    ResponseActionRecord,
    ResponseApprovalRecord,
    ThreatAnomalyRecord,
    ThreatRecord,
)
from packages.database.repository import Repository

MAX_BATCH: Final = 1_000
LIVE_CONTROL_STATUSES: Final = ("executing", "rollback_pending", "rolling_back")
"""A real response in one of these is changing its target right now (a conflict). Controls
already in force are read from the lab itself when a response executes."""


@dataclass(frozen=True, slots=True)
class PendingDecision:
    """An authoritative actionable decision without a response, with its verdict."""

    decision_id: UUID
    anomaly_result_id: UUID
    threat_id: UUID | None
    host_id: str
    decision: str
    policy_type: str
    role: str
    execution: str
    policy_version: str
    reason_codes: list[str]
    state: dict[str, Any]
    observed_at: datetime
    trace_id: str
    created_at: datetime
    eligible: bool | None
    blockers: list[str] | None
    calibration_id: UUID | None


class ResponseRepository(Repository[ResponseActionRecord]):
    """Responses and the records of their effects."""

    model = ResponseActionRecord

    # --- intake -----------------------------------------------------------------------

    async def pending_decisions(self, limit: int) -> list[PendingDecision]:
        """Authoritative rule decisions with something to do and no response yet, oldest first.

        ``no_action`` and shadow (DQN) decisions are never returned. The eligibility
        verdict is joined when it exists (``None`` for decisions older than the interlock).
        """
        if not 1 <= limit <= MAX_BATCH:
            raise ValueError(f"limit must be between 1 and {MAX_BATCH}")
        decisions = PolicyDecisionRecord
        rows = (
            await self.session.execute(
                select(
                    decisions,
                    ExecutionEligibilityRecord.eligible,
                    ExecutionEligibilityRecord.blockers,
                    ExecutionEligibilityRecord.calibration_id,
                )
                .outerjoin(
                    ExecutionEligibilityRecord,
                    ExecutionEligibilityRecord.decision_id == decisions.id,
                )
                .outerjoin(
                    ResponseActionRecord,
                    and_(
                        ResponseActionRecord.decision_id == decisions.id,
                        ResponseActionRecord.generation == 1,
                    ),
                )
                .where(
                    decisions.policy_type == "rule",
                    decisions.decision != "no_action",
                    ResponseActionRecord.id.is_(None),
                )
                .order_by(decisions.created_at, decisions.id)
                .limit(limit)
            )
        ).all()
        return [
            PendingDecision(
                decision_id=row[0].id,
                anomaly_result_id=row[0].anomaly_result_id,
                threat_id=row[0].threat_id,
                host_id=row[0].host_id,
                decision=row[0].decision,
                policy_type=row[0].policy_type,
                role=row[0].role,
                execution=row[0].execution,
                policy_version=row[0].policy_version,
                reason_codes=list(row[0].reason_codes),
                state=dict(row[0].state),
                observed_at=row[0].observed_at,
                trace_id=row[0].trace_id,
                created_at=row[0].created_at,
                eligible=row[1],
                blockers=None if row[2] is None else list(row[2]),
                calibration_id=row[3],
            )
            for row in rows
        ]

    async def create(self, values: Mapping[str, Any]) -> bool:
        """Insert a response unless its decision and generation already have one."""
        inserted = (
            await self.session.execute(
                insert(ResponseActionRecord)
                .values(**values)
                # No conflict target (ADIS-P45-001): the id and the idempotency key derive
                # from the decision, so a racing insert may collide on any unique index.
                .on_conflict_do_nothing()
                .returning(ResponseActionRecord.id)
            )
        ).scalar_one_or_none()
        return inserted is not None

    # --- work -------------------------------------------------------------------------

    async def claim(
        self,
        statuses: Sequence[str],
        limit: int,
        *,
        stale_for: timedelta | None = None,
        expired: bool = False,
        exclude: Collection[UUID] = (),
    ) -> list[ResponseActionRecord]:
        """Lock up to ``limit`` responses in ``statuses`` that no other worker holds.

        Optionally only those not updated for ``stale_for`` (stuck work), or whose
        ``expires_at`` has passed (expired approvals), both by the database's clock;
        ``exclude`` skips responses already handled in this cycle.
        """
        if not 1 <= limit <= MAX_BATCH:
            raise ValueError(f"limit must be between 1 and {MAX_BATCH}")
        statement = select(ResponseActionRecord).where(ResponseActionRecord.status.in_(statuses))
        if stale_for is not None:
            statement = statement.where(ResponseActionRecord.updated_at < func.now() - stale_for)
        if expired:
            statement = statement.where(ResponseActionRecord.expires_at < func.now())
        if exclude:
            statement = statement.where(ResponseActionRecord.id.not_in(list(exclude)))
        statement = (
            statement.order_by(ResponseActionRecord.updated_at, ResponseActionRecord.id)
            .limit(limit)
            .with_for_update(skip_locked=True)
        )
        return list((await self.session.execute(statement)).scalars())

    async def locked(self, response_id: UUID) -> ResponseActionRecord | None:
        """A response, locked for this transaction (waits for another holder)."""
        return (
            await self.session.execute(
                select(ResponseActionRecord)
                .where(ResponseActionRecord.id == response_id)
                .with_for_update()
            )
        ).scalar_one_or_none()

    async def update_if(
        self, response_id: UUID, *, status: str, attempts: int, values: Mapping[str, Any]
    ) -> bool:
        """Apply ``values`` only if the response is still in ``status`` at ``attempts``.

        ``attempts`` is the fencing token: a worker whose claim another one took over (the
        count moved) cannot record anything. ``updated_at`` is always refreshed.
        """
        result = await self.session.execute(
            update(ResponseActionRecord)
            .where(
                ResponseActionRecord.id == response_id,
                ResponseActionRecord.status == status,
                ResponseActionRecord.attempts == attempts,
            )
            .values(**values, updated_at=func.now())
            .returning(ResponseActionRecord.id)
        )
        return result.scalar_one_or_none() is not None

    async def eligibility(self, decision_id: UUID) -> ExecutionEligibilityRecord | None:
        """The immune engine's eligibility verdict on a decision, if any."""
        return await self.session.get(ExecutionEligibilityRecord, decision_id)

    async def decision(self, decision_id: UUID) -> PolicyDecisionRecord | None:
        """The decision a response was made from."""
        return await self.session.get(PolicyDecisionRecord, decision_id)

    async def threat_status(self, threat_id: UUID) -> str | None:
        """The current status of a threat (``None`` if it does not exist)."""
        return (
            await self.session.execute(
                select(ThreatRecord.status).where(ThreatRecord.id == threat_id)
            )
        ).scalar_one_or_none()

    async def lock_target(self, target_id: str, action: str) -> None:
        """Serialize execution claims of ``action`` on ``target_id`` until the transaction ends.

        Two workers claiming two responses of the same action on the same target would
        otherwise both find no conflicting control, each reading before the other commits
        its claim (ADIS-P4-004). Holding this transaction-scoped advisory lock while the
        claim reads its preconditions makes the second claim see the first one.
        """
        await self.session.execute(
            text("SELECT pg_advisory_xact_lock(hashtextextended(:key, 0))"),
            {"key": f"adis.response.target:{target_id}:{action}"},
        )

    async def live_controls(self, target_id: str, action: str, *, excluding: UUID) -> int:
        """Other real responses of ``action`` on ``target_id`` that are changing it now."""
        count = (
            await self.session.execute(
                select(func.count())
                .select_from(ResponseActionRecord)
                .where(
                    ResponseActionRecord.target_id == target_id,
                    ResponseActionRecord.action_type == action,
                    ResponseActionRecord.impact == "high",
                    ResponseActionRecord.dry_run.is_(False),
                    ResponseActionRecord.status.in_(LIVE_CONTROL_STATUSES),
                    ResponseActionRecord.id != excluding,
                )
            )
        ).scalar_one()
        return int(count)

    # --- safe effects -----------------------------------------------------------------

    async def _insert_once(self, model: type[Any], values: Mapping[str, Any]) -> bool:
        inserted = (
            await self.session.execute(
                insert(model)
                .values(**values)
                .on_conflict_do_nothing(index_elements=["id"])
                .returning(model.id)
            )
        ).scalar_one_or_none()
        return inserted is not None

    async def record_defensive_event(self, values: Mapping[str, Any]) -> bool:
        """``log_event``: insert the response's defensive event once."""
        return await self._insert_once(DefensiveEventRecord, values)

    async def create_alert(self, values: Mapping[str, Any]) -> bool:
        """``create_alert``: insert the response's alert once."""
        return await self._insert_once(AlertRecord, values)

    async def record_notification(self, values: Mapping[str, Any]) -> bool:
        """``notify_operator``: insert a notification once (per response, kind, provider)."""
        return await self._insert_once(OperatorNotificationRecord, values)

    async def request_monitoring(self, values: Mapping[str, Any]) -> bool:
        """``increase_monitoring``: insert the response's monitoring request once."""
        return await self._insert_once(MonitoringRequestRecord, values)

    async def set_notification_status(
        self,
        notification_id: UUID,
        *,
        status: str,
        delivered_at: datetime | None,
        external_reference: str | None,
    ) -> None:
        """Record a notification's delivery."""
        await self.session.execute(
            update(OperatorNotificationRecord)
            .where(OperatorNotificationRecord.id == notification_id)
            .values(status=status, delivered_at=delivered_at, external_reference=external_reference)
        )

    async def defensive_event(self, record_id: UUID) -> DefensiveEventRecord | None:
        """A defensive event by id."""
        return await self.session.get(DefensiveEventRecord, record_id)

    async def alert(self, alert_id: UUID, *, for_update: bool = False) -> AlertRecord | None:
        """An alert by id (optionally locked)."""
        statement = select(AlertRecord).where(AlertRecord.id == alert_id)
        if for_update:
            statement = statement.with_for_update()
        return (await self.session.execute(statement)).scalar_one_or_none()

    async def notification(self, notification_id: UUID) -> OperatorNotificationRecord | None:
        """A notification by id."""
        return await self.session.get(OperatorNotificationRecord, notification_id)

    async def monitoring_request(self, record_id: UUID) -> MonitoringRequestRecord | None:
        """A monitoring request by id."""
        return await self.session.get(MonitoringRequestRecord, record_id)

    async def acknowledge_alert(self, alert_id: UUID, *, actor: str, at: datetime) -> None:
        """Mark an open alert acknowledged."""
        await self.session.execute(
            update(AlertRecord)
            .where(AlertRecord.id == alert_id, AlertRecord.status == "open")
            .values(status="acknowledged", acknowledged_at=at, acknowledged_by=actor)
        )

    # --- approvals --------------------------------------------------------------------

    async def record_approval(self, values: Mapping[str, Any]) -> bool:
        """Insert the response's human decision; ``False`` if one is already recorded."""
        inserted = (
            await self.session.execute(
                insert(ResponseApprovalRecord)
                .values(**values)
                .on_conflict_do_nothing(index_elements=["response_id"])
                .returning(ResponseApprovalRecord.id)
            )
        ).scalar_one_or_none()
        return inserted is not None

    async def approval_for(self, response_id: UUID) -> ResponseApprovalRecord | None:
        """The human decision recorded for a response, if any."""
        return (
            await self.session.execute(
                select(ResponseApprovalRecord).where(
                    ResponseApprovalRecord.response_id == response_id
                )
            )
        ).scalar_one_or_none()

    # --- reads ------------------------------------------------------------------------

    async def listing(
        self, *, status: str | None = None, limit: int = 50
    ) -> list[ResponseActionRecord]:
        """The most recent responses, optionally in one status."""
        if not 1 <= limit <= MAX_BATCH:
            raise ValueError(f"limit must be between 1 and {MAX_BATCH}")
        statement = select(ResponseActionRecord)
        if status is not None:
            statement = statement.where(ResponseActionRecord.status == status)
        statement = statement.order_by(
            ResponseActionRecord.created_at.desc(), ResponseActionRecord.id.desc()
        ).limit(limit)
        return list((await self.session.execute(statement)).scalars())

    async def count_by_status(self) -> dict[str, int]:
        """How many responses are in each status."""
        rows = (
            await self.session.execute(
                select(ResponseActionRecord.status, func.count()).group_by(
                    ResponseActionRecord.status
                )
            )
        ).all()
        return {row[0]: int(row[1]) for row in rows}

    async def lineage(self, response_id: UUID) -> dict[str, Any] | None:
        """The chain behind a response, from the security event to its records."""
        response = await self.session.get(ResponseActionRecord, response_id)
        if response is None:
            return None
        decision = await self.session.get(PolicyDecisionRecord, response.decision_id)
        link = await self.session.get(ThreatAnomalyRecord, response.anomaly_result_id)
        approval = await self.approval_for(response_id)
        state = {} if decision is None else dict(decision.state)
        return {
            "security_event_id": state.get("event_id"),
            "feature_vector_id": state.get("feature_vector_id"),
            "anomaly_result_id": str(response.anomaly_result_id),
            "threat_id": None if response.threat_id is None else str(response.threat_id),
            "threat_relation": None if link is None else link.relation,
            "decision_id": str(response.decision_id),
            "response_id": str(response.id),
            "approval_id": None if approval is None else str(approval.id),
            "trace_id": response.trace_id,
        }
