"""Phase 4 records: responses, approvals and the records of the safe effects.

- ``response_actions``: one row per response (one per actionable authoritative decision
  and generation), the current state of its lifecycle. Its history is the audit log.
- ``response_approvals``: at most one human decision per response (append-only).
- ``defensive_events``: the ``log_event`` effect, the per-host security journal
  (append-only).
- ``alerts``: the ``create_alert`` effect, operator-facing; only acknowledgement changes.
- ``operator_notifications``: the ``notify_operator`` effect and approval requests, the
  internal inbox; only the delivery status changes.
- ``monitoring_requests``: the ``increase_monitoring`` effect, a host under enhanced
  observation until it expires.

CHECK constraints hold the invariants the state machine relies on (an approved human
response names its approver, a cancelled one says why, dry-run and safe responses are
never rolled back, finished responses have a completion time).
"""

from datetime import datetime
from typing import Any
from uuid import UUID

from sqlalchemy import (
    Boolean,
    CheckConstraint,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    func,
    text,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column

from packages.database.base import Base

ACTION_TYPE_CHECK = (
    "action_type IN ('monitor', 'alert', 'rate_limit', 'deploy_honeypot', 'block', 'isolate')"
)
HIGH_IMPACT_SQL = "('rate_limit', 'deploy_honeypot', 'block', 'isolate')"
STATUS_CHECK = (
    "status IN ('recommended', 'pending_approval', 'approved', 'executing', 'successful', "
    "'failed', 'rollback_pending', 'rolling_back', 'rolled_back', 'rollback_failed', "
    "'cancelled')"
)
WORK_STATUSES_SQL = (
    "('recommended', 'pending_approval', 'approved', 'executing', 'rollback_pending', "
    "'rolling_back')"
)
APPROVED_STATUSES_SQL = (
    "('approved', 'executing', 'successful', 'rollback_pending', 'rolling_back', "
    "'rolled_back', 'rollback_failed')"
)
ROLLBACK_STATUSES_SQL = "('rollback_pending', 'rolling_back', 'rolled_back', 'rollback_failed')"
FINISHED_STATUSES_SQL = "('successful', 'failed', 'cancelled', 'rolled_back', 'rollback_failed')"
SEVERITY_CHECK = "severity IN ('low', 'medium', 'high', 'critical')"


def _object(column: str, *, nullable: bool = False) -> str:
    check = f"jsonb_typeof({column}) = 'object'"
    return f"{column} IS NULL OR {check}" if nullable else check


class ResponseActionRecord(Base):
    """One response to an authoritative decision, and where it is in its lifecycle."""

    __tablename__ = "response_actions"
    __table_args__ = (
        CheckConstraint(ACTION_TYPE_CHECK, name="action_type"),
        CheckConstraint("impact IN ('safe', 'high')", name="impact"),
        CheckConstraint(
            f"(impact = 'high') = (action_type IN {HIGH_IMPACT_SQL})", name="impact_of_action"
        ),
        CheckConstraint("target_type = 'host'", name="target_type"),
        CheckConstraint(STATUS_CHECK, name="status"),
        CheckConstraint(
            "approval_mode IN ('automatic', 'human_required', 'disabled')", name="approval_mode"
        ),
        CheckConstraint("generation >= 1", name="generation"),
        CheckConstraint("attempts >= 0", name="attempts"),
        CheckConstraint(
            "status_reason IS NULL OR status_reason ~ '^[a-z_]{1,64}$'", name="status_reason"
        ),
        CheckConstraint(
            "status <> 'cancelled' OR status_reason IS NOT NULL", name="cancelled_has_reason"
        ),
        CheckConstraint(
            "status <> 'pending_approval' OR "
            "(approval_mode = 'human_required' AND expires_at IS NOT NULL)",
            name="pending_needs_human",
        ),
        CheckConstraint(
            "NOT (impact = 'high' AND approval_mode = 'human_required' "
            f"AND status IN {APPROVED_STATUSES_SQL}) "
            "OR (approved_by IS NOT NULL AND approved_at IS NOT NULL)",
            name="approval_recorded",
        ),
        CheckConstraint(
            f"NOT ((dry_run OR impact = 'safe') AND status IN {ROLLBACK_STATUSES_SQL})",
            name="rollback_only_real_high_impact",
        ),
        CheckConstraint(
            "status <> 'rollback_pending' OR rollback_requested_by IS NOT NULL",
            name="rollback_requested",
        ),
        CheckConstraint(
            f"status NOT IN {FINISHED_STATUSES_SQL} OR completed_at IS NOT NULL",
            name="finished_completed",
        ),
        CheckConstraint(_object("parameters"), name="parameters_object"),
        CheckConstraint(_object("plan"), name="plan_object"),
        CheckConstraint(_object("gate_report", nullable=True), name="gate_report_object"),
        CheckConstraint(_object("execution_result", nullable=True), name="execution_object"),
        CheckConstraint(_object("verification_result", nullable=True), name="verification_object"),
        CheckConstraint(_object("rollback_metadata", nullable=True), name="rollback_object"),
        CheckConstraint(_object("rollback_result", nullable=True), name="rollback_result_object"),
        CheckConstraint(_object("last_error", nullable=True), name="last_error_object"),
        CheckConstraint("idempotency_key ~ '^[a-f0-9]{64}$'", name="idempotency_key_format"),
        Index("uq_response_actions_decision_generation", "decision_id", "generation", unique=True),
        Index("uq_response_actions_idempotency_key", "idempotency_key", unique=True),
        Index(
            "ix_response_actions_work",
            "status",
            "updated_at",
            postgresql_where=text(f"status IN {WORK_STATUSES_SQL}"),
        ),
        Index("ix_response_actions_host_created", "host_id", "created_at"),
        Index(
            "ix_response_actions_target_action",
            "target_id",
            "action_type",
            postgresql_where=text("impact = 'high'"),
        ),
        Index(
            "ix_response_actions_threat_id",
            "threat_id",
            postgresql_where=text("threat_id IS NOT NULL"),
        ),
    )
    __mapper_args__ = {"eager_defaults": True}  # noqa: RUF012 - SQLAlchemy declarative API

    id: Mapped[UUID] = mapped_column(primary_key=True)
    decision_id: Mapped[UUID] = mapped_column(
        ForeignKey("adis.policy_decisions.id", ondelete="RESTRICT")
    )
    generation: Mapped[int] = mapped_column(Integer, server_default=text("1"))
    anomaly_result_id: Mapped[UUID] = mapped_column(
        ForeignKey("adis.anomaly_results.id", ondelete="RESTRICT")
    )
    threat_id: Mapped[UUID | None] = mapped_column(
        ForeignKey("adis.threats.id", ondelete="RESTRICT")
    )
    host_id: Mapped[str] = mapped_column(String(255))
    action_type: Mapped[str] = mapped_column(String(32))
    impact: Mapped[str] = mapped_column(String(8))
    target_type: Mapped[str] = mapped_column(String(16), server_default="host")
    target_id: Mapped[str] = mapped_column(String(255))
    status: Mapped[str] = mapped_column(String(32))
    status_reason: Mapped[str | None] = mapped_column(String(64))
    approval_mode: Mapped[str] = mapped_column(String(16))
    dry_run: Mapped[bool] = mapped_column(Boolean)
    lab_mode: Mapped[bool] = mapped_column(Boolean)
    requested_by: Mapped[str] = mapped_column(String(255))
    approved_by: Mapped[str | None] = mapped_column(String(255))
    approved_at: Mapped[datetime | None]
    expires_at: Mapped[datetime | None]
    rollback_requested_by: Mapped[str | None] = mapped_column(String(255))
    rollback_requested_at: Mapped[datetime | None]
    policy_version: Mapped[str] = mapped_column(String(255))
    config_version: Mapped[str] = mapped_column(String(64))
    idempotency_key: Mapped[str] = mapped_column(String(64))
    parameters: Mapped[dict[str, Any]] = mapped_column(JSONB)
    plan: Mapped[dict[str, Any]] = mapped_column(JSONB)
    gate_report: Mapped[dict[str, Any] | None] = mapped_column(JSONB(none_as_null=True))
    execution_result: Mapped[dict[str, Any] | None] = mapped_column(JSONB(none_as_null=True))
    verification_result: Mapped[dict[str, Any] | None] = mapped_column(JSONB(none_as_null=True))
    rollback_metadata: Mapped[dict[str, Any] | None] = mapped_column(JSONB(none_as_null=True))
    rollback_result: Mapped[dict[str, Any] | None] = mapped_column(JSONB(none_as_null=True))
    last_error: Mapped[dict[str, Any] | None] = mapped_column(JSONB(none_as_null=True))
    attempts: Mapped[int] = mapped_column(Integer, server_default=text("0"))
    trace_id: Mapped[str] = mapped_column(String(32))
    observed_at: Mapped[datetime]
    created_at: Mapped[datetime] = mapped_column(server_default=func.now())
    started_at: Mapped[datetime | None]
    completed_at: Mapped[datetime | None]
    updated_at: Mapped[datetime] = mapped_column(server_default=func.now())


class ResponseApprovalRecord(Base):
    """A human's decision on one response; at most one per response, never changed."""

    __tablename__ = "response_approvals"
    __table_args__ = (
        CheckConstraint("decision IN ('approved', 'rejected')", name="decision"),
        CheckConstraint("actor_role IN ('viewer', 'analyst', 'admin')", name="actor_role"),
        CheckConstraint("char_length(reason) BETWEEN 10 AND 1000", name="reason_length"),
        Index("uq_response_approvals_response_id", "response_id", unique=True),
    )
    __mapper_args__ = {"eager_defaults": True}  # noqa: RUF012 - SQLAlchemy declarative API

    id: Mapped[UUID] = mapped_column(primary_key=True)
    response_id: Mapped[UUID] = mapped_column(
        ForeignKey("adis.response_actions.id", ondelete="RESTRICT")
    )
    decision: Mapped[str] = mapped_column(String(16))
    actor_id: Mapped[str] = mapped_column(String(255))
    actor_role: Mapped[str] = mapped_column(String(16))
    reason: Mapped[str] = mapped_column(Text)
    policy_version: Mapped[str] = mapped_column(String(255))
    config_version: Mapped[str] = mapped_column(String(64))
    created_at: Mapped[datetime] = mapped_column(server_default=func.now())


class DefensiveEventRecord(Base):
    """``log_event``: what ADIS observed on a host and how it is responding (append-only)."""

    __tablename__ = "defensive_events"
    __table_args__ = (
        CheckConstraint(ACTION_TYPE_CHECK, name="action_type"),
        CheckConstraint(SEVERITY_CHECK, name="severity"),
        CheckConstraint("jsonb_typeof(reason_codes) = 'array'", name="reason_codes_array"),
        CheckConstraint(_object("context"), name="context_object"),
        Index("uq_defensive_events_response_id", "response_id", unique=True),
        Index("ix_defensive_events_host_observed", "host_id", "observed_at"),
    )
    __mapper_args__ = {"eager_defaults": True}  # noqa: RUF012 - SQLAlchemy declarative API

    id: Mapped[UUID] = mapped_column(primary_key=True)
    response_id: Mapped[UUID] = mapped_column(
        ForeignKey("adis.response_actions.id", ondelete="RESTRICT")
    )
    decision_id: Mapped[UUID] = mapped_column(
        ForeignKey("adis.policy_decisions.id", ondelete="RESTRICT")
    )
    threat_id: Mapped[UUID | None] = mapped_column(
        ForeignKey("adis.threats.id", ondelete="RESTRICT")
    )
    host_id: Mapped[str] = mapped_column(String(255))
    action_type: Mapped[str] = mapped_column(String(32))
    severity: Mapped[str] = mapped_column(String(16))
    summary: Mapped[str] = mapped_column(String(500))
    reason_codes: Mapped[list[str]] = mapped_column(JSONB)
    context: Mapped[dict[str, Any]] = mapped_column(JSONB)
    trace_id: Mapped[str] = mapped_column(String(32))
    observed_at: Mapped[datetime]
    created_at: Mapped[datetime] = mapped_column(server_default=func.now())


class AlertRecord(Base):
    """``create_alert``: an operator-facing alert for one response."""

    __tablename__ = "alerts"
    __table_args__ = (
        CheckConstraint(SEVERITY_CHECK, name="severity"),
        CheckConstraint("status IN ('open', 'acknowledged', 'resolved')", name="status"),
        CheckConstraint("jsonb_typeof(reason_codes) = 'array'", name="reason_codes_array"),
        CheckConstraint(
            "status = 'open' OR (acknowledged_at IS NOT NULL AND acknowledged_by IS NOT NULL)",
            name="acknowledgement_recorded",
        ),
        Index("uq_alerts_response_id", "response_id", unique=True),
        Index("ix_alerts_status_created", "status", "created_at"),
        Index("ix_alerts_host_created", "host_id", "created_at"),
    )
    __mapper_args__ = {"eager_defaults": True}  # noqa: RUF012 - SQLAlchemy declarative API

    id: Mapped[UUID] = mapped_column(primary_key=True)
    response_id: Mapped[UUID] = mapped_column(
        ForeignKey("adis.response_actions.id", ondelete="RESTRICT")
    )
    decision_id: Mapped[UUID] = mapped_column(
        ForeignKey("adis.policy_decisions.id", ondelete="RESTRICT")
    )
    threat_id: Mapped[UUID | None] = mapped_column(
        ForeignKey("adis.threats.id", ondelete="RESTRICT")
    )
    host_id: Mapped[str] = mapped_column(String(255))
    severity: Mapped[str] = mapped_column(String(16))
    title: Mapped[str] = mapped_column(String(200))
    summary: Mapped[str] = mapped_column(String(2000))
    reason_codes: Mapped[list[str]] = mapped_column(JSONB)
    status: Mapped[str] = mapped_column(String(16), server_default="open")
    trace_id: Mapped[str] = mapped_column(String(32))
    created_at: Mapped[datetime] = mapped_column(server_default=func.now())
    acknowledged_at: Mapped[datetime | None]
    acknowledged_by: Mapped[str | None] = mapped_column(String(255))


class OperatorNotificationRecord(Base):
    """``notify_operator`` and approval requests: the internal operator inbox."""

    __tablename__ = "operator_notifications"
    __table_args__ = (
        CheckConstraint("kind IN ('alert', 'approval_requested')", name="kind"),
        CheckConstraint(
            "status IN ('recorded', 'delivered', 'simulated', 'failed')", name="status"
        ),
        CheckConstraint(
            "status <> 'delivered' OR delivered_at IS NOT NULL", name="delivery_recorded"
        ),
        Index(
            "uq_operator_notifications_response_kind_provider",
            "response_id",
            "kind",
            "provider",
            unique=True,
        ),
        Index("ix_operator_notifications_created", "created_at"),
    )
    __mapper_args__ = {"eager_defaults": True}  # noqa: RUF012 - SQLAlchemy declarative API

    id: Mapped[UUID] = mapped_column(primary_key=True)
    response_id: Mapped[UUID] = mapped_column(
        ForeignKey("adis.response_actions.id", ondelete="RESTRICT")
    )
    alert_id: Mapped[UUID | None] = mapped_column(ForeignKey("adis.alerts.id", ondelete="RESTRICT"))
    kind: Mapped[str] = mapped_column(String(32))
    provider: Mapped[str] = mapped_column(String(32))
    subject: Mapped[str] = mapped_column(String(200))
    body: Mapped[str] = mapped_column(String(2000))
    status: Mapped[str] = mapped_column(String(16))
    external_reference: Mapped[str | None] = mapped_column(String(255))
    created_at: Mapped[datetime] = mapped_column(server_default=func.now())
    delivered_at: Mapped[datetime | None]


class MonitoringRequestRecord(Base):
    """``increase_monitoring``: a host under enhanced observation until ``expires_at``."""

    __tablename__ = "monitoring_requests"
    __table_args__ = (
        CheckConstraint("level = 'enhanced'", name="level"),
        CheckConstraint("status IN ('active', 'cancelled')", name="status"),
        CheckConstraint("expires_at > starts_at", name="window"),
        Index("uq_monitoring_requests_response_id", "response_id", unique=True),
        Index("ix_monitoring_requests_host_expires", "host_id", "expires_at"),
    )
    __mapper_args__ = {"eager_defaults": True}  # noqa: RUF012 - SQLAlchemy declarative API

    id: Mapped[UUID] = mapped_column(primary_key=True)
    response_id: Mapped[UUID] = mapped_column(
        ForeignKey("adis.response_actions.id", ondelete="RESTRICT")
    )
    threat_id: Mapped[UUID | None] = mapped_column(
        ForeignKey("adis.threats.id", ondelete="RESTRICT")
    )
    host_id: Mapped[str] = mapped_column(String(255))
    level: Mapped[str] = mapped_column(String(16), server_default="enhanced")
    reason: Mapped[str] = mapped_column(String(500))
    status: Mapped[str] = mapped_column(String(16), server_default="active")
    starts_at: Mapped[datetime]
    expires_at: Mapped[datetime]
    created_at: Mapped[datetime] = mapped_column(server_default=func.now())
