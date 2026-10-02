"""response engine: responses, approvals, safe-effect records and the audit log

Revision ID: b8e1f4c2d7a9
Revises: a7d3c9e1f2b4

Phase 4. Responses to authoritative decisions, their human approvals, the records of the
safe effects (defensive events, alerts, operator notifications, monitoring requests) and
the append-only audit trail. Also the partial index the response engine's intake reads
``policy_decisions`` through. Values are written out literally (no application imports),
like every revision.
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "b8e1f4c2d7a9"
down_revision: str | Sequence[str] | None = "a7d3c9e1f2b4"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

TIMESTAMPTZ = sa.DateTime(timezone=True)
TABLES = (
    "response_actions",
    "response_approvals",
    "defensive_events",
    "alerts",
    "operator_notifications",
    "monitoring_requests",
    "audit_log",
)
APPEND_ONLY = ("response_approvals", "defensive_events")
ACTION_TYPE_CHECK = (
    "action_type IN ('monitor', 'alert', 'rate_limit', 'deploy_honeypot', 'block', 'isolate')"
)
HIGH_IMPACT_SQL = "('rate_limit', 'deploy_honeypot', 'block', 'isolate')"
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


def _ck(table: str, name: str, condition: str) -> sa.CheckConstraint:
    return sa.CheckConstraint(condition, name=op.f(f"ck_{table}_{name}"))


def _fk(table: str, column: str, target: str) -> sa.ForeignKeyConstraint:
    referred = target.split(".")[0]
    return sa.ForeignKeyConstraint(
        [column],
        [f"adis.{target}"],
        name=op.f(f"fk_{table}_{column}_{referred}"),
        ondelete="RESTRICT",
    )


def upgrade() -> None:
    """Create the Phase 4 tables, their guards and the intake index."""
    op.create_index(
        "ix_policy_decisions_actionable",
        "policy_decisions",
        ["created_at", "id"],
        schema="adis",
        postgresql_where=sa.text("policy_type = 'rule' AND decision <> 'no_action'"),
    )

    t = "response_actions"
    op.create_table(
        t,
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("decision_id", sa.Uuid(), nullable=False),
        sa.Column("generation", sa.Integer(), server_default=sa.text("1"), nullable=False),
        sa.Column("anomaly_result_id", sa.Uuid(), nullable=False),
        sa.Column("threat_id", sa.Uuid(), nullable=True),
        sa.Column("host_id", sa.String(255), nullable=False),
        sa.Column("action_type", sa.String(32), nullable=False),
        sa.Column("impact", sa.String(8), nullable=False),
        sa.Column("target_type", sa.String(16), server_default="host", nullable=False),
        sa.Column("target_id", sa.String(255), nullable=False),
        sa.Column("status", sa.String(32), nullable=False),
        sa.Column("status_reason", sa.String(64), nullable=True),
        sa.Column("approval_mode", sa.String(16), nullable=False),
        sa.Column("dry_run", sa.Boolean(), nullable=False),
        sa.Column("lab_mode", sa.Boolean(), nullable=False),
        sa.Column("requested_by", sa.String(255), nullable=False),
        sa.Column("approved_by", sa.String(255), nullable=True),
        sa.Column("approved_at", TIMESTAMPTZ, nullable=True),
        sa.Column("expires_at", TIMESTAMPTZ, nullable=True),
        sa.Column("rollback_requested_by", sa.String(255), nullable=True),
        sa.Column("rollback_requested_at", TIMESTAMPTZ, nullable=True),
        sa.Column("policy_version", sa.String(255), nullable=False),
        sa.Column("config_version", sa.String(64), nullable=False),
        sa.Column("idempotency_key", sa.String(64), nullable=False),
        sa.Column("parameters", postgresql.JSONB(), nullable=False),
        sa.Column("plan", postgresql.JSONB(), nullable=False),
        sa.Column("gate_report", postgresql.JSONB(), nullable=True),
        sa.Column("execution_result", postgresql.JSONB(), nullable=True),
        sa.Column("verification_result", postgresql.JSONB(), nullable=True),
        sa.Column("rollback_metadata", postgresql.JSONB(), nullable=True),
        sa.Column("rollback_result", postgresql.JSONB(), nullable=True),
        sa.Column("last_error", postgresql.JSONB(), nullable=True),
        sa.Column("attempts", sa.Integer(), server_default=sa.text("0"), nullable=False),
        sa.Column("trace_id", sa.String(32), nullable=False),
        sa.Column("observed_at", TIMESTAMPTZ, nullable=False),
        sa.Column("created_at", TIMESTAMPTZ, server_default=sa.func.now(), nullable=False),
        sa.Column("started_at", TIMESTAMPTZ, nullable=True),
        sa.Column("completed_at", TIMESTAMPTZ, nullable=True),
        sa.Column("updated_at", TIMESTAMPTZ, server_default=sa.func.now(), nullable=False),
        sa.PrimaryKeyConstraint("id", name=op.f(f"pk_{t}")),
        _fk(t, "decision_id", "policy_decisions.id"),
        _fk(t, "anomaly_result_id", "anomaly_results.id"),
        _fk(t, "threat_id", "threats.id"),
        _ck(t, "action_type", ACTION_TYPE_CHECK),
        _ck(t, "impact", "impact IN ('safe', 'high')"),
        _ck(t, "impact_of_action", f"(impact = 'high') = (action_type IN {HIGH_IMPACT_SQL})"),
        _ck(t, "target_type", "target_type = 'host'"),
        _ck(
            t,
            "status",
            "status IN ('recommended', 'pending_approval', 'approved', 'executing', "
            "'successful', 'failed', 'rollback_pending', 'rolling_back', 'rolled_back', "
            "'rollback_failed', 'cancelled')",
        ),
        _ck(t, "approval_mode", "approval_mode IN ('automatic', 'human_required', 'disabled')"),
        _ck(t, "generation", "generation >= 1"),
        _ck(t, "attempts", "attempts >= 0"),
        _ck(t, "status_reason", "status_reason IS NULL OR status_reason ~ '^[a-z_]{1,64}$'"),
        _ck(t, "cancelled_has_reason", "status <> 'cancelled' OR status_reason IS NOT NULL"),
        _ck(
            t,
            "pending_needs_human",
            "status <> 'pending_approval' OR "
            "(approval_mode = 'human_required' AND expires_at IS NOT NULL)",
        ),
        _ck(
            t,
            "approval_recorded",
            "NOT (impact = 'high' AND approval_mode = 'human_required' "
            f"AND status IN {APPROVED_STATUSES_SQL}) "
            "OR (approved_by IS NOT NULL AND approved_at IS NOT NULL)",
        ),
        _ck(
            t,
            "rollback_only_real_high_impact",
            f"NOT ((dry_run OR impact = 'safe') AND status IN {ROLLBACK_STATUSES_SQL})",
        ),
        _ck(
            t,
            "rollback_requested",
            "status <> 'rollback_pending' OR rollback_requested_by IS NOT NULL",
        ),
        _ck(
            t,
            "finished_completed",
            f"status NOT IN {FINISHED_STATUSES_SQL} OR completed_at IS NOT NULL",
        ),
        _ck(t, "parameters_object", _object("parameters")),
        _ck(t, "plan_object", _object("plan")),
        _ck(t, "gate_report_object", _object("gate_report", nullable=True)),
        _ck(t, "execution_object", _object("execution_result", nullable=True)),
        _ck(t, "verification_object", _object("verification_result", nullable=True)),
        _ck(t, "rollback_object", _object("rollback_metadata", nullable=True)),
        _ck(t, "rollback_result_object", _object("rollback_result", nullable=True)),
        _ck(t, "last_error_object", _object("last_error", nullable=True)),
        _ck(t, "idempotency_key_format", "idempotency_key ~ '^[a-f0-9]{64}$'"),
        schema="adis",
    )
    op.create_index(
        "uq_response_actions_decision_generation",
        t,
        ["decision_id", "generation"],
        unique=True,
        schema="adis",
    )
    op.create_index(
        "uq_response_actions_idempotency_key", t, ["idempotency_key"], unique=True, schema="adis"
    )
    op.create_index(
        "ix_response_actions_work",
        t,
        ["status", "updated_at"],
        schema="adis",
        postgresql_where=sa.text(f"status IN {WORK_STATUSES_SQL}"),
    )
    op.create_index("ix_response_actions_host_created", t, ["host_id", "created_at"], schema="adis")
    op.create_index(
        "ix_response_actions_target_action",
        t,
        ["target_id", "action_type"],
        schema="adis",
        postgresql_where=sa.text("impact = 'high'"),
    )
    op.create_index(
        "ix_response_actions_threat_id",
        t,
        ["threat_id"],
        schema="adis",
        postgresql_where=sa.text("threat_id IS NOT NULL"),
    )

    t = "response_approvals"
    op.create_table(
        t,
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("response_id", sa.Uuid(), nullable=False),
        sa.Column("decision", sa.String(16), nullable=False),
        sa.Column("actor_id", sa.String(255), nullable=False),
        sa.Column("actor_role", sa.String(16), nullable=False),
        sa.Column("reason", sa.Text(), nullable=False),
        sa.Column("policy_version", sa.String(255), nullable=False),
        sa.Column("config_version", sa.String(64), nullable=False),
        sa.Column("created_at", TIMESTAMPTZ, server_default=sa.func.now(), nullable=False),
        sa.PrimaryKeyConstraint("id", name=op.f(f"pk_{t}")),
        _fk(t, "response_id", "response_actions.id"),
        _ck(t, "decision", "decision IN ('approved', 'rejected')"),
        _ck(t, "actor_role", "actor_role IN ('viewer', 'analyst', 'admin')"),
        _ck(t, "reason_length", "char_length(reason) BETWEEN 10 AND 1000"),
        schema="adis",
    )
    op.create_index(
        "uq_response_approvals_response_id", t, ["response_id"], unique=True, schema="adis"
    )

    t = "defensive_events"
    op.create_table(
        t,
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("response_id", sa.Uuid(), nullable=False),
        sa.Column("decision_id", sa.Uuid(), nullable=False),
        sa.Column("threat_id", sa.Uuid(), nullable=True),
        sa.Column("host_id", sa.String(255), nullable=False),
        sa.Column("action_type", sa.String(32), nullable=False),
        sa.Column("severity", sa.String(16), nullable=False),
        sa.Column("summary", sa.String(500), nullable=False),
        sa.Column("reason_codes", postgresql.JSONB(), nullable=False),
        sa.Column("context", postgresql.JSONB(), nullable=False),
        sa.Column("trace_id", sa.String(32), nullable=False),
        sa.Column("observed_at", TIMESTAMPTZ, nullable=False),
        sa.Column("created_at", TIMESTAMPTZ, server_default=sa.func.now(), nullable=False),
        sa.PrimaryKeyConstraint("id", name=op.f(f"pk_{t}")),
        _fk(t, "response_id", "response_actions.id"),
        _fk(t, "decision_id", "policy_decisions.id"),
        _fk(t, "threat_id", "threats.id"),
        _ck(t, "action_type", ACTION_TYPE_CHECK),
        _ck(t, "severity", SEVERITY_CHECK),
        _ck(t, "reason_codes_array", "jsonb_typeof(reason_codes) = 'array'"),
        _ck(t, "context_object", _object("context")),
        schema="adis",
    )
    op.create_index(
        "uq_defensive_events_response_id", t, ["response_id"], unique=True, schema="adis"
    )
    op.create_index(
        "ix_defensive_events_host_observed", t, ["host_id", "observed_at"], schema="adis"
    )

    t = "alerts"
    op.create_table(
        t,
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("response_id", sa.Uuid(), nullable=False),
        sa.Column("decision_id", sa.Uuid(), nullable=False),
        sa.Column("threat_id", sa.Uuid(), nullable=True),
        sa.Column("host_id", sa.String(255), nullable=False),
        sa.Column("severity", sa.String(16), nullable=False),
        sa.Column("title", sa.String(200), nullable=False),
        sa.Column("summary", sa.String(2000), nullable=False),
        sa.Column("reason_codes", postgresql.JSONB(), nullable=False),
        sa.Column("status", sa.String(16), server_default="open", nullable=False),
        sa.Column("trace_id", sa.String(32), nullable=False),
        sa.Column("created_at", TIMESTAMPTZ, server_default=sa.func.now(), nullable=False),
        sa.Column("acknowledged_at", TIMESTAMPTZ, nullable=True),
        sa.Column("acknowledged_by", sa.String(255), nullable=True),
        sa.PrimaryKeyConstraint("id", name=op.f(f"pk_{t}")),
        _fk(t, "response_id", "response_actions.id"),
        _fk(t, "decision_id", "policy_decisions.id"),
        _fk(t, "threat_id", "threats.id"),
        _ck(t, "severity", SEVERITY_CHECK),
        _ck(t, "status", "status IN ('open', 'acknowledged', 'resolved')"),
        _ck(t, "reason_codes_array", "jsonb_typeof(reason_codes) = 'array'"),
        _ck(
            t,
            "acknowledgement_recorded",
            "status = 'open' OR (acknowledged_at IS NOT NULL AND acknowledged_by IS NOT NULL)",
        ),
        schema="adis",
    )
    op.create_index("uq_alerts_response_id", t, ["response_id"], unique=True, schema="adis")
    op.create_index("ix_alerts_status_created", t, ["status", "created_at"], schema="adis")
    op.create_index("ix_alerts_host_created", t, ["host_id", "created_at"], schema="adis")

    t = "operator_notifications"
    op.create_table(
        t,
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("response_id", sa.Uuid(), nullable=False),
        sa.Column("alert_id", sa.Uuid(), nullable=True),
        sa.Column("kind", sa.String(32), nullable=False),
        sa.Column("provider", sa.String(32), nullable=False),
        sa.Column("subject", sa.String(200), nullable=False),
        sa.Column("body", sa.String(2000), nullable=False),
        sa.Column("status", sa.String(16), nullable=False),
        sa.Column("external_reference", sa.String(255), nullable=True),
        sa.Column("created_at", TIMESTAMPTZ, server_default=sa.func.now(), nullable=False),
        sa.Column("delivered_at", TIMESTAMPTZ, nullable=True),
        sa.PrimaryKeyConstraint("id", name=op.f(f"pk_{t}")),
        _fk(t, "response_id", "response_actions.id"),
        _fk(t, "alert_id", "alerts.id"),
        _ck(t, "kind", "kind IN ('alert', 'approval_requested')"),
        _ck(t, "status", "status IN ('recorded', 'delivered', 'simulated', 'failed')"),
        _ck(t, "delivery_recorded", "status <> 'delivered' OR delivered_at IS NOT NULL"),
        schema="adis",
    )
    op.create_index(
        "uq_operator_notifications_response_kind_provider",
        t,
        ["response_id", "kind", "provider"],
        unique=True,
        schema="adis",
    )
    op.create_index("ix_operator_notifications_created", t, ["created_at"], schema="adis")

    t = "monitoring_requests"
    op.create_table(
        t,
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("response_id", sa.Uuid(), nullable=False),
        sa.Column("threat_id", sa.Uuid(), nullable=True),
        sa.Column("host_id", sa.String(255), nullable=False),
        sa.Column("level", sa.String(16), server_default="enhanced", nullable=False),
        sa.Column("reason", sa.String(500), nullable=False),
        sa.Column("status", sa.String(16), server_default="active", nullable=False),
        sa.Column("starts_at", TIMESTAMPTZ, nullable=False),
        sa.Column("expires_at", TIMESTAMPTZ, nullable=False),
        sa.Column("created_at", TIMESTAMPTZ, server_default=sa.func.now(), nullable=False),
        sa.PrimaryKeyConstraint("id", name=op.f(f"pk_{t}")),
        _fk(t, "response_id", "response_actions.id"),
        _fk(t, "threat_id", "threats.id"),
        _ck(t, "level", "level = 'enhanced'"),
        _ck(t, "status", "status IN ('active', 'cancelled')"),
        _ck(t, "window", "expires_at > starts_at"),
        schema="adis",
    )
    op.create_index(
        "uq_monitoring_requests_response_id", t, ["response_id"], unique=True, schema="adis"
    )
    op.create_index(
        "ix_monitoring_requests_host_expires", t, ["host_id", "expires_at"], schema="adis"
    )

    t = "audit_log"
    op.create_table(
        t,
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("seq", sa.BigInteger(), sa.Identity(always=True), nullable=False),
        sa.Column("occurred_at", TIMESTAMPTZ, server_default=sa.func.now(), nullable=False),
        sa.Column("actor_type", sa.String(16), nullable=False),
        sa.Column("actor_id", sa.String(255), nullable=False),
        sa.Column("event_type", sa.String(64), nullable=False),
        sa.Column("resource_type", sa.String(32), nullable=False),
        sa.Column("resource_id", sa.String(128), nullable=False),
        sa.Column("request_id", sa.String(128), nullable=True),
        sa.Column("trace_id", sa.String(32), nullable=True),
        sa.Column("threat_id", sa.Uuid(), nullable=True),
        sa.Column("decision_id", sa.Uuid(), nullable=True),
        sa.Column("response_id", sa.Uuid(), nullable=True),
        sa.Column("host_id", sa.String(255), nullable=True),
        sa.Column("before_state", postgresql.JSONB(), nullable=True),
        sa.Column("after_state", postgresql.JSONB(), nullable=True),
        sa.Column("metadata", postgresql.JSONB(), nullable=False),
        sa.Column("config_version", sa.String(64), nullable=True),
        sa.PrimaryKeyConstraint("id", name=op.f(f"pk_{t}")),
        _ck(t, "actor_type", "actor_type IN ('system', 'operator')"),
        _ck(t, "actor_consistent", "(actor_type = 'system') = (actor_id LIKE 'system:%')"),
        _ck(t, "event_type_format", "event_type ~ '^[a-z_]+\\.[a-z_]+$'"),
        _ck(
            t,
            "resource_type",
            "resource_type IN ('response', 'approval', 'alert', 'configuration')",
        ),
        _ck(t, "before_object", "before_state IS NULL OR jsonb_typeof(before_state) = 'object'"),
        _ck(t, "after_object", "after_state IS NULL OR jsonb_typeof(after_state) = 'object'"),
        _ck(t, "metadata_object", "jsonb_typeof(metadata) = 'object'"),
        schema="adis",
    )
    op.create_index("uq_audit_log_seq", t, ["seq"], unique=True, schema="adis")
    op.create_index(
        "ix_audit_log_response_seq",
        t,
        ["response_id", "seq"],
        schema="adis",
        postgresql_where=sa.text("response_id IS NOT NULL"),
    )
    op.create_index(
        "ix_audit_log_event_type_occurred", t, ["event_type", "occurred_at"], schema="adis"
    )
    op.create_index(
        "ix_audit_log_trace_id",
        t,
        ["trace_id"],
        schema="adis",
        postgresql_where=sa.text("trace_id IS NOT NULL"),
    )
    op.create_index(
        "ix_audit_log_decision_id",
        t,
        ["decision_id"],
        schema="adis",
        postgresql_where=sa.text("decision_id IS NOT NULL"),
    )

    for table in TABLES:
        op.execute(f"ALTER TABLE adis.{table} ENABLE ROW LEVEL SECURITY")
    # Approvals and defensive events never change (the function comes from 9c4e2b7a1d35).
    for table in (*APPEND_ONLY, "audit_log"):
        op.execute(
            sa.text(
                f"CREATE TRIGGER guard_{table} BEFORE UPDATE ON adis.{table} "
                "FOR EACH ROW EXECUTE FUNCTION adis.guard_append_only()"
            )
        )
    # Audit entries are never deleted, except by an explicit, session-scoped retention job.
    op.execute(
        sa.text("""
        CREATE FUNCTION adis.guard_audit_log_removal() RETURNS trigger
        LANGUAGE plpgsql SET search_path = pg_catalog AS $$
        BEGIN
          IF coalesce(current_setting('adis.audit_retention', true), '') = 'on' THEN
            RETURN OLD;  -- a row-level DELETE proceeds; TRUNCATE ignores the value
          END IF;
          RAISE EXCEPTION 'append-only audit log: % is not allowed', TG_OP
            USING ERRCODE = '23514';
        END $$
    """)
    )
    op.execute(
        sa.text(
            "CREATE TRIGGER guard_audit_log_delete BEFORE DELETE ON adis.audit_log "
            "FOR EACH ROW EXECUTE FUNCTION adis.guard_audit_log_removal()"
        )
    )
    op.execute(
        sa.text(
            "CREATE TRIGGER guard_audit_log_truncate BEFORE TRUNCATE ON adis.audit_log "
            "FOR EACH STATEMENT EXECUTE FUNCTION adis.guard_audit_log_removal()"
        )
    )


def downgrade() -> None:
    """Remove this step's tables, the guard function and the intake index."""
    op.drop_table("audit_log", schema="adis")
    op.execute("DROP FUNCTION adis.guard_audit_log_removal()")
    op.drop_table("monitoring_requests", schema="adis")
    op.drop_table("operator_notifications", schema="adis")
    op.drop_table("alerts", schema="adis")
    op.drop_table("defensive_events", schema="adis")
    op.drop_table("response_approvals", schema="adis")
    op.drop_table("response_actions", schema="adis")
    op.drop_index(
        "ix_policy_decisions_actionable",
        table_name="policy_decisions",
        schema="adis",
        postgresql_where=sa.text("policy_type = 'rule' AND decision <> 'no_action'"),
    )
