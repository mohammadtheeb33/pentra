"""control plane: operator jobs, monitored network profiles and control worker reports

Revision ID: b3d71c5e9f20
Revises: 26057945f6eb

The operator console records administrator requests (training, model activation,
allowlisted service actions, telemetry sensors) in ``control_jobs``; a control worker on
the deployment host executes them and writes progress back. ``network_profiles`` holds
the networks an operator is authorized to monitor and their collector settings (never a
credential). ``control_workers`` keeps each worker's heartbeat and host report. The audit
journal gains the ``control_job`` and ``network`` resource types for those requests.

A job's request (kind, params, requester, reason, creation time) never changes: trigger
``guard_control_jobs`` rejects such updates and every delete, so the table doubles as the
journal of what was asked and by whom. Values are written out literally (no application
imports), like every revision.
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "b3d71c5e9f20"
down_revision: str | Sequence[str] | None = "26057945f6eb"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

TIMESTAMPTZ = sa.DateTime(timezone=True)
JOB_KINDS = (
    "('train_isolation_forest', 'train_autoencoder', 'learn_novelty_baseline', "
    "'check_novelty_drift', 'activate_model', 'retire_model', 'service_action', "
    "'start_sensor', 'stop_sensor')"
)
JOB_STATUSES = "('queued', 'running', 'succeeded', 'failed', 'cancelled')"
RESOURCES_WITH_MEMORY = "('response', 'approval', 'alert', 'configuration', 'immune_memory')"
RESOURCES_WITH_CONTROL = (
    "('response', 'approval', 'alert', 'configuration', 'immune_memory', 'control_job', 'network')"
)
SOURCE_KINDS = "('live_capture', 'netflow', 'syslog', 'pcap', 'windows_logs', 'log_files')"


def _ck(table: str, name: str, condition: str) -> sa.CheckConstraint:
    return sa.CheckConstraint(condition, name=op.f(f"ck_{table}_{name}"))


def upgrade() -> None:
    """Create the three control tables, the job guard and RLS."""
    j = "control_jobs"
    op.create_table(
        j,
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("kind", sa.String(32), nullable=False),
        sa.Column("params", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column("status", sa.String(16), server_default="queued", nullable=False),
        sa.Column("requested_by", sa.String(128), nullable=False),
        sa.Column("reason", sa.Text(), nullable=False),
        sa.Column("worker_id", sa.String(128), nullable=True),
        sa.Column("log", sa.Text(), server_default="", nullable=False),
        sa.Column("result", postgresql.JSONB(astext_type=sa.Text()), nullable=True),
        sa.Column("error", sa.String(500), nullable=True),
        sa.Column("cancel_requested_at", TIMESTAMPTZ, nullable=True),
        sa.Column("created_at", TIMESTAMPTZ, server_default=sa.text("now()"), nullable=False),
        sa.Column("started_at", TIMESTAMPTZ, nullable=True),
        sa.Column("finished_at", TIMESTAMPTZ, nullable=True),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_control_jobs")),
        _ck(j, "kind", f"kind IN {JOB_KINDS}"),
        _ck(j, "status", f"status IN {JOB_STATUSES}"),
        _ck(j, "params_object", "jsonb_typeof(params) = 'object'"),
        _ck(j, "result_object", "result IS NULL OR jsonb_typeof(result) = 'object'"),
        _ck(j, "reason_length", "char_length(reason) BETWEEN 10 AND 1000"),
        _ck(j, "log_length", "char_length(log) <= 65536"),
        _ck(
            j,
            "started_when_run",
            "(status = 'queued') = (started_at IS NULL) OR status = 'cancelled'",
        ),
        _ck(
            j,
            "finished_when_done",
            "(status IN ('succeeded', 'failed', 'cancelled')) = (finished_at IS NOT NULL)",
        ),
        schema="adis",
    )
    op.create_index("ix_control_jobs_status_created_at", j, ["status", "created_at"], schema="adis")
    op.create_index("ix_control_jobs_created_at", j, ["created_at"], schema="adis")

    n = "network_profiles"
    op.create_table(
        n,
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("name", sa.String(64), nullable=False),
        sa.Column("description", sa.String(500), server_default="", nullable=False),
        sa.Column("source_kind", sa.String(24), nullable=False),
        sa.Column("cidrs", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column("settings", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column("status", sa.String(16), server_default="active", nullable=False),
        sa.Column("authorized_by", sa.String(128), nullable=False),
        sa.Column("authorization_note", sa.Text(), nullable=False),
        sa.Column("created_at", TIMESTAMPTZ, server_default=sa.text("now()"), nullable=False),
        sa.Column("updated_at", TIMESTAMPTZ, server_default=sa.text("now()"), nullable=False),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_network_profiles")),
        _ck(n, "source_kind", f"source_kind IN {SOURCE_KINDS}"),
        _ck(n, "status", "status IN ('active', 'archived')"),
        _ck(n, "cidrs_array", "jsonb_typeof(cidrs) = 'array'"),
        _ck(n, "settings_object", "jsonb_typeof(settings) = 'object'"),
        _ck(n, "name_format", "name ~ '^[a-z0-9][a-z0-9-]{1,62}$'"),
        _ck(n, "authorization_note", "char_length(authorization_note) BETWEEN 10 AND 1000"),
        schema="adis",
    )
    op.create_index("uq_network_profiles_name", n, ["name"], unique=True, schema="adis")

    w = "control_workers"
    op.create_table(
        w,
        sa.Column("worker_id", sa.String(128), nullable=False),
        sa.Column("hostname", sa.String(255), nullable=False),
        sa.Column("started_at", TIMESTAMPTZ, nullable=False),
        sa.Column("heartbeat_at", TIMESTAMPTZ, nullable=False),
        sa.Column(
            "report",
            postgresql.JSONB(astext_type=sa.Text()),
            server_default=sa.text("'{}'::jsonb"),
            nullable=False,
        ),
        sa.PrimaryKeyConstraint("worker_id", name=op.f("pk_control_workers")),
        _ck(w, "report_object", "jsonb_typeof(report) = 'object'"),
        schema="adis",
    )

    for table in (j, n, w):
        op.execute(f"ALTER TABLE adis.{table} ENABLE ROW LEVEL SECURITY")
    audit_check = op.f("ck_audit_log_resource_type")
    op.drop_constraint(audit_check, "audit_log", schema="adis", type_="check")
    op.create_check_constraint(
        audit_check, "audit_log", f"resource_type IN {RESOURCES_WITH_CONTROL}", schema="adis"
    )
    op.execute(
        sa.text(
            """
            CREATE FUNCTION adis.guard_control_job() RETURNS trigger
            LANGUAGE plpgsql SET search_path = '' AS $$
            BEGIN
                IF TG_OP = 'DELETE' THEN
                    RAISE EXCEPTION 'control jobs are a journal and are never deleted'
                        USING ERRCODE = 'restrict_violation';
                END IF;
                IF NEW.id <> OLD.id OR NEW.kind <> OLD.kind OR NEW.params <> OLD.params
                   OR NEW.requested_by <> OLD.requested_by OR NEW.reason <> OLD.reason
                   OR NEW.created_at <> OLD.created_at THEN
                    RAISE EXCEPTION 'a control job request never changes'
                        USING ERRCODE = 'restrict_violation';
                END IF;
                IF OLD.status IN ('succeeded', 'failed', 'cancelled')
                   AND NEW.status <> OLD.status THEN
                    RAISE EXCEPTION 'a finished control job cannot change status'
                        USING ERRCODE = 'restrict_violation';
                END IF;
                RETURN NEW;
            END
            $$
            """
        )
    )
    op.execute(
        sa.text(
            "CREATE TRIGGER guard_control_jobs BEFORE UPDATE OR DELETE ON adis.control_jobs "
            "FOR EACH ROW EXECUTE FUNCTION adis.guard_control_job()"
        )
    )


def downgrade() -> None:
    """Remove this step's tables and guard; control audit entries must be removed first."""
    audit_check = op.f("ck_audit_log_resource_type")
    op.drop_constraint(audit_check, "audit_log", schema="adis", type_="check")
    op.create_check_constraint(
        audit_check, "audit_log", f"resource_type IN {RESOURCES_WITH_MEMORY}", schema="adis"
    )
    op.execute(sa.text("DROP TRIGGER IF EXISTS guard_control_jobs ON adis.control_jobs"))
    op.execute(sa.text("DROP FUNCTION IF EXISTS adis.guard_control_job()"))
    op.drop_table("control_workers", schema="adis")
    op.drop_index("uq_network_profiles_name", table_name="network_profiles", schema="adis")
    op.drop_table("network_profiles", schema="adis")
    op.drop_index("ix_control_jobs_created_at", table_name="control_jobs", schema="adis")
    op.drop_index("ix_control_jobs_status_created_at", table_name="control_jobs", schema="adis")
    op.drop_table("control_jobs", schema="adis")
