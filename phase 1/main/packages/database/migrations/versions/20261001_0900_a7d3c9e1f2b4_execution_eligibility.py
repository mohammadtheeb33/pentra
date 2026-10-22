"""execution eligibility: ground-truth labels, detection calibrations, decision interlock

Revision ID: a7d3c9e1f2b4
Revises: 9c4e2b7a1d35

The pre-Phase-4 interlock. A response executor may act only on an authoritative decision
whose detection is calibrated against labelled events and whose evidence comes from
sources trusted for the host. Values are written out literally (no application imports),
like every revision.
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "a7d3c9e1f2b4"
down_revision: str | Sequence[str] | None = "9c4e2b7a1d35"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

TIMESTAMPTZ = sa.DateTime(timezone=True)
TABLES = ("event_labels", "detection_calibrations", "execution_eligibility")
ACTIVE_RESPONSES = "('rate_limit', 'deploy_honeypot', 'block', 'isolate')"


def upgrade() -> None:
    """Create the labels, calibrations and eligibility records and their guards."""
    op.create_table(
        "event_labels",
        sa.Column("event_id", sa.Uuid(), nullable=False),
        sa.Column("host_id", sa.String(255), nullable=False),
        sa.Column("label", sa.String(16), nullable=False),
        sa.Column("scenario", sa.String(64), nullable=False),
        sa.Column("source", sa.String(32), nullable=False),
        sa.Column("source_ref", sa.String(255), nullable=False),
        sa.Column("labelled_by", sa.String(255), nullable=False),
        sa.Column("created_at", TIMESTAMPTZ, server_default=sa.func.now(), nullable=False),
        sa.PrimaryKeyConstraint("event_id", name=op.f("pk_event_labels")),
        sa.CheckConstraint("label IN ('malicious', 'benign')", name=op.f("ck_event_labels_label")),
        sa.CheckConstraint(
            "source IN ('lab_scenario', 'analyst', 'dataset')", name=op.f("ck_event_labels_source")
        ),
        sa.CheckConstraint(
            "scenario ~ '^[a-z][a-z0-9_]{0,63}$'", name=op.f("ck_event_labels_scenario_format")
        ),
        sa.ForeignKeyConstraint(
            ["event_id"],
            ["adis.security_events.event_id"],
            name=op.f("fk_event_labels_event_id_security_events"),
            ondelete="RESTRICT",
        ),
        schema="adis",
    )
    op.create_index(
        "ix_event_labels_source_source_ref",
        "event_labels",
        ["source", "source_ref"],
        schema="adis",
    )

    op.create_table(
        "detection_calibrations",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("fusion_version", sa.String(255), nullable=False),
        sa.Column("model_versions", postgresql.JSONB(), nullable=False),
        sa.Column("environment", sa.String(32), nullable=False),
        sa.Column("calibration_version", sa.String(64), nullable=False),
        sa.Column("label_sources", postgresql.JSONB(), nullable=False),
        sa.Column("dataset_sha256", sa.String(64), nullable=False),
        sa.Column("benign_count", sa.Integer(), nullable=False),
        sa.Column("malicious_count", sa.Integer(), nullable=False),
        sa.Column("targets", postgresql.JSONB(), nullable=False),
        sa.Column("tiers", postgresql.JSONB(), nullable=False),
        sa.Column("status", sa.String(16), server_default="candidate", nullable=False),
        sa.Column("created_by", sa.String(255), nullable=False),
        sa.Column("created_at", TIMESTAMPTZ, server_default=sa.func.now(), nullable=False),
        sa.Column("approved_by", sa.String(255), nullable=True),
        sa.Column("approved_at", TIMESTAMPTZ, nullable=True),
        sa.Column("approval_reason", sa.Text(), nullable=True),
        sa.Column("retired_at", TIMESTAMPTZ, nullable=True),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_detection_calibrations")),
        sa.CheckConstraint(
            "status IN ('candidate', 'approved', 'retired')",
            name=op.f("ck_detection_calibrations_status"),
        ),
        sa.CheckConstraint(
            "environment IN ('lab', 'staging', 'production')",
            name=op.f("ck_detection_calibrations_environment"),
        ),
        sa.CheckConstraint(
            "benign_count >= 0 AND malicious_count >= 0",
            name=op.f("ck_detection_calibrations_counts"),
        ),
        sa.CheckConstraint(
            "dataset_sha256 ~ '^[a-f0-9]{64}$'",
            name=op.f("ck_detection_calibrations_dataset_sha256_format"),
        ),
        sa.CheckConstraint(
            "jsonb_typeof(model_versions) = 'object'",
            name=op.f("ck_detection_calibrations_versions_object"),
        ),
        sa.CheckConstraint(
            "jsonb_typeof(label_sources) = 'array'",
            name=op.f("ck_detection_calibrations_sources_array"),
        ),
        sa.CheckConstraint(
            "jsonb_typeof(targets) = 'object'",
            name=op.f("ck_detection_calibrations_targets_object"),
        ),
        sa.CheckConstraint(
            "jsonb_typeof(tiers) = 'object'", name=op.f("ck_detection_calibrations_tiers_object")
        ),
        sa.CheckConstraint(
            "status <> 'approved' OR (approved_at IS NOT NULL AND approved_by IS NOT NULL)",
            name=op.f("ck_detection_calibrations_approval_recorded"),
        ),
        sa.CheckConstraint(
            "status <> 'retired' OR retired_at IS NOT NULL",
            name=op.f("ck_detection_calibrations_retirement_recorded"),
        ),
        schema="adis",
    )
    op.create_index(
        "uq_detection_calibrations_approved",
        "detection_calibrations",
        ["fusion_version", "environment"],
        unique=True,
        schema="adis",
        postgresql_where=sa.text("status = 'approved'"),
    )

    op.create_table(
        "execution_eligibility",
        sa.Column("decision_id", sa.Uuid(), nullable=False),
        sa.Column("anomaly_result_id", sa.Uuid(), nullable=False),
        sa.Column("host_id", sa.String(255), nullable=False),
        sa.Column("decision", sa.String(32), nullable=False),
        sa.Column("eligible", sa.Boolean(), nullable=False),
        sa.Column("blockers", postgresql.JSONB(), nullable=False),
        sa.Column("calibration_id", sa.Uuid(), nullable=True),
        sa.Column("assessment_version", sa.String(64), nullable=False),
        sa.Column("evidence", postgresql.JSONB(), nullable=False),
        sa.Column("created_at", TIMESTAMPTZ, server_default=sa.func.now(), nullable=False),
        sa.PrimaryKeyConstraint("decision_id", name=op.f("pk_execution_eligibility")),
        sa.CheckConstraint(
            "decision IN ('no_action', 'monitor', 'alert', 'rate_limit', 'deploy_honeypot', "
            "'block', 'isolate')",
            name=op.f("ck_execution_eligibility_decision"),
        ),
        sa.CheckConstraint(
            "jsonb_typeof(blockers) = 'array'", name=op.f("ck_execution_eligibility_blockers_array")
        ),
        sa.CheckConstraint(
            "jsonb_typeof(evidence) = 'object'",
            name=op.f("ck_execution_eligibility_evidence_object"),
        ),
        sa.CheckConstraint(
            f"eligible = (jsonb_array_length(blockers) = 0 AND decision IN {ACTIVE_RESPONSES})",
            name=op.f("ck_execution_eligibility_eligible_without_blockers"),
        ),
        sa.CheckConstraint(
            "NOT eligible OR calibration_id IS NOT NULL",
            name=op.f("ck_execution_eligibility_eligible_calibrated"),
        ),
        sa.ForeignKeyConstraint(
            ["decision_id"],
            ["adis.policy_decisions.id"],
            name=op.f("fk_execution_eligibility_decision_id_policy_decisions"),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["anomaly_result_id"],
            ["adis.anomaly_results.id"],
            name=op.f("fk_execution_eligibility_anomaly_result_id_anomaly_results"),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["calibration_id"],
            ["adis.detection_calibrations.id"],
            name=op.f("fk_execution_eligibility_calibration_id_detection_calibrations"),
            ondelete="RESTRICT",
        ),
        schema="adis",
    )
    op.create_index(
        "ix_execution_eligibility_eligible",
        "execution_eligibility",
        ["created_at"],
        schema="adis",
        postgresql_where=sa.text("eligible"),
    )
    op.create_index(
        "ix_execution_eligibility_anomaly_result_id",
        "execution_eligibility",
        ["anomaly_result_id"],
        schema="adis",
    )

    for table in TABLES:
        op.execute(f"ALTER TABLE adis.{table} ENABLE ROW LEVEL SECURITY")
    # Labels and eligibility never change once written (the function comes from 9c4e2b7a1d35).
    for table in ("event_labels", "execution_eligibility"):
        op.execute(
            sa.text(
                f"CREATE TRIGGER guard_{table} BEFORE UPDATE ON adis.{table} "
                "FOR EACH ROW EXECUTE FUNCTION adis.guard_append_only()"
            )
        )
    # A calibration's measurements are sealed; only its lifecycle moves, and only forward.
    op.execute(
        sa.text("""
        CREATE FUNCTION adis.guard_detection_calibration() RETURNS trigger
        LANGUAGE plpgsql SET search_path = pg_catalog AS $$
        BEGIN
          IF (NEW.id, NEW.fusion_version, NEW.model_versions, NEW.environment,
              NEW.calibration_version, NEW.label_sources, NEW.dataset_sha256,
              NEW.benign_count, NEW.malicious_count, NEW.targets, NEW.tiers,
              NEW.created_by, NEW.created_at)
             IS DISTINCT FROM
             (OLD.id, OLD.fusion_version, OLD.model_versions, OLD.environment,
              OLD.calibration_version, OLD.label_sources, OLD.dataset_sha256,
              OLD.benign_count, OLD.malicious_count, OLD.targets, OLD.tiers,
              OLD.created_by, OLD.created_at) THEN
            RAISE EXCEPTION 'calibration measurements are immutable' USING ERRCODE = '23514';
          END IF;
          IF NOT ((OLD.status = NEW.status)
                  OR (OLD.status = 'candidate' AND NEW.status IN ('approved', 'retired'))
                  OR (OLD.status = 'approved' AND NEW.status = 'retired')) THEN
            RAISE EXCEPTION 'calibration status cannot move from % to %', OLD.status, NEW.status
              USING ERRCODE = '23514';
          END IF;
          IF OLD.approved_at IS NOT NULL AND (NEW.approved_at, NEW.approved_by, NEW.approval_reason)
             IS DISTINCT FROM (OLD.approved_at, OLD.approved_by, OLD.approval_reason) THEN
            RAISE EXCEPTION 'a recorded approval cannot change' USING ERRCODE = '23514';
          END IF;
          RETURN NEW;
        END $$
    """)
    )
    op.execute(
        sa.text(
            "CREATE TRIGGER guard_detection_calibration BEFORE UPDATE ON "
            "adis.detection_calibrations FOR EACH ROW "
            "EXECUTE FUNCTION adis.guard_detection_calibration()"
        )
    )


def downgrade() -> None:
    """Remove this step's tables and their guard function."""
    op.drop_table("execution_eligibility", schema="adis")
    op.drop_table("detection_calibrations", schema="adis")
    op.drop_table("event_labels", schema="adis")
    op.execute("DROP FUNCTION adis.guard_detection_calibration()")
