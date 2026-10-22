"""immune runtime: anomaly-threat links, policy decisions and clustering noise

Revision ID: 9c4e2b7a1d35
Revises: 1f2c3adc231c
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "9c4e2b7a1d35"
down_revision: str | Sequence[str] | None = "1f2c3adc231c"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

TIMESTAMPTZ = sa.DateTime(timezone=True)
APPEND_ONLY_TABLES = ("threat_anomalies", "policy_decisions", "cluster_noise")


def upgrade() -> None:
    """Add the Phase 3 runtime's append-only records (audit ADIS-P3-002, -003, -008)."""
    op.create_table(
        "threat_anomalies",
        sa.Column("anomaly_result_id", sa.Uuid(), nullable=False),
        sa.Column("threat_id", sa.Uuid(), nullable=False),
        sa.Column("relation", sa.String(16), nullable=False),
        sa.Column("created_at", TIMESTAMPTZ, server_default=sa.func.now(), nullable=False),
        sa.PrimaryKeyConstraint("anomaly_result_id", name=op.f("pk_threat_anomalies")),
        sa.ForeignKeyConstraint(
            ["anomaly_result_id"],
            ["adis.anomaly_results.id"],
            name=op.f("fk_threat_anomalies_anomaly_result_id_anomaly_results"),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["threat_id"],
            ["adis.threats.id"],
            name=op.f("fk_threat_anomalies_threat_id_threats"),
            ondelete="CASCADE",
        ),
        sa.CheckConstraint(
            "relation IN ('opened', 'joined')", name=op.f("ck_threat_anomalies_relation")
        ),
        schema="adis",
    )
    op.create_index(
        "ix_threat_anomalies_threat_id", "threat_anomalies", ["threat_id"], schema="adis"
    )

    op.create_table(
        "policy_decisions",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("anomaly_result_id", sa.Uuid(), nullable=False),
        sa.Column("threat_id", sa.Uuid(), nullable=True),
        sa.Column("host_id", sa.String(255), nullable=False),
        sa.Column("observed_at", TIMESTAMPTZ, nullable=False),
        sa.Column("policy_type", sa.String(16), nullable=False),
        sa.Column("role", sa.String(16), nullable=False),
        sa.Column("policy_version", sa.String(255), nullable=False),
        sa.Column("model_version_id", sa.Uuid(), nullable=True),
        sa.Column("decision", sa.String(32), nullable=False),
        sa.Column("disruptive", sa.Boolean(), nullable=False),
        sa.Column("execution", sa.String(32), server_default="recommendation_only", nullable=False),
        sa.Column("reason_codes", postgresql.JSONB(), nullable=False),
        sa.Column("constraint_violations", postgresql.JSONB(), nullable=False),
        sa.Column("state_version", sa.String(64), nullable=False),
        sa.Column("state", postgresql.JSONB(), nullable=False),
        sa.Column("trace_id", sa.String(32), nullable=False),
        sa.Column("created_at", TIMESTAMPTZ, server_default=sa.func.now(), nullable=False),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_policy_decisions")),
        sa.ForeignKeyConstraint(
            ["anomaly_result_id"],
            ["adis.anomaly_results.id"],
            name=op.f("fk_policy_decisions_anomaly_result_id_anomaly_results"),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["threat_id"],
            ["adis.threats.id"],
            name=op.f("fk_policy_decisions_threat_id_threats"),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["model_version_id"],
            ["adis.model_versions.id"],
            name=op.f("fk_policy_decisions_model_version_id_model_versions"),
            ondelete="RESTRICT",
        ),
        sa.CheckConstraint(
            "policy_type IN ('rule', 'dqn')", name=op.f("ck_policy_decisions_policy_type")
        ),
        sa.CheckConstraint(
            "role IN ('authoritative', 'shadow')", name=op.f("ck_policy_decisions_role")
        ),
        sa.CheckConstraint(
            "(policy_type = 'rule') = (role = 'authoritative')",
            name=op.f("ck_policy_decisions_rule_is_authoritative"),
        ),
        sa.CheckConstraint(
            "(policy_type = 'dqn') = (model_version_id IS NOT NULL)",
            name=op.f("ck_policy_decisions_dqn_model_version"),
        ),
        sa.CheckConstraint(
            "decision IN ('no_action', 'monitor', 'alert', 'rate_limit', 'deploy_honeypot', "
            "'block', 'isolate')",
            name=op.f("ck_policy_decisions_decision"),
        ),
        sa.CheckConstraint(
            "disruptive = (decision IN ('block', 'isolate', 'deploy_honeypot'))",
            name=op.f("ck_policy_decisions_disruptive"),
        ),
        sa.CheckConstraint(
            "execution = 'recommendation_only'",
            name=op.f("ck_policy_decisions_recommendation_only"),
        ),
        sa.CheckConstraint(
            "jsonb_typeof(reason_codes) = 'array'",
            name=op.f("ck_policy_decisions_reason_codes_array"),
        ),
        sa.CheckConstraint(
            "jsonb_typeof(constraint_violations) = 'array'",
            name=op.f("ck_policy_decisions_constraint_violations_array"),
        ),
        sa.CheckConstraint(
            "jsonb_typeof(state) = 'object'", name=op.f("ck_policy_decisions_state_object")
        ),
        schema="adis",
    )
    op.create_index(
        "uq_policy_decisions_anomaly_policy",
        "policy_decisions",
        ["anomaly_result_id", "policy_type", "policy_version"],
        unique=True,
        schema="adis",
    )
    op.create_index(
        "ix_policy_decisions_host_policy_observed",
        "policy_decisions",
        ["host_id", "policy_type", "observed_at"],
        schema="adis",
    )
    op.create_index(
        "ix_policy_decisions_threat_id",
        "policy_decisions",
        ["threat_id"],
        schema="adis",
        postgresql_where=sa.text("threat_id IS NOT NULL"),
    )

    op.create_table(
        "cluster_noise",
        sa.Column("run_id", sa.Uuid(), nullable=False),
        sa.Column("anomaly_result_id", sa.Uuid(), nullable=False),
        sa.PrimaryKeyConstraint("run_id", "anomaly_result_id", name=op.f("pk_cluster_noise")),
        sa.ForeignKeyConstraint(
            ["run_id"],
            ["adis.cluster_runs.id"],
            name=op.f("fk_cluster_noise_run_id_cluster_runs"),
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["anomaly_result_id"],
            ["adis.anomaly_results.id"],
            name=op.f("fk_cluster_noise_anomaly_result_id_anomaly_results"),
            ondelete="RESTRICT",
        ),
        schema="adis",
    )
    op.create_index(
        "ix_cluster_noise_anomaly_result_id", "cluster_noise", ["anomaly_result_id"], schema="adis"
    )

    for table in APPEND_ONLY_TABLES:
        op.execute(f"ALTER TABLE adis.{table} ENABLE ROW LEVEL SECURITY")
    op.execute(
        sa.text("""
        CREATE FUNCTION adis.guard_append_only() RETURNS trigger
        LANGUAGE plpgsql SET search_path = pg_catalog AS $$
        BEGIN
          RAISE EXCEPTION 'append-only record: % cannot be updated', TG_TABLE_NAME
            USING ERRCODE = '23514';
        END $$
    """)
    )
    for table in APPEND_ONLY_TABLES:
        op.execute(
            sa.text(
                f"CREATE TRIGGER guard_{table} BEFORE UPDATE ON adis.{table} "
                "FOR EACH ROW EXECUTE FUNCTION adis.guard_append_only()"
            )
        )


def downgrade() -> None:
    """Remove this step's tables and their trigger function."""
    op.drop_table("cluster_noise", schema="adis")
    op.drop_table("policy_decisions", schema="adis")
    op.drop_table("threat_anomalies", schema="adis")
    op.execute("DROP FUNCTION adis.guard_append_only()")
