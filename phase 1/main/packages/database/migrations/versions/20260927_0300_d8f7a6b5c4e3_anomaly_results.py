"""create authoritative anomaly results and durable publication state

Revision ID: d8f7a6b5c4e3
Revises: c29a471f0d62
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "d8f7a6b5c4e3"
down_revision: str | Sequence[str] | None = "c29a471f0d62"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    """Add one private result/outbox table with immutable evidence and lineage FKs."""
    op.create_table(
        "anomaly_results",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("feature_vector_id", sa.Uuid(), nullable=False),
        sa.Column("event_id", sa.Uuid(), nullable=False),
        sa.Column("host_id", sa.String(255), nullable=False),
        sa.Column("feature_schema_version", sa.String(16), nullable=False),
        sa.Column("fusion_version", sa.String(129), nullable=False),
        sa.Column("if_score", sa.Float(), nullable=True),
        sa.Column("ae_score", sa.Float(), nullable=True),
        sa.Column("stat_score", sa.Float(), nullable=True),
        sa.Column("final_score", sa.Float(), nullable=False),
        sa.Column("confidence", sa.Float(), nullable=True),
        sa.Column("degraded", sa.Boolean(), nullable=False),
        sa.Column("missing_detectors", postgresql.JSONB(), nullable=False),
        sa.Column("reason_codes", postgresql.JSONB(), nullable=False),
        sa.Column("effective_weights", postgresql.JSONB(), nullable=False),
        sa.Column("model_versions", postgresql.JSONB(), nullable=False),
        sa.Column("payload", postgresql.JSONB(), nullable=False),
        sa.Column("trace_id", sa.String(32), nullable=False),
        sa.Column("producer", sa.String(255), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("published_at", sa.DateTime(timezone=True), nullable=True),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_anomaly_results")),
        sa.ForeignKeyConstraint(
            ["feature_vector_id"],
            ["adis.feature_vectors.id"],
            name=op.f("fk_anomaly_results_feature_vector_id_feature_vectors"),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["event_id"],
            ["adis.security_events.event_id"],
            name=op.f("fk_anomaly_results_event_id_security_events"),
            ondelete="RESTRICT",
        ),
        sa.UniqueConstraint(
            "feature_vector_id", "fusion_version", name=op.f("uq_anomaly_results_feature_vector_id")
        ),
        sa.CheckConstraint(
            "if_score BETWEEN 0 AND 1", name=op.f("ck_anomaly_results_if_score_range")
        ),
        sa.CheckConstraint(
            "ae_score BETWEEN 0 AND 1", name=op.f("ck_anomaly_results_ae_score_range")
        ),
        sa.CheckConstraint(
            "stat_score BETWEEN 0 AND 1", name=op.f("ck_anomaly_results_stat_score_range")
        ),
        sa.CheckConstraint(
            "final_score BETWEEN 0 AND 1", name=op.f("ck_anomaly_results_final_score_range")
        ),
        sa.CheckConstraint(
            "confidence IS NULL", name=op.f("ck_anomaly_results_no_unfounded_confidence")
        ),
        sa.CheckConstraint(
            "jsonb_typeof(payload) = 'object'", name=op.f("ck_anomaly_results_payload_object")
        ),
        sa.CheckConstraint(
            "jsonb_typeof(missing_detectors) = 'array'",
            name=op.f("ck_anomaly_results_missing_array"),
        ),
        sa.CheckConstraint(
            "jsonb_typeof(reason_codes) = 'array'", name=op.f("ck_anomaly_results_reasons_array")
        ),
        sa.CheckConstraint(
            "jsonb_typeof(effective_weights) = 'object'",
            name=op.f("ck_anomaly_results_weights_object"),
        ),
        sa.CheckConstraint(
            "jsonb_typeof(model_versions) = 'object'",
            name=op.f("ck_anomaly_results_versions_object"),
        ),
        sa.CheckConstraint(
            "published_at IS NULL OR published_at >= created_at",
            name=op.f("ck_anomaly_results_delivery_order"),
        ),
        schema="adis",
    )
    op.create_index(
        "ix_anomaly_results_host_id_created_at",
        "anomaly_results",
        ["host_id", "created_at"],
        schema="adis",
    )
    op.create_index(
        "ix_anomaly_results_created_at_brin",
        "anomaly_results",
        ["created_at"],
        schema="adis",
        postgresql_using="brin",
    )
    op.execute("ALTER TABLE adis.anomaly_results ENABLE ROW LEVEL SECURITY")
    op.create_index(
        "ix_anomaly_results_pending",
        "anomaly_results",
        ["created_at", "id"],
        schema="adis",
        postgresql_where=sa.text("published_at IS NULL"),
    )
    op.execute("""
        CREATE FUNCTION adis.protect_anomaly_result() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN
            IF (to_jsonb(NEW) - 'published_at') IS DISTINCT FROM (to_jsonb(OLD) - 'published_at')
               OR (OLD.published_at IS NOT NULL
                   AND NEW.published_at IS DISTINCT FROM OLD.published_at)
            THEN RAISE EXCEPTION 'anomaly evidence and completed delivery are immutable'; END IF;
            RETURN NEW;
        END $$;
    """)
    op.execute("""
        CREATE TRIGGER anomaly_result_immutable BEFORE UPDATE ON adis.anomaly_results
        FOR EACH ROW EXECUTE FUNCTION adis.protect_anomaly_result();
    """)


def downgrade() -> None:
    """Remove this step's table and trigger function only."""
    op.drop_table("anomaly_results", schema="adis")
    op.execute("DROP FUNCTION adis.protect_anomaly_result()")
