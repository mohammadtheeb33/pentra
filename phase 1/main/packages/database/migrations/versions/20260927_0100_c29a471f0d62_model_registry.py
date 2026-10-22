"""create the generic model registry and lifecycle journal

Revision ID: c29a471f0d62
Revises: 8d71974ea3aa
Create Date: 2026-09-27 01:00:00

Additive application-schema migration. Supabase Storage bucket/policies are owned by
the separate platform migration. SQL values are literal, never imported from models.
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "c29a471f0d62"
down_revision: str | Sequence[str] | None = "8d71974ea3aa"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

SCHEMA = "adis"
TIMESTAMPTZ = sa.DateTime(timezone=True)


def upgrade() -> None:
    """Add version metadata, database invariants and a private append-only journal."""
    op.create_table(
        "model_versions",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("model_name", sa.String(64), nullable=False),
        sa.Column("model_type", sa.String(64), nullable=False),
        sa.Column("version", sa.String(64), nullable=False),
        sa.Column("artifact_path", sa.String(256), nullable=True),
        sa.Column("artifact_bucket", sa.String(63), nullable=True),
        sa.Column("artifact_checksum", sa.String(64), nullable=True),
        sa.Column("feature_schema_version", sa.String(64), nullable=False),
        sa.Column("preprocessing_version", sa.String(64), nullable=False),
        sa.Column("training_dataset", postgresql.JSONB(), nullable=False),
        sa.Column("training_started_at", TIMESTAMPTZ, nullable=False),
        sa.Column("training_completed_at", TIMESTAMPTZ, nullable=True),
        sa.Column(
            "metrics", postgresql.JSONB(), server_default=sa.text("'{}'::jsonb"), nullable=False
        ),
        sa.Column("hyperparameters", postgresql.JSONB(), nullable=False),
        sa.Column(
            "metadata", postgresql.JSONB(), server_default=sa.text("'{}'::jsonb"), nullable=False
        ),
        sa.Column("status", sa.String(16), server_default="training", nullable=False),
        sa.Column("is_active", sa.Boolean(), server_default=sa.text("false"), nullable=False),
        sa.Column("validated_at", TIMESTAMPTZ, nullable=True),
        sa.Column("activated_at", TIMESTAMPTZ, nullable=True),
        sa.Column("created_at", TIMESTAMPTZ, server_default=sa.func.now(), nullable=False),
        sa.Column("updated_at", TIMESTAMPTZ, server_default=sa.func.now(), nullable=False),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_model_versions")),
        sa.UniqueConstraint(
            "model_type", "model_name", "version", name=op.f("uq_model_versions_model_type")
        ),
        sa.CheckConstraint(
            "model_type ~ '^[a-z][a-z0-9_]{0,63}$'", name=op.f("ck_model_versions_model_type")
        ),
        sa.CheckConstraint(
            "model_name ~ '^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$'",
            name=op.f("ck_model_versions_model_name"),
        ),
        sa.CheckConstraint(
            "version ~ '^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$'", name=op.f("ck_model_versions_version")
        ),
        sa.CheckConstraint(
            "status IN ('training', 'candidate', 'active', 'retired', 'failed')",
            name=op.f("ck_model_versions_status"),
        ),
        sa.CheckConstraint(
            "is_active = (status = 'active')", name=op.f("ck_model_versions_active_status")
        ),
        sa.CheckConstraint(
            "(artifact_path IS NULL AND artifact_checksum IS NULL AND artifact_bucket IS NULL) OR "
            "(artifact_path IS NOT NULL AND artifact_checksum ~ '^[a-f0-9]{64}$' AND "
            "artifact_bucket IS NOT NULL AND artifact_checksum IS NOT NULL AND "
            "training_completed_at IS NOT NULL)",
            name=op.f("ck_model_versions_artifact_fields"),
        ),
        sa.CheckConstraint(
            "status NOT IN ('candidate', 'active', 'retired') OR "
            "(artifact_checksum IS NOT NULL AND validated_at IS NOT NULL)",
            name=op.f("ck_model_versions_validated_status"),
        ),
        sa.CheckConstraint(
            "training_completed_at IS NULL OR training_completed_at >= training_started_at",
            name=op.f("ck_model_versions_training_order"),
        ),
        sa.CheckConstraint(
            "jsonb_typeof(training_dataset) = 'object' AND jsonb_typeof(metrics) = 'object' AND "
            "jsonb_typeof(hyperparameters) = 'object' AND jsonb_typeof(metadata) = 'object'",
            name=op.f("ck_model_versions_json_objects"),
        ),
        schema=SCHEMA,
    )
    op.create_index(
        "uq_model_versions_active_family",
        "model_versions",
        ["model_type"],
        unique=True,
        schema=SCHEMA,
        postgresql_where=sa.text("is_active"),
    )
    op.create_index(
        "ix_model_versions_identity_id",
        "model_versions",
        ["model_type", "model_name", "id"],
        schema=SCHEMA,
    )
    op.create_table(
        "model_version_events",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("version_id", sa.Uuid(), nullable=False),
        sa.Column("action", sa.String(64), nullable=False),
        sa.Column("from_status", sa.String(16), nullable=True),
        sa.Column("to_status", sa.String(16), nullable=False),
        sa.Column("actor", sa.String(128), nullable=False),
        sa.Column("reason", sa.String(512), nullable=False),
        sa.Column("created_at", TIMESTAMPTZ, server_default=sa.func.now(), nullable=False),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_model_version_events")),
        sa.ForeignKeyConstraint(
            ["version_id"],
            ["adis.model_versions.id"],
            ondelete="RESTRICT",
            name=op.f("fk_model_version_events_version_id_model_versions"),
        ),
        schema=SCHEMA,
    )
    op.create_index(
        "ix_model_version_events_version_id_id",
        "model_version_events",
        ["version_id", "id"],
        schema=SCHEMA,
    )
    for table in ("model_versions", "model_version_events"):
        op.execute(sa.text(f"ALTER TABLE {SCHEMA}.{table} ENABLE ROW LEVEL SECURITY"))
    # Guard immutable identities/artifacts even if a backend bypasses the repository.
    op.execute(
        sa.text("""
        CREATE FUNCTION adis.guard_model_version() RETURNS trigger
        LANGUAGE plpgsql SET search_path = pg_catalog AS $$
        BEGIN
          IF TG_OP = 'DELETE' THEN
            RAISE EXCEPTION 'model versions are auditable; retire instead' USING ERRCODE = '23514';
          END IF;
          IF ROW(OLD.id, OLD.model_type, OLD.model_name, OLD.version, OLD.created_at)
             IS DISTINCT FROM
             ROW(NEW.id, NEW.model_type, NEW.model_name, NEW.version, NEW.created_at) THEN
            RAISE EXCEPTION 'model identity is immutable' USING ERRCODE = '23514';
          END IF;
          IF OLD.artifact_checksum IS NOT NULL AND
             ROW(OLD.artifact_path, OLD.artifact_bucket, OLD.artifact_checksum,
                 OLD.feature_schema_version, OLD.preprocessing_version, OLD.training_dataset,
                 OLD.training_started_at, OLD.training_completed_at,
                 OLD.hyperparameters, OLD.metadata)
             IS DISTINCT FROM
             ROW(NEW.artifact_path, NEW.artifact_bucket, NEW.artifact_checksum,
                 NEW.feature_schema_version, NEW.preprocessing_version, NEW.training_dataset,
                 NEW.training_started_at, NEW.training_completed_at,
                 NEW.hyperparameters, NEW.metadata) THEN
            RAISE EXCEPTION 'sealed model metadata is immutable' USING ERRCODE = '23514';
          END IF;
          IF OLD.status <> 'training' AND OLD.metrics IS DISTINCT FROM NEW.metrics THEN
            RAISE EXCEPTION 'candidate evaluation is immutable' USING ERRCODE = '23514';
          END IF;
          IF OLD.status <> NEW.status AND NOT (
               (OLD.status = 'training' AND NEW.status IN ('candidate', 'failed')) OR
               (OLD.status = 'candidate' AND NEW.status IN ('active', 'failed')) OR
               (OLD.status = 'active' AND NEW.status = 'retired') OR
               (OLD.status = 'retired' AND NEW.status = 'active')) THEN
            RAISE EXCEPTION 'invalid model lifecycle transition' USING ERRCODE = '23514';
          END IF;
          NEW.updated_at = clock_timestamp();
          RETURN NEW;
        END $$
    """)
    )
    op.execute(
        sa.text(
            "CREATE TRIGGER guard_model_version BEFORE UPDATE OR DELETE ON adis.model_versions "
            "FOR EACH ROW EXECUTE FUNCTION adis.guard_model_version()"
        )
    )
    op.execute(
        sa.text("""
        CREATE FUNCTION adis.guard_model_version_event() RETURNS trigger
        LANGUAGE plpgsql SET search_path = pg_catalog AS $$
        BEGIN
          RAISE EXCEPTION 'model lifecycle journal is append only' USING ERRCODE = '23514';
        END $$
    """)
    )
    op.execute(
        sa.text(
            "CREATE TRIGGER guard_model_version_event BEFORE UPDATE OR DELETE "
            "ON adis.model_version_events "
            "FOR EACH ROW EXECUTE FUNCTION adis.guard_model_version_event()"
        )
    )


def downgrade() -> None:
    """Remove only Step 2.4 application tables; operators must export audit history first."""
    op.drop_table("model_version_events", schema=SCHEMA)
    op.drop_table("model_versions", schema=SCHEMA)
    op.execute(sa.text("DROP FUNCTION adis.guard_model_version_event()"))
    op.execute(sa.text("DROP FUNCTION adis.guard_model_version()"))
