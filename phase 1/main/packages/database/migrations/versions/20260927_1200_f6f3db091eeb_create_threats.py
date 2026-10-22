"""create threats and their security event membership

Revision ID: f6f3db091eeb
Revises: d8f7a6b5c4e3
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "f6f3db091eeb"
down_revision: str | Sequence[str] | None = "d8f7a6b5c4e3"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

TIMESTAMPTZ = sa.DateTime(timezone=True)


def upgrade() -> None:
    """Add private ``threats`` and ``threat_events`` with integrity guards."""
    op.create_table(
        "threats",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("first_event_id", sa.Uuid(), nullable=False),
        sa.Column("host_id", sa.String(255), nullable=False),
        sa.Column("threat_type", sa.String(64), nullable=False),
        sa.Column("status", sa.String(32), server_default="open", nullable=False),
        sa.Column("severity", sa.String(16), nullable=False),
        sa.Column("anomaly_score", sa.Float(), nullable=False),
        sa.Column("confidence", sa.Float(), nullable=False),
        sa.Column("first_seen", TIMESTAMPTZ, nullable=False),
        sa.Column("last_seen", TIMESTAMPTZ, nullable=False),
        sa.Column("event_count", sa.Integer(), nullable=False),
        sa.Column("cluster_id", sa.Uuid(), nullable=True),
        sa.Column("known_threat", sa.Boolean(), server_default=sa.text("false"), nullable=False),
        sa.Column(
            "metadata",
            postgresql.JSONB(),
            server_default=sa.text("'{}'::jsonb"),
            nullable=False,
        ),
        sa.Column("created_at", TIMESTAMPTZ, server_default=sa.func.now(), nullable=False),
        sa.Column("updated_at", TIMESTAMPTZ, server_default=sa.func.now(), nullable=False),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_threats")),
        sa.ForeignKeyConstraint(
            ["first_event_id"],
            ["adis.security_events.event_id"],
            name=op.f("fk_threats_first_event_id_security_events"),
            ondelete="RESTRICT",
        ),
        sa.CheckConstraint(
            "status IN ('open', 'investigating', 'contained', 'resolved', 'false_positive')",
            name=op.f("ck_threats_status"),
        ),
        sa.CheckConstraint(
            "severity IN ('info', 'low', 'medium', 'high', 'critical')",
            name=op.f("ck_threats_severity"),
        ),
        sa.CheckConstraint(
            "threat_type ~ '^[a-z][a-z0-9_.-]{0,63}$'", name=op.f("ck_threats_threat_type_format")
        ),
        sa.CheckConstraint(
            "anomaly_score BETWEEN 0 AND 1", name=op.f("ck_threats_anomaly_score_range")
        ),
        sa.CheckConstraint("confidence BETWEEN 0 AND 1", name=op.f("ck_threats_confidence_range")),
        sa.CheckConstraint("event_count >= 1", name=op.f("ck_threats_event_count_positive")),
        sa.CheckConstraint("first_seen <= last_seen", name=op.f("ck_threats_seen_order")),
        sa.CheckConstraint("updated_at >= created_at", name=op.f("ck_threats_update_order")),
        sa.CheckConstraint(
            "jsonb_typeof(metadata) = 'object'", name=op.f("ck_threats_metadata_object")
        ),
        schema="adis",
    )
    op.create_index("ix_threats_last_seen_id", "threats", ["last_seen", "id"], schema="adis")
    op.create_index(
        "ix_threats_status_last_seen_id",
        "threats",
        ["status", "last_seen", "id"],
        schema="adis",
    )
    op.create_index(
        "ix_threats_host_id_last_seen", "threats", ["host_id", "last_seen"], schema="adis"
    )
    op.create_index("ix_threats_first_event_id", "threats", ["first_event_id"], schema="adis")

    op.create_table(
        "threat_events",
        sa.Column("threat_id", sa.Uuid(), nullable=False),
        sa.Column("event_id", sa.Uuid(), nullable=False),
        sa.PrimaryKeyConstraint("threat_id", "event_id", name=op.f("pk_threat_events")),
        sa.ForeignKeyConstraint(
            ["threat_id"],
            ["adis.threats.id"],
            name=op.f("fk_threat_events_threat_id_threats"),
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["event_id"],
            ["adis.security_events.event_id"],
            name=op.f("fk_threat_events_event_id_security_events"),
            ondelete="RESTRICT",
        ),
        schema="adis",
    )
    op.create_index("ix_threat_events_event_id", "threat_events", ["event_id"], schema="adis")

    # Private tables: RLS without policies, like every ADIS table (no Data API access).
    op.execute("ALTER TABLE adis.threats ENABLE ROW LEVEL SECURITY")
    op.execute("ALTER TABLE adis.threat_events ENABLE ROW LEVEL SECURITY")

    # Guard identity and event aggregates even if a backend bypasses the repository.
    op.execute(
        sa.text("""
        CREATE FUNCTION adis.guard_threat() RETURNS trigger
        LANGUAGE plpgsql SET search_path = pg_catalog AS $$
        BEGIN
          IF ROW(OLD.id, OLD.first_event_id, OLD.host_id, OLD.created_at)
             IS DISTINCT FROM
             ROW(NEW.id, NEW.first_event_id, NEW.host_id, NEW.created_at) THEN
            RAISE EXCEPTION 'threat identity is immutable' USING ERRCODE = '23514';
          END IF;
          IF NEW.event_count < OLD.event_count
             OR NEW.first_seen > OLD.first_seen
             OR NEW.last_seen < OLD.last_seen THEN
            RAISE EXCEPTION 'threat event aggregates can only grow' USING ERRCODE = '23514';
          END IF;
          NEW.updated_at = greatest(clock_timestamp(), OLD.updated_at);
          RETURN NEW;
        END $$
    """)
    )
    op.execute(
        sa.text(
            "CREATE TRIGGER guard_threat BEFORE UPDATE ON adis.threats "
            "FOR EACH ROW EXECUTE FUNCTION adis.guard_threat()"
        )
    )


def downgrade() -> None:
    """Remove this step's tables and trigger function only."""
    op.drop_table("threat_events", schema="adis")
    op.drop_table("threats", schema="adis")
    op.execute("DROP FUNCTION adis.guard_threat()")
