"""feature state: completeness of vectors and the overflow gaps of rolling state

Revision ID: 7b2e9d4f6a31
Revises: 4d7e2a9c1b58

Phase 2 development Step 2.10-c (docs/PHASE2_DEVELOPMENT_PLAN.md). A scope's rolling
state holds at most ``FEATURE_GENERATOR_STATE_MAX_RECORDS`` events; beyond it events are
dropped and the vectors whose windows may miss one are **incomplete**:

* ``feature_vectors.state_complete`` is false for them (true for every existing row: the
  state had no limit), and ``feature_vectors.ingest`` holds the scope's exact one-minute
  ingest counters at that event, which no limit affects (Degraded Detection). Fusion,
  training and calibration never use an incomplete vector's features for models.
* ``feature_state_gaps`` records each period a scope lost completeness: when it started
  and ended, how many events were dropped, and how it recovered (``compacted``: every
  dropped event aged out of every window; ``rebuilt``: the state was rebuilt from
  ``security_events``).

Values are written out literally (no application imports), like every revision.
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects.postgresql import JSONB

revision: str = "7b2e9d4f6a31"
down_revision: str | Sequence[str] | None = "4d7e2a9c1b58"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

TIMESTAMPTZ = sa.DateTime(timezone=True)


def upgrade() -> None:
    """Add vector completeness and the gap journal."""
    v = "feature_vectors"
    op.add_column(
        v,
        sa.Column("state_complete", sa.Boolean(), server_default=sa.text("true"), nullable=False),
        schema="adis",
    )
    op.add_column(v, sa.Column("ingest", JSONB(), nullable=True), schema="adis")
    op.create_check_constraint(
        op.f("ck_feature_vectors_ingest_of_incomplete"),
        v,
        "(state_complete AND ingest IS NULL) OR "
        "(NOT state_complete AND ingest IS NOT NULL AND jsonb_typeof(ingest) = 'object')",
        schema="adis",
    )

    g = "feature_state_gaps"
    op.create_table(
        g,
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("network_id", sa.Uuid(), nullable=True),
        sa.Column("host_id", sa.String(255), nullable=False),
        sa.Column("started_at", TIMESTAMPTZ, nullable=False),
        sa.Column("ended_at", TIMESTAMPTZ, nullable=True),
        sa.Column("dropped_events", sa.BigInteger(), nullable=False),
        sa.Column("recovery", sa.String(16), nullable=True),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_feature_state_gaps")),
        sa.ForeignKeyConstraint(
            ["network_id"],
            ["adis.network_profiles.id"],
            name=op.f("fk_feature_state_gaps_network_id_network_profiles"),
        ),
        sa.CheckConstraint(
            "recovery IS NULL OR recovery IN ('compacted', 'rebuilt')",
            name=op.f("ck_feature_state_gaps_recovery"),
        ),
        sa.CheckConstraint(
            "(ended_at IS NULL) = (recovery IS NULL) "
            "AND (ended_at IS NULL OR ended_at >= started_at)",
            name=op.f("ck_feature_state_gaps_closed"),
        ),
        sa.CheckConstraint("dropped_events >= 0", name=op.f("ck_feature_state_gaps_dropped")),
        schema="adis",
    )
    op.create_index(
        "ix_feature_state_gaps_network_id_started_at",
        g,
        ["network_id", "started_at"],
        schema="adis",
    )
    op.create_index(
        "ix_feature_state_gaps_open",
        g,
        ["host_id"],
        schema="adis",
        postgresql_where=sa.text("ended_at IS NULL"),
    )
    op.execute("ALTER TABLE adis.feature_state_gaps ENABLE ROW LEVEL SECURITY")


def downgrade() -> None:
    """Remove the gap journal and vector completeness."""
    op.drop_table("feature_state_gaps", schema="adis")
    v = "feature_vectors"
    op.drop_constraint(
        op.f("ck_feature_vectors_ingest_of_incomplete"), v, schema="adis", type_="check"
    )
    op.drop_column(v, "ingest", schema="adis")
    op.drop_column(v, "state_complete", schema="adis")
