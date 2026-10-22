"""create feature vectors

Revision ID: 8d71974ea3aa
Revises: 5b8e2c4f1a93
Create Date: 2026-09-26 22:00:00

Stores the per-event feature vectors of the streaming feature generator. Values are
written out literally (no application imports) so this revision keeps producing the same
schema when the models evolve. Row-level security is enabled without policies, like
every ADIS table.
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "8d71974ea3aa"
down_revision: str | Sequence[str] | None = "5b8e2c4f1a93"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

SCHEMA = "adis"
TIMESTAMPTZ = sa.DateTime(timezone=True)


def upgrade() -> None:
    """Apply this revision."""
    op.create_table(
        "feature_vectors",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("event_id", sa.Uuid(), nullable=False),
        sa.Column("host_id", sa.String(255), nullable=False),
        sa.Column("window_start", TIMESTAMPTZ, nullable=False),
        sa.Column("window_end", TIMESTAMPTZ, nullable=False),
        sa.Column("feature_schema_version", sa.String(16), nullable=False),
        sa.Column("features", postgresql.JSONB(), nullable=False),
        sa.Column("created_at", TIMESTAMPTZ, server_default=sa.func.now(), nullable=False),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_feature_vectors")),
        sa.UniqueConstraint(
            "event_id", "feature_schema_version", name=op.f("uq_feature_vectors_event_id")
        ),
        sa.CheckConstraint(
            "window_start < window_end", name=op.f("ck_feature_vectors_window_order")
        ),
        sa.CheckConstraint(
            "jsonb_typeof(features) = 'object'", name=op.f("ck_feature_vectors_features_object")
        ),
        schema=SCHEMA,
    )
    op.create_index(
        op.f("ix_feature_vectors_host_id_window_end"),
        "feature_vectors",
        ["host_id", "window_end"],
        schema=SCHEMA,
    )
    op.create_index(
        op.f("ix_feature_vectors_created_at_brin"),
        "feature_vectors",
        ["created_at"],
        schema=SCHEMA,
        postgresql_using="brin",
    )
    op.execute(sa.text(f"ALTER TABLE {SCHEMA}.feature_vectors ENABLE ROW LEVEL SECURITY"))


def downgrade() -> None:
    """Revert this revision."""
    op.drop_table("feature_vectors", schema=SCHEMA)
