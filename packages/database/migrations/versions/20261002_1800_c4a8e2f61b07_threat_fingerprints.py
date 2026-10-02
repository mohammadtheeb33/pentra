"""threat fingerprints: deterministic, versioned behavior fingerprints of threats

Revision ID: c4a8e2f61b07
Revises: b8e1f4c2d7a9

Phase 5, step 5.1. One fingerprint per threat and scheme (type and version), computed
from the threat's opening anomaly, with the normalized input it was computed from.
Append-only. Values are written out literally (no application imports), like every
revision.
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "c4a8e2f61b07"
down_revision: str | Sequence[str] | None = "b8e1f4c2d7a9"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

TIMESTAMPTZ = sa.DateTime(timezone=True)


def upgrade() -> None:
    """Create ``threat_fingerprints``, its indexes and its append-only guard."""
    t = "threat_fingerprints"
    op.create_table(
        t,
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("threat_id", sa.Uuid(), nullable=False),
        sa.Column("fingerprint_type", sa.String(32), nullable=False),
        sa.Column("fingerprint_version", sa.SmallInteger(), nullable=False),
        sa.Column("fingerprint", sa.String(64), nullable=False),
        sa.Column("source_anomaly_result_id", sa.Uuid(), nullable=False),
        sa.Column("normalized_input", postgresql.JSONB(), nullable=False),
        sa.Column("created_at", TIMESTAMPTZ, server_default=sa.func.now(), nullable=False),
        sa.PrimaryKeyConstraint("id", name=op.f(f"pk_{t}")),
        sa.ForeignKeyConstraint(
            ["threat_id"],
            ["adis.threats.id"],
            name=op.f(f"fk_{t}_threat_id_threats"),
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["source_anomaly_result_id"],
            ["adis.anomaly_results.id"],
            name=op.f(f"fk_{t}_source_anomaly_result_id_anomaly_results"),
            ondelete="RESTRICT",
        ),
        sa.CheckConstraint(
            "fingerprint_type IN ('behavior')", name=op.f(f"ck_{t}_fingerprint_type")
        ),
        sa.CheckConstraint("fingerprint_version >= 1", name=op.f(f"ck_{t}_fingerprint_version")),
        sa.CheckConstraint(
            "fingerprint ~ '^[0-9a-f]{64}$'", name=op.f(f"ck_{t}_fingerprint_format")
        ),
        sa.CheckConstraint(
            "jsonb_typeof(normalized_input) = 'object'", name=op.f(f"ck_{t}_input_object")
        ),
        schema="adis",
    )
    op.create_index(
        "uq_threat_fingerprints_threat_scheme",
        t,
        ["threat_id", "fingerprint_type", "fingerprint_version"],
        unique=True,
        schema="adis",
    )
    op.create_index(
        "ix_threat_fingerprints_fingerprint",
        t,
        ["fingerprint_type", "fingerprint_version", "fingerprint"],
        schema="adis",
    )
    op.execute(f"ALTER TABLE adis.{t} ENABLE ROW LEVEL SECURITY")
    # A fingerprint never changes (the function comes from 9c4e2b7a1d35).
    op.execute(
        sa.text(
            f"CREATE TRIGGER guard_{t} BEFORE UPDATE ON adis.{t} "
            "FOR EACH ROW EXECUTE FUNCTION adis.guard_append_only()"
        )
    )


def downgrade() -> None:
    """Remove ``threat_fingerprints`` (its trigger and indexes go with it)."""
    op.drop_table("threat_fingerprints", schema="adis")
