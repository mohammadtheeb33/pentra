"""memory learning: the learner's per-threat bookkeeping and audited memory changes

Revision ID: e6c1a4b8d392
Revises: d5b9f3a27c18

Phase 5, step 5.4. ``immune_memory_learning`` records, per learned threat and scheme, the
memory and current encounter and the watermarks the learner last saw (the threat's and
its responses' ``updated_at``), so a changed threat is found without re-evaluating every
resolved one. It is bookkeeping, rebuildable from the encounters, not evidence. The audit
log also accepts ``immune_memory`` resources. Values are written out literally (no
application imports), like every revision.
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "e6c1a4b8d392"
down_revision: str | Sequence[str] | None = "d5b9f3a27c18"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

TIMESTAMPTZ = sa.DateTime(timezone=True)
RESOURCES = "('response', 'approval', 'alert', 'configuration')"
RESOURCES_WITH_MEMORY = "('response', 'approval', 'alert', 'configuration', 'immune_memory')"


def upgrade() -> None:
    """Create the learning bookkeeping and admit memory resources in the audit log."""
    t = "immune_memory_learning"
    op.create_table(
        t,
        sa.Column("threat_id", sa.Uuid(), nullable=False),
        sa.Column("fingerprint_type", sa.String(32), nullable=False),
        sa.Column("fingerprint_version", sa.SmallInteger(), nullable=False),
        sa.Column("memory_id", sa.Uuid(), nullable=False),
        sa.Column("encounter_id", sa.Uuid(), nullable=False),
        sa.Column("classification", sa.String(16), nullable=False),
        sa.Column("evidence_sha256", sa.String(64), nullable=False),
        sa.Column("threat_updated_at", TIMESTAMPTZ, nullable=False),
        sa.Column("responses_updated_at", TIMESTAMPTZ, nullable=True),
        sa.Column("evaluated_at", TIMESTAMPTZ, server_default=sa.func.now(), nullable=False),
        sa.PrimaryKeyConstraint(
            "threat_id", "fingerprint_type", "fingerprint_version", name=op.f(f"pk_{t}")
        ),
        sa.ForeignKeyConstraint(
            ["threat_id"],
            ["adis.threats.id"],
            name=op.f(f"fk_{t}_threat_id_threats"),
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["memory_id"],
            ["adis.immune_memory.id"],
            name=op.f(f"fk_{t}_memory_id_immune_memory"),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["encounter_id"],
            ["adis.immune_memory_encounters.id"],
            name=op.f(f"fk_{t}_encounter_id_immune_memory_encounters"),
            ondelete="RESTRICT",
        ),
        sa.CheckConstraint(
            "classification IN ('verified_threat', 'false_positive', 'retracted')",
            name=op.f(f"ck_{t}_classification"),
        ),
        sa.CheckConstraint(
            "evidence_sha256 ~ '^[0-9a-f]{64}$'", name=op.f(f"ck_{t}_evidence_sha256_format")
        ),
        schema="adis",
    )
    op.execute(f"ALTER TABLE adis.{t} ENABLE ROW LEVEL SECURITY")
    name = op.f("ck_audit_log_resource_type")
    op.drop_constraint(name, "audit_log", schema="adis", type_="check")
    op.create_check_constraint(
        name, "audit_log", f"resource_type IN {RESOURCES_WITH_MEMORY}", schema="adis"
    )


def downgrade() -> None:
    """Drop the bookkeeping; memory audit entries must be removed first (retention)."""
    name = op.f("ck_audit_log_resource_type")
    op.drop_constraint(name, "audit_log", schema="adis", type_="check")
    op.create_check_constraint(name, "audit_log", f"resource_type IN {RESOURCES}", schema="adis")
    op.drop_table("immune_memory_learning", schema="adis")
