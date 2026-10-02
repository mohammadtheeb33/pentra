"""immune memory: aggregates per fingerprint and their append-only encounter evidence

Revision ID: d5b9f3a27c18
Revises: c4a8e2f61b07

Phase 5, step 5.2. ``immune_memory`` holds one aggregate per fingerprint (counters,
per-action samples and successes, severity ranks, best action, revision);
``immune_memory_encounters`` holds what memory concluded about each threat, never
changed. CHECK constraints make impossible counters unrepresentable; a trigger keeps the
aggregate's identity, a monotonic seen interval and a revision that grows by exactly one
per change. Values are written out literally (no application imports), like every
revision.
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "d5b9f3a27c18"
down_revision: str | Sequence[str] | None = "c4a8e2f61b07"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

TIMESTAMPTZ = sa.DateTime(timezone=True)
ACTIONS = ("rate_limit", "deploy_honeypot", "block", "isolate")
CONTAINMENT_SQL = "('rate_limit', 'deploy_honeypot', 'block', 'isolate')"
SAMPLE_OUTCOMES_SQL = (
    "('verified_success', 'execution_failed', 'compensated', 'rolled_back', 'rollback_failed')"
)
OUTCOMES_SQL = (
    "('verified_success', 'execution_failed', 'compensated', 'rolled_back', "
    "'rollback_failed', 'simulated', 'not_executed')"
)


def _ck(table: str, name: str, condition: str) -> sa.CheckConstraint:
    return sa.CheckConstraint(condition, name=op.f(f"ck_{table}_{name}"))


def _count(name: str) -> sa.Column[int]:
    return sa.Column(name, sa.Integer(), server_default=sa.text("0"), nullable=False)


def upgrade() -> None:
    """Create the memory aggregate, its encounters, their guards and RLS."""
    t = "immune_memory"
    op.create_table(
        t,
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("fingerprint_type", sa.String(32), nullable=False),
        sa.Column("fingerprint_version", sa.SmallInteger(), nullable=False),
        sa.Column("fingerprint", sa.String(64), nullable=False),
        sa.Column("first_seen", TIMESTAMPTZ, nullable=False),
        sa.Column("last_seen", TIMESTAMPTZ, nullable=False),
        _count("encounter_count"),
        _count("verified_threat_count"),
        _count("false_positive_count"),
        *(_count(f"{action}_{kind}") for action in ACTIONS for kind in ("samples", "successes")),
        _count("response_sample_count"),
        _count("severity_rank_sum"),
        sa.Column("best_action", sa.String(32), nullable=True),
        sa.Column(
            "best_action_rule", sa.String(32), server_default="best-action-v1", nullable=False
        ),
        sa.Column("revision", sa.Integer(), nullable=False),
        sa.Column(
            "metadata",
            postgresql.JSONB(),
            server_default=sa.text("'{}'::jsonb"),
            nullable=False,
        ),
        sa.Column("created_at", TIMESTAMPTZ, server_default=sa.func.now(), nullable=False),
        sa.Column("updated_at", TIMESTAMPTZ, server_default=sa.func.now(), nullable=False),
        sa.PrimaryKeyConstraint("id", name=op.f(f"pk_{t}")),
        _ck(t, "fingerprint_type", "fingerprint_type IN ('behavior')"),
        _ck(t, "fingerprint_version", "fingerprint_version >= 1"),
        _ck(t, "fingerprint_format", "fingerprint ~ '^[0-9a-f]{64}$'"),
        _ck(t, "seen_order", "first_seen <= last_seen"),
        _ck(t, "counts", "verified_threat_count >= 0 AND false_positive_count >= 0"),
        _ck(
            t,
            "encounter_count",
            "encounter_count = verified_threat_count + false_positive_count",
        ),
        *(
            _ck(
                t,
                f"{action}_counts",
                f"{action}_successes >= 0 AND {action}_successes <= {action}_samples",
            )
            for action in ACTIONS
        ),
        _ck(
            t,
            "response_sample_count",
            "response_sample_count = rate_limit_samples + deploy_honeypot_samples "
            "+ block_samples + isolate_samples",
        ),
        _ck(t, "samples_of_verified", "response_sample_count <= verified_threat_count"),
        _ck(
            t,
            "severity_rank_sum",
            "severity_rank_sum >= 0 AND severity_rank_sum <= 4 * verified_threat_count",
        ),
        _ck(t, "best_action", f"best_action IS NULL OR best_action IN {CONTAINMENT_SQL}"),
        _ck(t, "best_action_rule", "best_action_rule IN ('best-action-v1')"),
        _ck(t, "revision", "revision >= 1"),
        _ck(t, "metadata_object", "jsonb_typeof(metadata) = 'object'"),
        schema="adis",
    )
    op.create_index(
        "uq_immune_memory_fingerprint",
        t,
        ["fingerprint_type", "fingerprint_version", "fingerprint"],
        unique=True,
        schema="adis",
    )

    e = "immune_memory_encounters"
    op.create_table(
        e,
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("memory_id", sa.Uuid(), nullable=False),
        sa.Column("threat_id", sa.Uuid(), nullable=False),
        sa.Column("sequence", sa.Integer(), nullable=False),
        sa.Column("memory_revision", sa.Integer(), nullable=False),
        sa.Column("classification", sa.String(16), nullable=False),
        sa.Column("threat_status", sa.String(16), nullable=False),
        sa.Column("threat_type", sa.String(64), nullable=False),
        sa.Column("severity", sa.String(16), nullable=False),
        sa.Column("threat_first_seen", TIMESTAMPTZ, nullable=False),
        sa.Column("threat_last_seen", TIMESTAMPTZ, nullable=False),
        sa.Column("classified_at", TIMESTAMPTZ, nullable=False),
        sa.Column("response_id", sa.Uuid(), nullable=True),
        sa.Column("action", sa.String(32), nullable=True),
        sa.Column("action_outcome", sa.String(32), nullable=True),
        sa.Column("action_success", sa.Boolean(), nullable=True),
        sa.Column("outcome_rule", sa.String(32), nullable=False),
        sa.Column("evidence", postgresql.JSONB(), nullable=False),
        sa.Column("evidence_sha256", sa.String(64), nullable=False),
        sa.Column("created_at", TIMESTAMPTZ, server_default=sa.func.now(), nullable=False),
        sa.PrimaryKeyConstraint("id", name=op.f(f"pk_{e}")),
        sa.ForeignKeyConstraint(
            ["memory_id"],
            ["adis.immune_memory.id"],
            name=op.f(f"fk_{e}_memory_id_immune_memory"),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["threat_id"],
            ["adis.threats.id"],
            name=op.f(f"fk_{e}_threat_id_threats"),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["response_id"],
            ["adis.response_actions.id"],
            name=op.f(f"fk_{e}_response_id_response_actions"),
            ondelete="RESTRICT",
        ),
        _ck(e, "sequence", "sequence >= 1"),
        _ck(e, "memory_revision", "memory_revision >= 1"),
        _ck(
            e,
            "classification",
            "classification IN ('verified_threat', 'false_positive', 'retracted')",
        ),
        _ck(
            e,
            "threat_status",
            "threat_status IN ('open', 'investigating', 'contained', 'resolved', 'false_positive')",
        ),
        _ck(
            e,
            "classification_of_status",
            "(classification = 'verified_threat') = (threat_status = 'resolved') "
            "AND (classification = 'false_positive') = (threat_status = 'false_positive')",
        ),
        _ck(e, "severity", "severity IN ('info', 'low', 'medium', 'high', 'critical')"),
        _ck(e, "threat_seen_order", "threat_first_seen <= threat_last_seen"),
        _ck(e, "action", f"action IS NULL OR action IN {CONTAINMENT_SQL}"),
        _ck(e, "action_outcome", f"action_outcome IS NULL OR action_outcome IN {OUTCOMES_SQL}"),
        _ck(
            e,
            "response_evidence",
            "(response_id IS NULL) = (action IS NULL) "
            "AND (action IS NULL) = (action_outcome IS NULL)",
        ),
        _ck(e, "retracted_bare", "classification <> 'retracted' OR response_id IS NULL"),
        _ck(
            e,
            "action_success_rule",
            "action_success IS NOT DISTINCT FROM (CASE WHEN classification = 'verified_threat' "
            f"AND action_outcome IN {SAMPLE_OUTCOMES_SQL} "
            "THEN action_outcome = 'verified_success' END)",
        ),
        _ck(e, "outcome_rule", "outcome_rule IN ('action-outcome-v1')"),
        _ck(e, "evidence_sha256_format", "evidence_sha256 ~ '^[0-9a-f]{64}$'"),
        _ck(e, "evidence_object", "jsonb_typeof(evidence) = 'object'"),
        schema="adis",
    )
    op.create_index(
        "uq_immune_memory_encounters_threat_sequence",
        e,
        ["memory_id", "threat_id", "sequence"],
        unique=True,
        schema="adis",
    )
    op.create_index(
        "uq_immune_memory_encounters_revision",
        e,
        ["memory_id", "memory_revision"],
        unique=True,
        schema="adis",
    )
    op.create_index("ix_immune_memory_encounters_threat_id", e, ["threat_id"], schema="adis")

    for table in (t, e):
        op.execute(f"ALTER TABLE adis.{table} ENABLE ROW LEVEL SECURITY")
    # Evidence never changes (the function comes from 9c4e2b7a1d35).
    op.execute(
        sa.text(
            f"CREATE TRIGGER guard_{e} BEFORE UPDATE ON adis.{e} "
            "FOR EACH ROW EXECUTE FUNCTION adis.guard_append_only()"
        )
    )
    op.execute(
        sa.text("""
        CREATE FUNCTION adis.guard_immune_memory() RETURNS trigger
        LANGUAGE plpgsql SET search_path = pg_catalog AS $$
        BEGIN
          IF ROW(OLD.id, OLD.fingerprint_type, OLD.fingerprint_version, OLD.fingerprint,
                 OLD.created_at)
             IS DISTINCT FROM
             ROW(NEW.id, NEW.fingerprint_type, NEW.fingerprint_version, NEW.fingerprint,
                 NEW.created_at) THEN
            RAISE EXCEPTION 'immune memory identity is immutable' USING ERRCODE = '23514';
          END IF;
          IF NEW.revision <> OLD.revision + 1 THEN
            RAISE EXCEPTION 'immune memory revision must grow by exactly one per change'
              USING ERRCODE = '23514';
          END IF;
          IF NEW.first_seen > OLD.first_seen OR NEW.last_seen < OLD.last_seen THEN
            RAISE EXCEPTION 'immune memory seen interval can only grow' USING ERRCODE = '23514';
          END IF;
          NEW.updated_at = greatest(clock_timestamp(), OLD.updated_at);
          RETURN NEW;
        END $$
    """)
    )
    op.execute(
        sa.text(
            "CREATE TRIGGER guard_immune_memory BEFORE UPDATE ON adis.immune_memory "
            "FOR EACH ROW EXECUTE FUNCTION adis.guard_immune_memory()"
        )
    )


def downgrade() -> None:
    """Remove the encounters, the aggregates and the guard function."""
    op.drop_table("immune_memory_encounters", schema="adis")
    op.drop_table("immune_memory", schema="adis")
    op.execute("DROP FUNCTION adis.guard_immune_memory()")
