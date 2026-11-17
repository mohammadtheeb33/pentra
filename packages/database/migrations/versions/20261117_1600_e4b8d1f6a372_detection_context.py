"""detection context: context entries, sensor gaps, two behavior classes, the context job

Revision ID: e4b8d1f6a372
Revises: c7e4a9d2f851

Phase 2 university plan Step 2.21 (docs/PHASE2_UNIVERSITY_PLAN.md, packages/fusion/context.py).

* ``detection_context_entries``: a reviewed exception muting one evidence class of one
  entity until it expires (at most 180 days after creation); never deleted.
* ``sensor_gaps``: periods in which a network's sensor delivered nothing (``SILENT``) or
  less than it should; at most one open gap per network and reason.
* ``detection_activities.behavior_class`` also accepts ``beaconing`` and ``slow_burn``.
* ``control_jobs.kind`` also accepts ``manage_context_entry``.

Downgrading refuses while entries, gaps, activities of the new classes or context jobs
exist. Values are written out literally (no application imports), like every revision.
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "e4b8d1f6a372"
down_revision: str | Sequence[str] | None = "c7e4a9d2f851"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

TIMESTAMPTZ = sa.DateTime(timezone=True)
KINDS = (
    "'train_isolation_forest', 'train_autoencoder', 'learn_novelty_baseline', "
    "'check_novelty_drift', 'activate_model', 'retire_model', 'service_action', "
    "'start_sensor', 'stop_sensor', "
    "'train_network_detectors', 'calibrate_network_fusion', 'activate_detector_bundle', "
    "'start_detection_test', 'evaluate_detection_gates', 'set_detection_mode', "
    "'monitor_detection', 'train_known_threat', 'retention_run', 'build_profiles'"
)
CLASSES = (
    "'scan_sweep', 'credential', 'exfil_volume', 'flood_burst', 'anomaly_other', 'known_threat'"
)


def _replace(table: str, column: str, values: str) -> None:
    name = op.f(f"ck_{table}_{column}")
    op.drop_constraint(name, table, schema="adis", type_="check")
    op.create_check_constraint(name, table, f"{column} IN ({values})", schema="adis")


def upgrade() -> None:
    """Add context entries, sensor gaps, the two classes and the context job kind."""
    op.create_table(
        "detection_context_entries",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("network_id", sa.Uuid(), nullable=False),
        sa.Column("entity", sa.String(64), nullable=False),
        sa.Column("evidence_class", sa.String(16), nullable=False),
        sa.Column("target_scope", sa.String(16), nullable=False),
        sa.Column("owner", sa.String(128), nullable=False),
        sa.Column("reason", sa.String(1000), nullable=False),
        sa.Column("created_by", sa.String(128), nullable=False),
        sa.Column("created_at", TIMESTAMPTZ, server_default=sa.func.now(), nullable=False),
        sa.Column("expires_at", TIMESTAMPTZ, nullable=False),
        sa.Column("revoked_at", TIMESTAMPTZ, nullable=True),
        sa.Column("revoked_by", sa.String(128), nullable=True),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_detection_context_entries")),
        sa.ForeignKeyConstraint(
            ["network_id"],
            ["adis.network_profiles.id"],
            name=op.f("fk_detection_context_entries_network_id_network_profiles"),
        ),
        sa.CheckConstraint(
            "evidence_class IN ('scan_sweep', 'credential', 'exfil_volume', 'flood_burst', "
            "'beaconing', 'anomaly_other')",
            name=op.f("ck_detection_context_entries_evidence_class"),
        ),
        sa.CheckConstraint(
            "target_scope IN ('internal_only', 'any')",
            name=op.f("ck_detection_context_entries_target_scope"),
        ),
        sa.CheckConstraint(
            "expires_at > created_at AND expires_at <= created_at + interval '180 days'",
            name=op.f("ck_detection_context_entries_expiry"),
        ),
        sa.CheckConstraint(
            "char_length(reason) BETWEEN 10 AND 1000",
            name=op.f("ck_detection_context_entries_reason"),
        ),
        sa.CheckConstraint(
            "revoked_at IS NULL OR revoked_at >= created_at",
            name=op.f("ck_detection_context_entries_revoked"),
        ),
        sa.CheckConstraint(
            "entity ~ '^ip:[0-9A-Fa-f:.]{2,45}$'",
            name=op.f("ck_detection_context_entries_entity"),
        ),
        schema="adis",
    )
    op.create_index(
        "ix_detection_context_entries_network_id_entity",
        "detection_context_entries",
        ["network_id", "entity"],
        schema="adis",
    )
    op.create_table(
        "sensor_gaps",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("network_id", sa.Uuid(), nullable=False),
        sa.Column("reason", sa.String(16), nullable=False),
        sa.Column("started_at", TIMESTAMPTZ, nullable=False),
        sa.Column("ended_at", TIMESTAMPTZ, nullable=True),
        sa.Column(
            "details",
            postgresql.JSONB(),
            server_default=sa.text("'{}'::jsonb"),
            nullable=False,
        ),
        sa.Column("created_at", TIMESTAMPTZ, server_default=sa.func.now(), nullable=False),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_sensor_gaps")),
        sa.ForeignKeyConstraint(
            ["network_id"],
            ["adis.network_profiles.id"],
            name=op.f("fk_sensor_gaps_network_id_network_profiles"),
        ),
        sa.CheckConstraint(
            "reason IN ('SILENT', 'SAMPLING_CHANGED', 'CLOCK_SKEW', 'TEMPLATE_LOSS')",
            name=op.f("ck_sensor_gaps_reason"),
        ),
        sa.CheckConstraint(
            "ended_at IS NULL OR ended_at >= started_at", name=op.f("ck_sensor_gaps_span")
        ),
        schema="adis",
    )
    op.create_index(
        "ix_sensor_gaps_network_id_started_at",
        "sensor_gaps",
        ["network_id", "started_at"],
        schema="adis",
    )
    op.create_index(
        "uq_sensor_gaps_open",
        "sensor_gaps",
        ["network_id", "reason"],
        unique=True,
        schema="adis",
        postgresql_where=sa.text("ended_at IS NULL"),
    )
    for table in ("detection_context_entries", "sensor_gaps"):
        op.execute(f"ALTER TABLE adis.{table} ENABLE ROW LEVEL SECURITY")
    _replace("detection_activities", "behavior_class", f"{CLASSES}, 'beaconing', 'slow_burn'")
    _replace("control_jobs", "kind", f"{KINDS}, 'manage_context_entry'")


def downgrade() -> None:
    """Remove them; refused while any of them is in use."""
    op.execute(
        """
        DO $$
        BEGIN
            IF EXISTS (SELECT 1 FROM adis.detection_context_entries)
               OR EXISTS (SELECT 1 FROM adis.sensor_gaps)
               OR EXISTS (
                   SELECT 1 FROM adis.detection_activities
                   WHERE behavior_class IN ('beaconing', 'slow_burn'))
               OR EXISTS (
                   SELECT 1 FROM adis.control_jobs WHERE kind = 'manage_context_entry') THEN
                RAISE EXCEPTION 'detection context or sensor gaps exist; they are not deleted';
            END IF;
        END $$;
        """
    )
    _replace("control_jobs", "kind", KINDS)
    _replace("detection_activities", "behavior_class", CLASSES)
    op.drop_table("sensor_gaps", schema="adis")
    op.drop_table("detection_context_entries", schema="adis")
