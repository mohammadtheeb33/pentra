"""entity windows: feature set 5.0 vectors, daily entity profiles and the profile job

Revision ID: c7e4a9d2f851
Revises: b5d2e8f1c637

Phase 2 university plan Step 2.20 (docs/PHASE2_UNIVERSITY_PLAN.md,
packages/features/windows.py, packages/features/profiles.py).

* ``feature_vectors.window_trigger``: NULL for a per-event vector (as before), ``tick``
  (or, reserved, ``burst``) for an entity window vector of feature set 5.0. A window
  vector's ``event_id`` is its anchor, which may repeat across ticks and entities, so
  ``UNIQUE (event_id, feature_schema_version)`` becomes a partial unique index over the
  per-event vectors only; a window vector's id derives from its window (the primary key
  keeps it unique). A check ties window vectors to feature set 5.0.
* ``entity_daily_profiles``: one entity's day (peers, services, listening ports, capped).
* ``profile_snapshots``: one row per network and processed day; the snapshot of a day is
  the union of the daily profiles of its 14 days, ready from ``built_at``.
* ``control_jobs.kind`` also accepts ``build_profiles``.

Downgrading refuses while window vectors, profiles or profile jobs exist.
Values are written out literally (no application imports), like every revision.
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "c7e4a9d2f851"
down_revision: str | Sequence[str] | None = "b5d2e8f1c637"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

TIMESTAMPTZ = sa.DateTime(timezone=True)
KINDS = (
    "'train_isolation_forest', 'train_autoencoder', 'learn_novelty_baseline', "
    "'check_novelty_drift', 'activate_model', 'retire_model', 'service_action', "
    "'start_sensor', 'stop_sensor', "
    "'train_network_detectors', 'calibrate_network_fusion', 'activate_detector_bundle', "
    "'start_detection_test', 'evaluate_detection_gates', 'set_detection_mode', "
    "'monitor_detection', 'train_known_threat', 'retention_run'"
)
UNIQUE = "uq_feature_vectors_event_id"


def _kinds(values: str) -> None:
    name = op.f("ck_control_jobs_kind")
    op.drop_constraint(name, "control_jobs", schema="adis", type_="check")
    op.create_check_constraint(name, "control_jobs", f"kind IN ({values})", schema="adis")


def upgrade() -> None:
    """Add window vectors, entity profiles and the profile job kind."""
    v = "feature_vectors"
    op.add_column(v, sa.Column("window_trigger", sa.String(8), nullable=True), schema="adis")
    op.create_check_constraint(
        op.f("ck_feature_vectors_window_trigger"),
        v,
        "window_trigger IS NULL OR window_trigger IN ('tick', 'burst')",
        schema="adis",
    )
    op.create_check_constraint(
        op.f("ck_feature_vectors_window_rows"),
        v,
        "(window_trigger IS NOT NULL) = (feature_schema_version = '5.0')",
        schema="adis",
    )
    op.drop_constraint(op.f(UNIQUE), v, schema="adis", type_="unique")
    op.create_index(
        UNIQUE,
        v,
        ["event_id", "feature_schema_version"],
        unique=True,
        schema="adis",
        postgresql_where=sa.text("window_trigger IS NULL"),
    )

    op.create_table(
        "entity_daily_profiles",
        sa.Column("network_id", sa.Uuid(), nullable=False),
        sa.Column("entity", sa.String(255), nullable=False),
        sa.Column("day", sa.Date(), nullable=False),
        sa.Column("profile", postgresql.JSONB(), nullable=False),
        sa.Column("built_at", TIMESTAMPTZ, server_default=sa.func.now(), nullable=False),
        sa.PrimaryKeyConstraint(
            "network_id", "entity", "day", name=op.f("pk_entity_daily_profiles")
        ),
        sa.ForeignKeyConstraint(
            ["network_id"],
            ["adis.network_profiles.id"],
            name=op.f("fk_entity_daily_profiles_network_id_network_profiles"),
        ),
        sa.CheckConstraint(
            "jsonb_typeof(profile) = 'object'", name=op.f("ck_entity_daily_profiles_profile")
        ),
        schema="adis",
    )
    op.create_index(
        "ix_entity_daily_profiles_network_id_day",
        "entity_daily_profiles",
        ["network_id", "day"],
        schema="adis",
    )
    op.create_table(
        "profile_snapshots",
        sa.Column("network_id", sa.Uuid(), nullable=False),
        sa.Column("day", sa.Date(), nullable=False),
        sa.Column("built_at", TIMESTAMPTZ, server_default=sa.func.now(), nullable=False),
        sa.Column("entities", sa.Integer(), nullable=False),
        sa.Column("days_covered", sa.SmallInteger(), nullable=False),
        sa.Column("checksum", sa.String(64), nullable=False),
        sa.PrimaryKeyConstraint("network_id", "day", name=op.f("pk_profile_snapshots")),
        sa.ForeignKeyConstraint(
            ["network_id"],
            ["adis.network_profiles.id"],
            name=op.f("fk_profile_snapshots_network_id_network_profiles"),
        ),
        sa.CheckConstraint("entities >= 0", name=op.f("ck_profile_snapshots_entities")),
        sa.CheckConstraint(
            "days_covered BETWEEN 1 AND 14", name=op.f("ck_profile_snapshots_days_covered")
        ),
        sa.CheckConstraint(
            "checksum ~ '^[0-9a-f]{64}$'", name=op.f("ck_profile_snapshots_checksum")
        ),
        schema="adis",
    )
    for table in ("entity_daily_profiles", "profile_snapshots"):
        op.execute(f"ALTER TABLE adis.{table} ENABLE ROW LEVEL SECURITY")
    _kinds(f"{KINDS}, 'build_profiles'")


def downgrade() -> None:
    """Remove them; refused while window vectors, profiles or profile jobs exist."""
    op.execute(
        """
        DO $$
        BEGIN
            IF EXISTS (SELECT 1 FROM adis.feature_vectors WHERE window_trigger IS NOT NULL)
               OR EXISTS (SELECT 1 FROM adis.entity_daily_profiles)
               OR EXISTS (SELECT 1 FROM adis.control_jobs WHERE kind = 'build_profiles') THEN
                RAISE EXCEPTION 'entity windows or profiles exist; they are not deleted';
            END IF;
        END $$;
        """
    )
    _kinds(KINDS)
    op.drop_table("profile_snapshots", schema="adis")
    op.drop_table("entity_daily_profiles", schema="adis")
    v = "feature_vectors"
    op.drop_index(UNIQUE, table_name=v, schema="adis")
    op.create_unique_constraint(
        op.f(UNIQUE), v, ["event_id", "feature_schema_version"], schema="adis"
    )
    for check in ("window_rows", "window_trigger"):
        op.drop_constraint(op.f(f"ck_feature_vectors_{check}"), v, schema="adis", type_="check")
    op.drop_column(v, "window_trigger", schema="adis")
