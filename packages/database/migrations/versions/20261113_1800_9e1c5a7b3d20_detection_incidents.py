"""detection incidents: stable incidents and activities of v6 results, and the critical gate

Revision ID: 9e1c5a7b3d20
Revises: 7b2e9d4f6a31

Phase 2 development Step 2.11 (docs/PHASE2_DEVELOPMENT_PLAN.md, packages/fusion/incidents.py).

* ``detection_incidents``: one open incident per ``(network, entity)`` (the lab counting as
  one network), closed by a gap or its maximum duration (a continuation links back with
  ``previous_id``). The alert budget counts incidents.
* ``detection_activities``: one open activity per incident and behavior class. Recall and
  F1 count activities.
* ``detection_activity_members``: which stored results each activity holds; replays add
  nothing twice (primary key).
* ``network_active_bundles.critical_verified``: whether the network's critical gate passed
  for its active bundle (Step 2.12 sets it; a new bundle starts unverified).

Values are written out literally (no application imports), like every revision.
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "9e1c5a7b3d20"
down_revision: str | Sequence[str] | None = "7b2e9d4f6a31"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

TIMESTAMPTZ = sa.DateTime(timezone=True)
LAB = "'00000000-0000-0000-0000-000000000000'::uuid"
LEVELS = "('medium', 'high', 'critical')"
CLASSES = "('scan_sweep', 'credential', 'exfil_volume', 'flood_burst', 'anomaly_other')"


def _span_checks(table: str) -> list[sa.CheckConstraint]:
    return [
        sa.CheckConstraint("status IN ('open', 'closed')", name=op.f(f"ck_{table}_status")),
        sa.CheckConstraint(f"max_level IN {LEVELS}", name=op.f(f"ck_{table}_max_level")),
        sa.CheckConstraint(
            "(status = 'open') = (closed_reason IS NULL) "
            "AND (closed_reason IS NULL OR closed_reason IN ('gap', 'ttl'))",
            name=op.f(f"ck_{table}_closed"),
        ),
        sa.CheckConstraint("first_seen <= last_seen", name=op.f(f"ck_{table}_span")),
    ]


def upgrade() -> None:
    """Create incidents, activities and membership; add the critical gate flag."""
    op.add_column(
        "network_active_bundles",
        sa.Column(
            "critical_verified", sa.Boolean(), server_default=sa.text("false"), nullable=False
        ),
        schema="adis",
    )
    i = "detection_incidents"
    op.create_table(
        i,
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("network_id", sa.Uuid(), nullable=True),
        sa.Column("entity", sa.String(300), nullable=False),
        sa.Column("status", sa.String(8), nullable=False),
        sa.Column("first_seen", TIMESTAMPTZ, nullable=False),
        sa.Column("last_seen", TIMESTAMPTZ, nullable=False),
        sa.Column("max_level", sa.String(8), nullable=False),
        sa.Column("closed_reason", sa.String(8), nullable=True),
        sa.Column("previous_id", sa.Uuid(), nullable=True),
        sa.Column("created_at", TIMESTAMPTZ, server_default=sa.text("now()"), nullable=False),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_detection_incidents")),
        sa.ForeignKeyConstraint(
            ["network_id"],
            ["adis.network_profiles.id"],
            name=op.f("fk_detection_incidents_network_id_network_profiles"),
        ),
        sa.ForeignKeyConstraint(
            ["previous_id"],
            ["adis.detection_incidents.id"],
            name=op.f("fk_detection_incidents_previous_id_detection_incidents"),
        ),
        *_span_checks(i),
        schema="adis",
    )
    op.create_index(
        "uq_detection_incidents_open_entity",
        i,
        [sa.text(f"COALESCE(network_id, {LAB})"), "entity"],
        unique=True,
        schema="adis",
        postgresql_where=sa.text("status = 'open'"),
    )
    op.create_index(
        "ix_detection_incidents_network_id_first_seen",
        i,
        ["network_id", "first_seen"],
        schema="adis",
    )

    a = "detection_activities"
    op.create_table(
        a,
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("incident_id", sa.Uuid(), nullable=False),
        sa.Column("behavior_class", sa.String(16), nullable=False),
        sa.Column("status", sa.String(8), nullable=False),
        sa.Column("first_seen", TIMESTAMPTZ, nullable=False),
        sa.Column("last_seen", TIMESTAMPTZ, nullable=False),
        sa.Column("max_level", sa.String(8), nullable=False),
        sa.Column("closed_reason", sa.String(8), nullable=True),
        sa.Column("previous_id", sa.Uuid(), nullable=True),
        sa.Column("created_at", TIMESTAMPTZ, server_default=sa.text("now()"), nullable=False),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_detection_activities")),
        sa.ForeignKeyConstraint(
            ["incident_id"],
            ["adis.detection_incidents.id"],
            name=op.f("fk_detection_activities_incident_id_detection_incidents"),
        ),
        sa.ForeignKeyConstraint(
            ["previous_id"],
            ["adis.detection_activities.id"],
            name=op.f("fk_detection_activities_previous_id_detection_activities"),
        ),
        sa.CheckConstraint(
            f"behavior_class IN {CLASSES}", name=op.f("ck_detection_activities_behavior_class")
        ),
        *_span_checks(a),
        schema="adis",
    )
    op.create_index(
        "uq_detection_activities_open_class",
        a,
        ["incident_id", "behavior_class"],
        unique=True,
        schema="adis",
        postgresql_where=sa.text("status = 'open'"),
    )

    m = "detection_activity_members"
    op.create_table(
        m,
        sa.Column("activity_id", sa.Uuid(), nullable=False),
        sa.Column("anomaly_result_id", sa.Uuid(), nullable=False),
        sa.PrimaryKeyConstraint(
            "activity_id", "anomaly_result_id", name=op.f("pk_detection_activity_members")
        ),
        sa.ForeignKeyConstraint(
            ["activity_id"],
            ["adis.detection_activities.id"],
            name=op.f("fk_detection_activity_members_activity_id_detection_activities"),
        ),
        sa.ForeignKeyConstraint(
            ["anomaly_result_id"],
            ["adis.anomaly_results.id"],
            name=op.f("fk_detection_activity_members_anomaly_result_id_anomaly_results"),
        ),
        schema="adis",
    )
    op.create_index(
        "ix_detection_activity_members_anomaly_result_id", m, ["anomaly_result_id"], schema="adis"
    )
    for table in (i, a, m):
        op.execute(f"ALTER TABLE adis.{table} ENABLE ROW LEVEL SECURITY")


def downgrade() -> None:
    """Remove incidents and the critical gate flag."""
    op.drop_table("detection_activity_members", schema="adis")
    op.drop_table("detection_activities", schema="adis")
    op.drop_table("detection_incidents", schema="adis")
    op.drop_column("network_active_bundles", "critical_verified", schema="adis")
