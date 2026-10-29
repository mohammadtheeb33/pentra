"""workspaces: every account sees only its own networks and their telemetry

Revision ID: e8c41f7a2d63
Revises: b3d71c5e9f20

A ``workspace`` belongs to an account (``personal``, one per operator), to a team
(``shared``), or is the single ``lab`` workspace. ``workspace_members`` grants operators a
role inside a workspace. Every monitored network now belongs to one workspace, and its
sensor speaks with an agent identity chosen when the network is registered
(``network_profiles.agent_id``).

``security_events.network_id`` records the network an event came from. Trigger
``assign_event_network`` sets it on insert from the event's agent, so the pipeline writes
events unchanged. Detections, threats and responses reach their network through their
events. Events with no network (replayed datasets, simulators, clients not bound to a
network) belong to the lab workspace only.

Existing networks move to their creator's personal workspace, and their past events are
attributed to them. Values are written out literally (no application imports), like every
revision.
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "e8c41f7a2d63"
down_revision: str | Sequence[str] | None = "b3d71c5e9f20"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

TIMESTAMPTZ = sa.DateTime(timezone=True)
RESOURCES_WITH_CONTROL = (
    "('response', 'approval', 'alert', 'configuration', 'immune_memory', 'control_job', 'network')"
)
RESOURCES_WITH_WORKSPACE = (
    "('response', 'approval', 'alert', 'configuration', 'immune_memory', 'control_job', "
    "'network', 'workspace')"
)


def _ck(table: str, name: str, condition: str) -> sa.CheckConstraint:
    return sa.CheckConstraint(condition, name=op.f(f"ck_{table}_{name}"))


def upgrade() -> None:
    """Create workspaces and members, scope networks, attribute events, backfill."""
    w = "workspaces"
    op.create_table(
        w,
        sa.Column("id", sa.Uuid(), server_default=sa.text("gen_random_uuid()"), nullable=False),
        sa.Column("name", sa.String(80), nullable=False),
        sa.Column("kind", sa.String(16), nullable=False),
        sa.Column("created_by", sa.String(128), nullable=False),
        sa.Column("created_at", TIMESTAMPTZ, server_default=sa.text("now()"), nullable=False),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_workspaces")),
        _ck(w, "kind", "kind IN ('personal', 'shared', 'lab')"),
        _ck(w, "name_length", "char_length(btrim(name)) BETWEEN 1 AND 80"),
        schema="adis",
    )
    op.create_index(
        "uq_workspaces_personal_owner",
        w,
        ["created_by"],
        unique=True,
        schema="adis",
        postgresql_where=sa.text("kind = 'personal'"),
    )
    op.create_index(
        "uq_workspaces_lab",
        w,
        ["kind"],
        unique=True,
        schema="adis",
        postgresql_where=sa.text("kind = 'lab'"),
    )

    m = "workspace_members"
    op.create_table(
        m,
        sa.Column("workspace_id", sa.Uuid(), nullable=False),
        sa.Column("user_id", sa.String(128), nullable=False),
        sa.Column("role", sa.String(16), nullable=False),
        sa.Column("added_by", sa.String(128), nullable=False),
        sa.Column("created_at", TIMESTAMPTZ, server_default=sa.text("now()"), nullable=False),
        sa.ForeignKeyConstraint(
            ["workspace_id"],
            ["adis.workspaces.id"],
            name=op.f("fk_workspace_members_workspace_id_workspaces"),
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("workspace_id", "user_id", name=op.f("pk_workspace_members")),
        _ck(m, "role", "role IN ('viewer', 'analyst', 'admin')"),
        schema="adis",
    )
    op.create_index("ix_workspace_members_user_id", m, ["user_id"], schema="adis")

    n = "network_profiles"
    op.add_column(n, sa.Column("workspace_id", sa.Uuid(), nullable=True), schema="adis")
    op.add_column(n, sa.Column("agent_id", sa.Uuid(), nullable=True), schema="adis")
    op.create_foreign_key(
        op.f("fk_network_profiles_workspace_id_workspaces"),
        n,
        w,
        ["workspace_id"],
        ["id"],
        source_schema="adis",
        referent_schema="adis",
    )

    j = "control_jobs"
    op.add_column(j, sa.Column("workspace_id", sa.Uuid(), nullable=True), schema="adis")
    op.create_foreign_key(
        op.f("fk_control_jobs_workspace_id_workspaces"),
        j,
        w,
        ["workspace_id"],
        ["id"],
        source_schema="adis",
        referent_schema="adis",
    )
    op.create_index(
        "ix_control_jobs_workspace_id_created_at",
        j,
        ["workspace_id", "created_at"],
        schema="adis",
        postgresql_where=sa.text("workspace_id IS NOT NULL"),
    )

    e = "security_events"
    op.add_column(e, sa.Column("network_id", sa.Uuid(), nullable=True), schema="adis")
    op.create_foreign_key(
        op.f("fk_security_events_network_id_network_profiles"),
        e,
        n,
        ["network_id"],
        ["id"],
        source_schema="adis",
        referent_schema="adis",
    )
    op.create_index(
        "ix_security_events_network_id_timestamp",
        e,
        ["network_id", "timestamp"],
        schema="adis",
        postgresql_where=sa.text("network_id IS NOT NULL"),
    )
    op.create_index("ix_anomaly_results_event_id", "anomaly_results", ["event_id"], schema="adis")

    # Backfill: the lab workspace, a personal workspace per network creator, their networks
    # and the agents that already sent for them (the sensor's agent carries the network name).
    op.execute(
        sa.text(
            "INSERT INTO adis.workspaces (name, kind, created_by) "
            "VALUES ('Lab', 'lab', 'system:migration')"
        )
    )
    op.execute(
        sa.text(
            """
            INSERT INTO adis.workspaces (name, kind, created_by)
            SELECT DISTINCT 'Personal', 'personal', authorized_by FROM adis.network_profiles
            """
        )
    )
    op.execute(
        sa.text(
            """
            INSERT INTO adis.workspace_members (workspace_id, user_id, role, added_by)
            SELECT id, created_by, 'admin', 'system:migration'
            FROM adis.workspaces WHERE kind = 'personal'
            """
        )
    )
    op.execute(
        sa.text(
            """
            UPDATE adis.network_profiles AS np SET workspace_id = ws.id
            FROM adis.workspaces AS ws
            WHERE ws.kind = 'personal' AND ws.created_by = np.authorized_by
            """
        )
    )
    op.execute(
        sa.text(
            """
            UPDATE adis.network_profiles AS np SET agent_id = (
                SELECT a.id FROM adis.agents AS a WHERE a.name = np.name
                ORDER BY a.last_seen DESC NULLS LAST, a.created_at DESC LIMIT 1
            )
            """
        )
    )
    op.execute(
        sa.text(
            """
            UPDATE adis.security_events AS ev SET network_id = np.id
            FROM adis.network_profiles AS np
            WHERE np.agent_id IS NOT NULL AND ev.agent_id = np.agent_id
            """
        )
    )
    op.alter_column(n, "workspace_id", nullable=False, schema="adis")
    op.drop_index("uq_network_profiles_name", table_name=n, schema="adis")
    op.create_index(
        "uq_network_profiles_workspace_id_name",
        n,
        ["workspace_id", "name"],
        unique=True,
        schema="adis",
    )
    op.create_index(
        "uq_network_profiles_agent_id",
        n,
        ["agent_id"],
        unique=True,
        schema="adis",
        postgresql_where=sa.text("agent_id IS NOT NULL"),
    )

    op.execute(
        sa.text(
            """
            CREATE FUNCTION adis.assign_event_network() RETURNS trigger
            LANGUAGE plpgsql SET search_path = '' AS $$
            BEGIN
                IF NEW.network_id IS NULL AND NEW.agent_id IS NOT NULL THEN
                    SELECT np.id INTO NEW.network_id
                    FROM adis.network_profiles AS np WHERE np.agent_id = NEW.agent_id;
                END IF;
                RETURN NEW;
            END
            $$
            """
        )
    )
    op.execute(
        sa.text(
            "CREATE TRIGGER assign_event_network BEFORE INSERT ON adis.security_events "
            "FOR EACH ROW EXECUTE FUNCTION adis.assign_event_network()"
        )
    )
    for table in (w, m):
        op.execute(f"ALTER TABLE adis.{table} ENABLE ROW LEVEL SECURITY")
    audit_check = op.f("ck_audit_log_resource_type")
    op.drop_constraint(audit_check, "audit_log", schema="adis", type_="check")
    op.create_check_constraint(
        audit_check, "audit_log", f"resource_type IN {RESOURCES_WITH_WORKSPACE}", schema="adis"
    )


def downgrade() -> None:
    """Remove workspaces; workspace audit entries must be removed first.

    Network names become globally unique again, so two workspaces' networks of the same
    name must be renamed before downgrading.
    """
    audit_check = op.f("ck_audit_log_resource_type")
    op.drop_constraint(audit_check, "audit_log", schema="adis", type_="check")
    op.create_check_constraint(
        audit_check, "audit_log", f"resource_type IN {RESOURCES_WITH_CONTROL}", schema="adis"
    )
    op.execute(sa.text("DROP TRIGGER IF EXISTS assign_event_network ON adis.security_events"))
    op.execute(sa.text("DROP FUNCTION IF EXISTS adis.assign_event_network()"))
    n = "network_profiles"
    op.drop_index("uq_network_profiles_agent_id", table_name=n, schema="adis")
    op.drop_index("uq_network_profiles_workspace_id_name", table_name=n, schema="adis")
    op.create_index("uq_network_profiles_name", n, ["name"], unique=True, schema="adis")
    op.drop_index("ix_anomaly_results_event_id", table_name="anomaly_results", schema="adis")
    op.drop_index(
        "ix_security_events_network_id_timestamp", table_name="security_events", schema="adis"
    )
    op.drop_constraint(
        op.f("fk_security_events_network_id_network_profiles"),
        "security_events",
        schema="adis",
        type_="foreignkey",
    )
    op.drop_column("security_events", "network_id", schema="adis")
    op.drop_index(
        "ix_control_jobs_workspace_id_created_at", table_name="control_jobs", schema="adis"
    )
    op.drop_constraint(
        op.f("fk_control_jobs_workspace_id_workspaces"),
        "control_jobs",
        schema="adis",
        type_="foreignkey",
    )
    op.drop_column("control_jobs", "workspace_id", schema="adis")
    op.drop_constraint(
        op.f("fk_network_profiles_workspace_id_workspaces"), n, schema="adis", type_="foreignkey"
    )
    op.drop_column(n, "agent_id", schema="adis")
    op.drop_column(n, "workspace_id", schema="adis")
    op.drop_index("ix_workspace_members_user_id", table_name="workspace_members", schema="adis")
    op.drop_table("workspace_members", schema="adis")
    op.drop_index("uq_workspaces_lab", table_name="workspaces", schema="adis")
    op.drop_index("uq_workspaces_personal_owner", table_name="workspaces", schema="adis")
    op.drop_table("workspaces", schema="adis")
