"""entity scope: per-network detection unit, and address history indexes

Revision ID: b5d2e8f1c637
Revises: a3f9c2e7b415

Phase 2 development Step 2.19 (docs/PHASE2_DEVELOPMENT_PLAN.md, packages/features/entity.py).

* ``network_profiles.scope_mode``: ``host`` (detection per reporting host, as before) or
  ``entity`` (per internal address inside the network's ``cidrs``, for sensors that see a
  whole network). Existing networks keep ``host``; nothing they detect changes.
* Two partial indexes on ``security_events`` load an entity's history (its address as
  source or destination, in its network, by receipt time).

Downgrading refuses while a network uses ``entity`` (its stored vectors are per address).
Values are written out literally (no application imports), like every revision.
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "b5d2e8f1c637"
down_revision: str | Sequence[str] | None = "a3f9c2e7b415"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    """Add the scope mode and the address history indexes."""
    op.add_column(
        "network_profiles",
        sa.Column("scope_mode", sa.String(8), nullable=False, server_default="host"),
        schema="adis",
    )
    op.create_check_constraint(
        op.f("ck_network_profiles_scope_mode"),
        "network_profiles",
        "scope_mode IN ('host', 'entity')",
        schema="adis",
    )
    for column in ("src_ip", "dst_ip"):
        op.create_index(
            f"ix_security_events_network_id_{column}_received_at",
            "security_events",
            ["network_id", column, "received_at"],
            schema="adis",
            postgresql_where=sa.text(f"network_id IS NOT NULL AND {column} IS NOT NULL"),
        )


def downgrade() -> None:
    """Drop them; refused while a network detects per entity."""
    op.execute(
        """
        DO $$
        BEGIN
            IF EXISTS (SELECT 1 FROM adis.network_profiles WHERE scope_mode = 'entity') THEN
                RAISE EXCEPTION 'networks detect per entity; their vectors depend on it';
            END IF;
        END $$;
        """
    )
    for column in ("src_ip", "dst_ip"):
        op.drop_index(f"ix_security_events_network_id_{column}_received_at", schema="adis")
    op.drop_constraint(
        op.f("ck_network_profiles_scope_mode"), "network_profiles", schema="adis", type_="check"
    )
    op.drop_column("network_profiles", "scope_mode", schema="adis")
