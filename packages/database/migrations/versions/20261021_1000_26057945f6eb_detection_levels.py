"""detection levels: the level of each final anomaly under dynamic thresholds

Revision ID: 26057945f6eb
Revises: a69395803a7c

pentra.pdf §3 step 4. Fusion ``weighted-mean-v3`` classifies every final score into a
level (none, low, medium, high, critical) under thresholds adapted to the host's context;
the level and its evidence are part of the immutable ``payload``. The column makes the
level queryable; a CHECK keeps it equal to the payload's value, and the existing
``protect_anomaly_result`` trigger (which compares whole rows) already freezes it.
Results of earlier fusion algorithms have no level: both stay NULL.

Values are written out literally (no application imports), like every revision.
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "26057945f6eb"
down_revision: str | Sequence[str] | None = "a69395803a7c"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    """Add the nullable level column with its vocabulary and payload agreement checks."""
    op.add_column(
        "anomaly_results",
        sa.Column("detection_level", sa.String(8), nullable=True),
        schema="adis",
    )
    op.create_check_constraint(
        op.f("ck_anomaly_results_detection_level_known"),
        "anomaly_results",
        "detection_level IN ('none', 'low', 'medium', 'high', 'critical')",
        schema="adis",
    )
    op.create_check_constraint(
        op.f("ck_anomaly_results_detection_level_matches_payload"),
        "anomaly_results",
        "detection_level IS NOT DISTINCT FROM (payload ->> 'detection_level')",
        schema="adis",
    )


def downgrade() -> None:
    """Remove this step's column and checks only."""
    op.drop_constraint(
        op.f("ck_anomaly_results_detection_level_matches_payload"),
        "anomaly_results",
        schema="adis",
        type_="check",
    )
    op.drop_constraint(
        op.f("ck_anomaly_results_detection_level_known"),
        "anomaly_results",
        schema="adis",
        type_="check",
    )
    op.drop_column("anomaly_results", "detection_level", schema="adis")
