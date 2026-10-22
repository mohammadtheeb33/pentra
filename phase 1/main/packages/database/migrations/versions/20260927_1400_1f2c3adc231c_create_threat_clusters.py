"""create threat clustering runs, clusters and membership

Revision ID: 1f2c3adc231c
Revises: f6f3db091eeb
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "1f2c3adc231c"
down_revision: str | Sequence[str] | None = "f6f3db091eeb"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

TIMESTAMPTZ = sa.DateTime(timezone=True)
SNAPSHOT_TABLES = ("cluster_runs", "clusters", "cluster_members")


def upgrade() -> None:
    """Add immutable clustering snapshots and reference them from ``threats``."""
    op.create_table(
        "cluster_runs",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("algorithm", sa.String(32), nullable=False),
        sa.Column("feature_set", sa.String(32), nullable=False),
        sa.Column("parameters", postgresql.JSONB(), nullable=False),
        sa.Column("window_start", TIMESTAMPTZ, nullable=False),
        sa.Column("window_end", TIMESTAMPTZ, nullable=False),
        sa.Column("input_sha256", sa.String(64), nullable=False),
        sa.Column("input_count", sa.Integer(), nullable=False),
        sa.Column("clustered_count", sa.Integer(), nullable=False),
        sa.Column("noise_count", sa.Integer(), nullable=False),
        sa.Column("cluster_count", sa.Integer(), nullable=False),
        sa.Column("quality", postgresql.JSONB(), nullable=False),
        sa.Column("created_at", TIMESTAMPTZ, server_default=sa.func.now(), nullable=False),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_cluster_runs")),
        sa.CheckConstraint("algorithm = 'dbscan'", name=op.f("ck_cluster_runs_algorithm")),
        sa.CheckConstraint("window_start < window_end", name=op.f("ck_cluster_runs_window_order")),
        sa.CheckConstraint(
            "input_count >= 0 AND clustered_count >= 0 AND noise_count >= 0 AND cluster_count >= 0",
            name=op.f("ck_cluster_runs_counts_non_negative"),
        ),
        sa.CheckConstraint(
            "input_count = clustered_count + noise_count",
            name=op.f("ck_cluster_runs_counts_add_up"),
        ),
        sa.CheckConstraint(
            "cluster_count <= clustered_count", name=op.f("ck_cluster_runs_cluster_count_bound")
        ),
        sa.CheckConstraint(
            "input_sha256 ~ '^[a-f0-9]{64}$'", name=op.f("ck_cluster_runs_input_sha256_format")
        ),
        sa.CheckConstraint(
            "jsonb_typeof(parameters) = 'object'", name=op.f("ck_cluster_runs_parameters_object")
        ),
        sa.CheckConstraint(
            "jsonb_typeof(quality) = 'object'", name=op.f("ck_cluster_runs_quality_object")
        ),
        schema="adis",
    )
    op.create_index(
        "ix_cluster_runs_window_end_created_at",
        "cluster_runs",
        ["window_end", "created_at"],
        schema="adis",
    )

    op.create_table(
        "clusters",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("run_id", sa.Uuid(), nullable=False),
        sa.Column("label", sa.Integer(), nullable=False),
        sa.Column("size", sa.Integer(), nullable=False),
        sa.Column("core_count", sa.Integer(), nullable=False),
        sa.Column("host_count", sa.Integer(), nullable=False),
        sa.Column("first_seen", TIMESTAMPTZ, nullable=False),
        sa.Column("last_seen", TIMESTAMPTZ, nullable=False),
        sa.Column("mean_anomaly_score", sa.Float(), nullable=False),
        sa.Column("max_anomaly_score", sa.Float(), nullable=False),
        sa.Column("radius", sa.Float(), nullable=False),
        sa.Column("stability", sa.Float(), nullable=True),
        sa.Column("centroid", postgresql.JSONB(), nullable=False),
        sa.Column("explanation", postgresql.JSONB(), nullable=False),
        sa.Column("created_at", TIMESTAMPTZ, server_default=sa.func.now(), nullable=False),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_clusters")),
        sa.ForeignKeyConstraint(
            ["run_id"],
            ["adis.cluster_runs.id"],
            name=op.f("fk_clusters_run_id_cluster_runs"),
            ondelete="CASCADE",
        ),
        sa.UniqueConstraint("run_id", "label", name=op.f("uq_clusters_run_id")),
        sa.UniqueConstraint("id", "run_id", name="uq_clusters_id_run_id"),
        sa.CheckConstraint("label >= 0", name=op.f("ck_clusters_label_non_negative")),
        sa.CheckConstraint(
            "core_count >= 1 AND core_count <= size", name=op.f("ck_clusters_core_count_bound")
        ),
        sa.CheckConstraint(
            "host_count >= 1 AND host_count <= size", name=op.f("ck_clusters_host_count_bound")
        ),
        sa.CheckConstraint("first_seen <= last_seen", name=op.f("ck_clusters_seen_order")),
        sa.CheckConstraint(
            "mean_anomaly_score BETWEEN 0 AND 1 AND max_anomaly_score BETWEEN 0 AND 1 "
            "AND mean_anomaly_score <= max_anomaly_score",
            name=op.f("ck_clusters_score_range"),
        ),
        sa.CheckConstraint("radius >= 0", name=op.f("ck_clusters_radius_non_negative")),
        sa.CheckConstraint(
            "stability IS NULL OR stability BETWEEN 0 AND 1",
            name=op.f("ck_clusters_stability_range"),
        ),
        sa.CheckConstraint(
            "jsonb_typeof(centroid) = 'object'", name=op.f("ck_clusters_centroid_object")
        ),
        sa.CheckConstraint(
            "jsonb_typeof(explanation) = 'object'", name=op.f("ck_clusters_explanation_object")
        ),
        schema="adis",
    )

    op.create_table(
        "cluster_members",
        sa.Column("cluster_id", sa.Uuid(), nullable=False),
        sa.Column("anomaly_result_id", sa.Uuid(), nullable=False),
        sa.Column("run_id", sa.Uuid(), nullable=False),
        sa.Column("is_core", sa.Boolean(), nullable=False),
        sa.Column("distance", sa.Float(), nullable=False),
        sa.PrimaryKeyConstraint("cluster_id", "anomaly_result_id", name=op.f("pk_cluster_members")),
        sa.ForeignKeyConstraint(
            ["cluster_id", "run_id"],
            ["adis.clusters.id", "adis.clusters.run_id"],
            name=op.f("fk_cluster_members_cluster_id_clusters"),
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["anomaly_result_id"],
            ["adis.anomaly_results.id"],
            name=op.f("fk_cluster_members_anomaly_result_id_anomaly_results"),
            ondelete="RESTRICT",
        ),
        sa.UniqueConstraint("run_id", "anomaly_result_id", name=op.f("uq_cluster_members_run_id")),
        sa.CheckConstraint("distance >= 0", name=op.f("ck_cluster_members_distance_non_negative")),
        schema="adis",
    )
    op.create_index(
        "ix_cluster_members_anomaly_result_id",
        "cluster_members",
        ["anomaly_result_id"],
        schema="adis",
    )

    # Clusters never existed before this revision, so any stored reference is dangling.
    op.execute("UPDATE adis.threats SET cluster_id = NULL WHERE cluster_id IS NOT NULL")
    op.create_foreign_key(
        op.f("fk_threats_cluster_id_clusters"),
        "threats",
        "clusters",
        ["cluster_id"],
        ["id"],
        source_schema="adis",
        referent_schema="adis",
        ondelete="SET NULL",
    )
    op.create_index(
        "ix_threats_cluster_id",
        "threats",
        ["cluster_id"],
        schema="adis",
        postgresql_where=sa.text("cluster_id IS NOT NULL"),
    )

    for table in SNAPSHOT_TABLES:
        op.execute(f"ALTER TABLE adis.{table} ENABLE ROW LEVEL SECURITY")
    # Snapshots are immutable; retention deletes whole runs (cascading).
    op.execute(
        sa.text("""
        CREATE FUNCTION adis.guard_cluster_snapshot() RETURNS trigger
        LANGUAGE plpgsql SET search_path = pg_catalog AS $$
        BEGIN
          RAISE EXCEPTION 'cluster runs are immutable snapshots' USING ERRCODE = '23514';
        END $$
    """)
    )
    for table in SNAPSHOT_TABLES:
        op.execute(
            sa.text(
                f"CREATE TRIGGER guard_{table} BEFORE UPDATE ON adis.{table} "
                "FOR EACH ROW EXECUTE FUNCTION adis.guard_cluster_snapshot()"
            )
        )


def downgrade() -> None:
    """Remove this step's tables, the threats reference and the trigger function."""
    op.drop_index("ix_threats_cluster_id", table_name="threats", schema="adis")
    op.drop_constraint(
        op.f("fk_threats_cluster_id_clusters"), "threats", schema="adis", type_="foreignkey"
    )
    op.drop_table("cluster_members", schema="adis")
    op.drop_table("clusters", schema="adis")
    op.drop_table("cluster_runs", schema="adis")
    op.execute("DROP FUNCTION adis.guard_cluster_snapshot()")
