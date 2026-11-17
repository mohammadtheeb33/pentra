"""role bundles: range roles, role models, bundle scope and the range-roles job

Revision ID: f2c9a4e6b183
Revises: e4b8d1f6a372

Phase 2 university plan Step 2.21-a (docs/PHASE2_UNIVERSITY_PLAN.md,
packages/features/roles.py).

* ``network_profiles.range_roles``: roles of address ranges inside the network's ranges
  (``[{cidr, role}]``, empty for every existing network).
* ``model_versions.scope_role``: the role a network's model was trained for (NULL: the
  whole network, as every existing version). Part of the immutable identity
  (``guard_model_version``); at most one active version per family, network **and role**
  (``uq_model_versions_active_scope``).
* ``detector_bundles.feature_set``, ``scope`` and ``scope_fingerprint``: what a bundle of
  feature set 5.0 was trained with. A network-level member must have no role
  (``guard_detector_bundle``).
* ``detector_bundle_roles``: a bundle's role models, immutable; ``guard_detector_bundle_role``
  checks each is a validated version of its family, network and role.
* ``control_jobs.kind`` also accepts ``set_range_roles``.

Downgrading refuses while role models, role assignments or range-roles jobs exist.
Values are written out literally (no application imports), like every revision.
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "f2c9a4e6b183"
down_revision: str | Sequence[str] | None = "e4b8d1f6a372"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

LAB = "'00000000-0000-0000-0000-000000000000'::uuid"
KINDS = (
    "'train_isolation_forest', 'train_autoencoder', 'learn_novelty_baseline', "
    "'check_novelty_drift', 'activate_model', 'retire_model', 'service_action', "
    "'start_sensor', 'stop_sensor', "
    "'train_network_detectors', 'calibrate_network_fusion', 'activate_detector_bundle', "
    "'start_detection_test', 'evaluate_detection_gates', 'set_detection_mode', "
    "'monitor_detection', 'train_known_threat', 'retention_run', 'build_profiles', "
    "'manage_context_entry'"
)
MEMBERS = (
    ("isolation_forest_version_id", "isolation_forest"),
    ("autoencoder_version_id", "autoencoder"),
    ("novelty_baseline_version_id", "novelty_baseline"),
    ("known_threat_version_id", "known_threat"),
    ("calibration_version_id", "fusion_calibration"),
)
GUARD_MODEL_VERSION = """
CREATE OR REPLACE FUNCTION adis.guard_model_version() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog AS $$
BEGIN
  IF TG_OP = 'DELETE' THEN
    RAISE EXCEPTION 'model versions are auditable; retire instead' USING ERRCODE = '23514';
  END IF;
  IF ROW(OLD.id, OLD.model_type, OLD.model_name, OLD.version, OLD.created_at{old_scope})
     IS DISTINCT FROM
     ROW(NEW.id, NEW.model_type, NEW.model_name, NEW.version, NEW.created_at{new_scope}) THEN
    RAISE EXCEPTION 'model identity is immutable' USING ERRCODE = '23514';
  END IF;
  IF OLD.artifact_checksum IS NOT NULL AND
     ROW(OLD.artifact_path, OLD.artifact_bucket, OLD.artifact_checksum,
         OLD.feature_schema_version, OLD.preprocessing_version, OLD.training_dataset,
         OLD.training_started_at, OLD.training_completed_at,
         OLD.hyperparameters, OLD.metadata)
     IS DISTINCT FROM
     ROW(NEW.artifact_path, NEW.artifact_bucket, NEW.artifact_checksum,
         NEW.feature_schema_version, NEW.preprocessing_version, NEW.training_dataset,
         NEW.training_started_at, NEW.training_completed_at,
         NEW.hyperparameters, NEW.metadata) THEN
    RAISE EXCEPTION 'sealed model metadata is immutable' USING ERRCODE = '23514';
  END IF;
  IF OLD.status <> 'training' AND OLD.metrics IS DISTINCT FROM NEW.metrics THEN
    RAISE EXCEPTION 'candidate evaluation is immutable' USING ERRCODE = '23514';
  END IF;
  IF OLD.status <> NEW.status AND NOT (
       (OLD.status = 'training' AND NEW.status IN ('candidate', 'failed')) OR
       (OLD.status = 'candidate' AND NEW.status IN ('active', 'failed')) OR
       (OLD.status = 'active' AND NEW.status = 'retired') OR
       (OLD.status = 'retired' AND NEW.status = 'active')) THEN
    RAISE EXCEPTION 'invalid model lifecycle transition' USING ERRCODE = '23514';
  END IF;
  NEW.updated_at = clock_timestamp();
  RETURN NEW;
END $$
"""


def _guard_bundle(role_condition: str) -> str:
    # Built only from the module constant MEMBERS: no input reaches this SQL.
    checks = "\n".join(
        f"""
                IF NEW.{name} IS NOT NULL AND NOT EXISTS (
                    SELECT 1 FROM adis.model_versions AS mv
                    WHERE mv.id = NEW.{name} AND mv.model_type = '{family}'
                      AND mv.network_id = NEW.network_id{role_condition}
                      AND mv.status IN ('candidate', 'active', 'retired')
                ) THEN
                    RAISE EXCEPTION 'bundle member {name} is not a validated {family} '
                        'version of the bundle''s network' USING ERRCODE = '23514';
                END IF;"""  # noqa: S608
        for name, family in MEMBERS
    )
    return f"""
            CREATE OR REPLACE FUNCTION adis.guard_detector_bundle() RETURNS trigger
            LANGUAGE plpgsql SET search_path = '' AS $$
            BEGIN
                IF TG_OP <> 'INSERT' THEN
                    RAISE EXCEPTION 'detector bundles are immutable' USING ERRCODE = '23514';
                END IF;{checks}
                RETURN NEW;
            END
            $$
            """


def _replace(table: str, column: str, values: str) -> None:
    name = op.f(f"ck_{table}_{column}")
    op.drop_constraint(name, table, schema="adis", type_="check")
    op.create_check_constraint(name, table, f"{column} IN ({values})", schema="adis")


def upgrade() -> None:
    """Add range roles, role models and the bundle scope."""
    n = "network_profiles"
    op.add_column(
        n,
        sa.Column(
            "range_roles",
            postgresql.JSONB(astext_type=sa.Text()),
            server_default=sa.text("'[]'::jsonb"),
            nullable=False,
        ),
        schema="adis",
    )
    op.create_check_constraint(
        op.f("ck_network_profiles_range_roles_array"),
        n,
        "jsonb_typeof(range_roles) = 'array'",
        schema="adis",
    )

    m = "model_versions"
    op.add_column(m, sa.Column("scope_role", sa.String(32), nullable=True), schema="adis")
    op.create_check_constraint(
        op.f("ck_model_versions_scope_role"),
        m,
        "scope_role IS NULL OR (network_id IS NOT NULL AND scope_role ~ '^[a-z][a-z0-9_]{0,31}$')",
        schema="adis",
    )
    op.drop_index("uq_model_versions_active_scope", table_name=m, schema="adis")
    op.create_index(
        "uq_model_versions_active_scope",
        m,
        [
            "model_type",
            sa.text(f"COALESCE(network_id, {LAB})"),
            sa.text("COALESCE(scope_role, '')"),
        ],
        unique=True,
        schema="adis",
        postgresql_where=sa.text("is_active"),
    )
    op.execute(
        sa.text(
            GUARD_MODEL_VERSION.format(
                old_scope=", OLD.network_id, OLD.scope_role",
                new_scope=", NEW.network_id, NEW.scope_role",
            )
        )
    )

    b = "detector_bundles"
    op.add_column(b, sa.Column("feature_set", sa.String(16), nullable=True), schema="adis")
    op.add_column(
        b, sa.Column("scope", postgresql.JSONB(astext_type=sa.Text()), nullable=True), schema="adis"
    )
    op.add_column(b, sa.Column("scope_fingerprint", sa.String(64), nullable=True), schema="adis")
    op.create_check_constraint(
        op.f("ck_detector_bundles_scope"),
        b,
        "(scope IS NULL) = (scope_fingerprint IS NULL) AND "
        "(scope IS NULL OR jsonb_typeof(scope) = 'object') AND "
        "(scope_fingerprint IS NULL OR scope_fingerprint ~ '^[a-f0-9]{64}$')",
        schema="adis",
    )
    op.execute(sa.text(_guard_bundle("\n                      AND mv.scope_role IS NULL")))

    r = "detector_bundle_roles"
    op.create_table(
        r,
        sa.Column("bundle_id", sa.Uuid(), nullable=False),
        sa.Column("role", sa.String(32), nullable=False),
        sa.Column("family", sa.String(32), nullable=False),
        sa.Column("network_id", sa.Uuid(), nullable=False),
        sa.Column("model_version_id", sa.Uuid(), nullable=False),
        sa.PrimaryKeyConstraint(
            "bundle_id", "role", "family", name=op.f("pk_detector_bundle_roles")
        ),
        sa.ForeignKeyConstraint(
            ["bundle_id", "network_id"],
            ["adis.detector_bundles.id", "adis.detector_bundles.network_id"],
            name=op.f("fk_detector_bundle_roles_bundle_id_detector_bundles"),
        ),
        sa.ForeignKeyConstraint(
            ["model_version_id"],
            ["adis.model_versions.id"],
            name=op.f("fk_detector_bundle_roles_model_version_id_model_versions"),
        ),
        sa.CheckConstraint(
            "family IN ('isolation_forest', 'autoencoder')",
            name=op.f("ck_detector_bundle_roles_family"),
        ),
        sa.CheckConstraint(
            "role ~ '^[a-z][a-z0-9_]{0,31}$'", name=op.f("ck_detector_bundle_roles_role")
        ),
        schema="adis",
    )
    op.create_index(
        "ix_detector_bundle_roles_model_version_id", r, ["model_version_id"], schema="adis"
    )
    op.execute(f"ALTER TABLE adis.{r} ENABLE ROW LEVEL SECURITY")
    op.execute(
        sa.text(
            """
            CREATE FUNCTION adis.guard_detector_bundle_role() RETURNS trigger
            LANGUAGE plpgsql SET search_path = '' AS $$
            BEGIN
                IF TG_OP <> 'INSERT' THEN
                    RAISE EXCEPTION 'detector bundles are immutable' USING ERRCODE = '23514';
                END IF;
                IF NOT EXISTS (
                    SELECT 1 FROM adis.model_versions AS mv
                    WHERE mv.id = NEW.model_version_id AND mv.model_type = NEW.family
                      AND mv.network_id = NEW.network_id AND mv.scope_role = NEW.role
                      AND mv.status IN ('candidate', 'active', 'retired')
                ) THEN
                    RAISE EXCEPTION 'a role model must be a validated version of its family, '
                        'network and role' USING ERRCODE = '23514';
                END IF;
                RETURN NEW;
            END
            $$
            """
        )
    )
    op.execute(
        sa.text(
            "CREATE TRIGGER guard_detector_bundle_role BEFORE INSERT OR UPDATE OR DELETE "
            "ON adis.detector_bundle_roles FOR EACH ROW "
            "EXECUTE FUNCTION adis.guard_detector_bundle_role()"
        )
    )
    _replace("control_jobs", "kind", f"{KINDS}, 'set_range_roles'")


def downgrade() -> None:
    """Remove them; refused while role models, role assignments or their jobs exist."""
    op.execute(
        """
        DO $$
        BEGIN
            IF EXISTS (SELECT 1 FROM adis.model_versions WHERE scope_role IS NOT NULL)
               OR EXISTS (SELECT 1 FROM adis.network_profiles WHERE range_roles <> '[]'::jsonb)
               OR EXISTS (SELECT 1 FROM adis.detector_bundles WHERE scope IS NOT NULL)
               OR EXISTS (SELECT 1 FROM adis.control_jobs WHERE kind = 'set_range_roles') THEN
                RAISE EXCEPTION 'role models or range roles exist; they are not deleted';
            END IF;
        END $$;
        """
    )
    _replace("control_jobs", "kind", KINDS)
    op.execute(sa.text("DROP TABLE adis.detector_bundle_roles"))
    op.execute(sa.text("DROP FUNCTION adis.guard_detector_bundle_role()"))
    op.execute(sa.text(_guard_bundle("")))
    b = "detector_bundles"
    op.drop_constraint(op.f("ck_detector_bundles_scope"), b, schema="adis", type_="check")
    for column in ("scope_fingerprint", "scope", "feature_set"):
        op.drop_column(b, column, schema="adis")
    m = "model_versions"
    op.execute(
        sa.text(
            GUARD_MODEL_VERSION.format(old_scope=", OLD.network_id", new_scope=", NEW.network_id")
        )
    )
    op.drop_index("uq_model_versions_active_scope", table_name=m, schema="adis")
    op.create_index(
        "uq_model_versions_active_scope",
        m,
        ["model_type", sa.text(f"COALESCE(network_id, {LAB})")],
        unique=True,
        schema="adis",
        postgresql_where=sa.text("is_active"),
    )
    op.drop_constraint(op.f("ck_model_versions_scope_role"), m, schema="adis", type_="check")
    op.drop_column(m, "scope_role", schema="adis")
    n = "network_profiles"
    op.drop_constraint(
        op.f("ck_network_profiles_range_roles_array"), n, schema="adis", type_="check"
    )
    op.drop_column(n, "range_roles", schema="adis")
