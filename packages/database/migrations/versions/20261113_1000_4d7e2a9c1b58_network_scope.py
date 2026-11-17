"""network scope: detection state, models and results belong to one network

Revision ID: 4d7e2a9c1b58
Revises: e8c41f7a2d63

Phase 2 development Step 2.9 (docs/PHASE2_DEVELOPMENT_PLAN.md): the identity of every
piece of detection state is ``(network_id, host_id)``; ``network_id`` NULL is the lab.

* ``feature_vectors.network_id``: written by the feature generator, which resolves the
  event's agent with the same rule as ``assign_event_network``. Backfilled from the events.
* ``anomaly_results.network_id``: set on insert by trigger ``assign_anomaly_network`` from
  the result's feature vector (fusion saves only after that vector is committed). The
  backfill of existing rows runs with ``anomaly_result_immutable`` disabled inside this
  transaction only; the column is not evidence, it is derived from the vector.
* ``network_profiles.agent_id`` can no longer change once set (``guard_network_agent``),
  so resolving an agent always gives the network its events were stored under.
* ``model_versions.network_id``: part of the immutable identity. At most one active
  version per family **and network** (``uq_model_versions_active_scope``).
* ``detector_bundles``: an immutable set of one network's model versions (Isolation
  Forest, Autoencoder, and later novelty baseline, known-threat model and fusion
  calibration). A trigger checks every member's family and network.
* ``network_active_bundles``: the bundle a network decides with, at most one per network.
  Its composite foreign key ``(bundle_id, network_id)`` makes a network's active bundle
  always one of its own; a separate table avoids a foreign-key cycle with
  ``network_profiles``.
* ``network_profiles.detection_mode`` (``learning`` by default, ``shadow``,
  ``enforcing``) and the append-only journal ``network_detection_events``.

Values are written out literally (no application imports), like every revision.
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "4d7e2a9c1b58"
down_revision: str | Sequence[str] | None = "e8c41f7a2d63"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

TIMESTAMPTZ = sa.DateTime(timezone=True)
LAB = "'00000000-0000-0000-0000-000000000000'::uuid"
MODES = "('learning', 'shadow', 'enforcing')"
MEMBERS = (
    ("isolation_forest_version_id", "isolation_forest", False),
    ("autoencoder_version_id", "autoencoder", False),
    ("novelty_baseline_version_id", "novelty_baseline", True),
    ("known_threat_version_id", "known_threat", True),
    ("calibration_version_id", "fusion_calibration", True),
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


def _ck(table: str, name: str, condition: str) -> sa.CheckConstraint:
    return sa.CheckConstraint(condition, name=op.f(f"ck_{table}_{name}"))


def _network_fk(table: str) -> None:
    op.create_foreign_key(
        op.f(f"fk_{table}_network_id_network_profiles"),
        table,
        "network_profiles",
        ["network_id"],
        ["id"],
        source_schema="adis",
        referent_schema="adis",
    )


def upgrade() -> None:
    """Scope vectors, results and models by network; add bundles, modes and their journal."""
    v = "feature_vectors"
    op.add_column(v, sa.Column("network_id", sa.Uuid(), nullable=True), schema="adis")
    _network_fk(v)
    op.execute(
        sa.text(
            """
            UPDATE adis.feature_vectors AS fv SET network_id = ev.network_id
            FROM adis.security_events AS ev
            WHERE ev.event_id = fv.event_id AND ev.network_id IS NOT NULL
            """
        )
    )
    op.create_index(
        "ix_feature_vectors_network_id_host_id_window_end",
        v,
        ["network_id", "host_id", "window_end"],
        schema="adis",
    )

    a = "anomaly_results"
    op.add_column(a, sa.Column("network_id", sa.Uuid(), nullable=True), schema="adis")
    _network_fk(a)
    op.execute(sa.text("ALTER TABLE adis.anomaly_results DISABLE TRIGGER anomaly_result_immutable"))
    op.execute(
        sa.text(
            """
            UPDATE adis.anomaly_results AS ar SET network_id = fv.network_id
            FROM adis.feature_vectors AS fv
            WHERE fv.id = ar.feature_vector_id AND fv.network_id IS NOT NULL
            """
        )
    )
    op.execute(sa.text("ALTER TABLE adis.anomaly_results ENABLE TRIGGER anomaly_result_immutable"))
    op.create_index(
        "ix_anomaly_results_network_id_host_id_created_at",
        a,
        ["network_id", "host_id", "created_at"],
        schema="adis",
    )
    op.execute(
        sa.text(
            """
            CREATE FUNCTION adis.assign_anomaly_network() RETURNS trigger
            LANGUAGE plpgsql SET search_path = '' AS $$
            BEGIN
                SELECT fv.network_id INTO NEW.network_id
                FROM adis.feature_vectors AS fv WHERE fv.id = NEW.feature_vector_id;
                RETURN NEW;
            END
            $$
            """
        )
    )
    op.execute(
        sa.text(
            "CREATE TRIGGER assign_anomaly_network BEFORE INSERT ON adis.anomaly_results "
            "FOR EACH ROW EXECUTE FUNCTION adis.assign_anomaly_network()"
        )
    )

    op.execute(
        sa.text(
            """
            CREATE FUNCTION adis.guard_network_agent() RETURNS trigger
            LANGUAGE plpgsql SET search_path = '' AS $$
            BEGIN
                IF OLD.agent_id IS NOT NULL AND NEW.agent_id IS DISTINCT FROM OLD.agent_id THEN
                    RAISE EXCEPTION 'a network''s agent binding is immutable'
                        USING ERRCODE = '23514';
                END IF;
                RETURN NEW;
            END
            $$
            """
        )
    )
    op.execute(
        sa.text(
            "CREATE TRIGGER guard_network_agent BEFORE UPDATE ON adis.network_profiles "
            "FOR EACH ROW EXECUTE FUNCTION adis.guard_network_agent()"
        )
    )

    m = "model_versions"
    op.add_column(m, sa.Column("network_id", sa.Uuid(), nullable=True), schema="adis")
    _network_fk(m)
    op.execute(
        sa.text(
            GUARD_MODEL_VERSION.format(old_scope=", OLD.network_id", new_scope=", NEW.network_id")
        )
    )
    op.drop_index("uq_model_versions_active_family", table_name=m, schema="adis")
    op.create_index(
        "uq_model_versions_active_scope",
        m,
        ["model_type", sa.text(f"COALESCE(network_id, {LAB})")],
        unique=True,
        schema="adis",
        postgresql_where=sa.text("is_active"),
    )
    op.create_index(
        "ix_model_versions_network_id_model_type",
        m,
        ["network_id", "model_type"],
        schema="adis",
        postgresql_where=sa.text("network_id IS NOT NULL"),
    )

    b = "detector_bundles"
    columns = [sa.Column(name, sa.Uuid(), nullable=optional) for name, _family, optional in MEMBERS]
    op.create_table(
        b,
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("network_id", sa.Uuid(), nullable=False),
        *columns,
        sa.Column("created_by", sa.String(128), nullable=False),
        sa.Column("reason", sa.String(512), nullable=False),
        sa.Column("created_at", TIMESTAMPTZ, server_default=sa.text("now()"), nullable=False),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_detector_bundles")),
        sa.ForeignKeyConstraint(
            ["network_id"],
            ["adis.network_profiles.id"],
            name=op.f("fk_detector_bundles_network_id_network_profiles"),
        ),
        *(
            sa.ForeignKeyConstraint(
                [name],
                ["adis.model_versions.id"],
                name=op.f(f"fk_detector_bundles_{name}_model_versions"),
            )
            for name, _family, _optional in MEMBERS
        ),
        sa.UniqueConstraint("id", "network_id", name=op.f("uq_detector_bundles_id")),
        _ck(b, "reason", "char_length(btrim(reason)) BETWEEN 1 AND 512"),
        schema="adis",
    )
    op.create_index(
        "ix_detector_bundles_network_id_created_at",
        b,
        ["network_id", "created_at"],
        schema="adis",
    )
    # Built only from the module constant MEMBERS: no input reaches this SQL.
    member_checks = "\n".join(
        f"""
                IF NEW.{name} IS NOT NULL AND NOT EXISTS (
                    SELECT 1 FROM adis.model_versions AS mv
                    WHERE mv.id = NEW.{name} AND mv.model_type = '{family}'
                      AND mv.network_id = NEW.network_id
                      AND mv.status IN ('candidate', 'active', 'retired')
                ) THEN
                    RAISE EXCEPTION 'bundle member {name} is not a validated {family} '
                        'version of the bundle''s network' USING ERRCODE = '23514';
                END IF;"""  # noqa: S608
        for name, family, _optional in MEMBERS
    )
    op.execute(
        sa.text(
            f"""
            CREATE FUNCTION adis.guard_detector_bundle() RETURNS trigger
            LANGUAGE plpgsql SET search_path = '' AS $$
            BEGIN
                IF TG_OP <> 'INSERT' THEN
                    RAISE EXCEPTION 'detector bundles are immutable' USING ERRCODE = '23514';
                END IF;{member_checks}
                RETURN NEW;
            END
            $$
            """
        )
    )
    op.execute(
        sa.text(
            "CREATE TRIGGER guard_detector_bundle BEFORE INSERT OR UPDATE OR DELETE "
            "ON adis.detector_bundles FOR EACH ROW EXECUTE FUNCTION adis.guard_detector_bundle()"
        )
    )

    n = "network_profiles"
    op.add_column(
        n,
        sa.Column(
            "detection_mode", sa.String(16), server_default=sa.text("'learning'"), nullable=False
        ),
        schema="adis",
    )
    op.create_check_constraint(
        op.f("ck_network_profiles_detection_mode"), n, f"detection_mode IN {MODES}", schema="adis"
    )

    s = "network_active_bundles"
    op.create_table(
        s,
        sa.Column("network_id", sa.Uuid(), nullable=False),
        sa.Column("bundle_id", sa.Uuid(), nullable=False),
        sa.Column("activated_by", sa.String(128), nullable=False),
        sa.Column("activated_at", TIMESTAMPTZ, server_default=sa.text("now()"), nullable=False),
        sa.PrimaryKeyConstraint("network_id", name=op.f("pk_network_active_bundles")),
        sa.ForeignKeyConstraint(
            ["network_id"],
            ["adis.network_profiles.id"],
            name=op.f("fk_network_active_bundles_network_id_network_profiles"),
        ),
        sa.ForeignKeyConstraint(
            ["bundle_id", "network_id"],
            ["adis.detector_bundles.id", "adis.detector_bundles.network_id"],
            name=op.f("fk_network_active_bundles_bundle_id_detector_bundles"),
        ),
        schema="adis",
    )

    j = "network_detection_events"
    op.create_table(
        j,
        sa.Column("id", sa.Uuid(), server_default=sa.text("gen_random_uuid()"), nullable=False),
        sa.Column("network_id", sa.Uuid(), nullable=False),
        sa.Column("action", sa.String(32), nullable=False),
        sa.Column("from_mode", sa.String(16), nullable=True),
        sa.Column("to_mode", sa.String(16), nullable=False),
        sa.Column("bundle_id", sa.Uuid(), nullable=True),
        sa.Column("actor", sa.String(128), nullable=False),
        sa.Column("reason", sa.String(512), nullable=False),
        sa.Column(
            "details",
            sa.dialects.postgresql.JSONB(),
            server_default=sa.text("'{}'::jsonb"),
            nullable=False,
        ),
        sa.Column("created_at", TIMESTAMPTZ, server_default=sa.text("now()"), nullable=False),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_network_detection_events")),
        sa.ForeignKeyConstraint(
            ["network_id"],
            ["adis.network_profiles.id"],
            name=op.f("fk_network_detection_events_network_id_network_profiles"),
        ),
        sa.ForeignKeyConstraint(
            ["bundle_id"],
            ["adis.detector_bundles.id"],
            name=op.f("fk_network_detection_events_bundle_id_detector_bundles"),
        ),
        _ck(j, "from_mode", f"from_mode IS NULL OR from_mode IN {MODES}"),
        _ck(j, "to_mode", f"to_mode IN {MODES}"),
        _ck(j, "details_object", "jsonb_typeof(details) = 'object'"),
        _ck(j, "reason", "char_length(btrim(reason)) BETWEEN 1 AND 512"),
        schema="adis",
    )
    op.create_index(
        "ix_network_detection_events_network_id_created_at",
        j,
        ["network_id", "created_at"],
        schema="adis",
    )
    op.execute(
        sa.text(
            """
            CREATE FUNCTION adis.guard_network_detection_event() RETURNS trigger
            LANGUAGE plpgsql SET search_path = '' AS $$
            BEGIN
                RAISE EXCEPTION 'the network detection journal is append only'
                    USING ERRCODE = '23514';
            END
            $$
            """
        )
    )
    op.execute(
        sa.text(
            "CREATE TRIGGER guard_network_detection_event BEFORE UPDATE OR DELETE "
            "ON adis.network_detection_events "
            "FOR EACH ROW EXECUTE FUNCTION adis.guard_network_detection_event()"
        )
    )
    for table in (b, s, j):
        op.execute(f"ALTER TABLE adis.{table} ENABLE ROW LEVEL SECURITY")


def downgrade() -> None:
    """Remove network scope.

    Restoring one active version per family fails while two networks each have an active
    version of the same family: retire network versions first.
    """
    op.execute(sa.text("DROP TABLE adis.network_detection_events"))
    op.execute(sa.text("DROP FUNCTION adis.guard_network_detection_event()"))
    op.execute(sa.text("DROP TABLE adis.network_active_bundles"))
    n = "network_profiles"
    op.drop_constraint(op.f("ck_network_profiles_detection_mode"), n, schema="adis", type_="check")
    op.drop_column(n, "detection_mode", schema="adis")
    op.execute(sa.text("DROP TABLE adis.detector_bundles"))
    op.execute(sa.text("DROP FUNCTION adis.guard_detector_bundle()"))

    m = "model_versions"
    op.drop_index("ix_model_versions_network_id_model_type", table_name=m, schema="adis")
    op.drop_index("uq_model_versions_active_scope", table_name=m, schema="adis")
    op.create_index(
        "uq_model_versions_active_family",
        m,
        ["model_type"],
        unique=True,
        schema="adis",
        postgresql_where=sa.text("is_active"),
    )
    op.execute(sa.text(GUARD_MODEL_VERSION.format(old_scope="", new_scope="")))
    op.drop_constraint(
        op.f("fk_model_versions_network_id_network_profiles"), m, schema="adis", type_="foreignkey"
    )
    op.drop_column(m, "network_id", schema="adis")

    op.execute(sa.text("DROP TRIGGER guard_network_agent ON adis.network_profiles"))
    op.execute(sa.text("DROP FUNCTION adis.guard_network_agent()"))

    a = "anomaly_results"
    op.execute(sa.text("DROP TRIGGER assign_anomaly_network ON adis.anomaly_results"))
    op.execute(sa.text("DROP FUNCTION adis.assign_anomaly_network()"))
    op.drop_index("ix_anomaly_results_network_id_host_id_created_at", table_name=a, schema="adis")
    op.drop_constraint(
        op.f("fk_anomaly_results_network_id_network_profiles"), a, schema="adis", type_="foreignkey"
    )
    op.drop_column(a, "network_id", schema="adis")

    v = "feature_vectors"
    op.drop_index("ix_feature_vectors_network_id_host_id_window_end", table_name=v, schema="adis")
    op.drop_constraint(
        op.f("fk_feature_vectors_network_id_network_profiles"), v, schema="adis", type_="foreignkey"
    )
    op.drop_column(v, "network_id", schema="adis")
