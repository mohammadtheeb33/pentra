"""retention job: the control-plane job kind of a retention pass

Revision ID: a3f9c2e7b415
Revises: d81f3b6a2c45

Phase 2 development Step 2.18-c (docs/PHASE2_DEVELOPMENT_PLAN.md, packages/database/retention.py).
``control_jobs.kind`` also accepts ``retention_run``. Nothing else changes; downgrading
refuses while a retention job exists (jobs are history).

Values are written out literally (no application imports), like every revision.
"""

from collections.abc import Sequence

from alembic import op

revision: str = "a3f9c2e7b415"
down_revision: str | Sequence[str] | None = "d81f3b6a2c45"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

KINDS = (
    "'train_isolation_forest', 'train_autoencoder', 'learn_novelty_baseline', "
    "'check_novelty_drift', 'activate_model', 'retire_model', 'service_action', "
    "'start_sensor', 'stop_sensor', "
    "'train_network_detectors', 'calibrate_network_fusion', 'activate_detector_bundle', "
    "'start_detection_test', 'evaluate_detection_gates', 'set_detection_mode', "
    "'monitor_detection', 'train_known_threat'"
)


def _replace(values: str) -> None:
    name = op.f("ck_control_jobs_kind")
    op.drop_constraint(name, "control_jobs", schema="adis", type_="check")
    op.create_check_constraint(name, "control_jobs", f"kind IN ({values})", schema="adis")


def upgrade() -> None:
    """Accept the retention job kind."""
    _replace(f"{KINDS}, 'retention_run'")


def downgrade() -> None:
    """Restore the previous check; refused while retention jobs exist."""
    op.execute(
        """
        DO $$
        BEGIN
            IF EXISTS (SELECT 1 FROM adis.control_jobs WHERE kind = 'retention_run') THEN
                RAISE EXCEPTION 'retention jobs exist; they are history and are not deleted';
            END IF;
        END $$;
        """
    )
    _replace(KINDS)
