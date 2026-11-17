"""lifecycle jobs: the control-plane job kinds of a network's detection lifecycle

Revision ID: c4a8e2f61d97
Revises: 9e1c5a7b3d20

Phase 2 development Step 2.12 (docs/PHASE2_DEVELOPMENT_PLAN.md, packages/detection_lifecycle).
``control_jobs.kind`` accepts seven more kinds: ``train_network_detectors``,
``calibrate_network_fusion``, ``activate_detector_bundle``, ``start_detection_test``,
``evaluate_detection_gates``, ``set_detection_mode`` and ``monitor_detection``. Nothing
else changes; downgrading refuses while a job of a new kind exists (jobs are history).

Values are written out literally (no application imports), like every revision.
"""

from collections.abc import Sequence

from alembic import op

revision: str = "c4a8e2f61d97"
down_revision: str | Sequence[str] | None = "9e1c5a7b3d20"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

PREVIOUS = (
    "'train_isolation_forest', 'train_autoencoder', 'learn_novelty_baseline', "
    "'check_novelty_drift', 'activate_model', 'retire_model', 'service_action', "
    "'start_sensor', 'stop_sensor'"
)
ADDED = (
    "'train_network_detectors', 'calibrate_network_fusion', 'activate_detector_bundle', "
    "'start_detection_test', 'evaluate_detection_gates', 'set_detection_mode', "
    "'monitor_detection'"
)


def upgrade() -> None:
    """Replace the kind check with one that also accepts the lifecycle kinds."""
    name = op.f("ck_control_jobs_kind")
    op.drop_constraint(name, "control_jobs", schema="adis", type_="check")
    op.create_check_constraint(
        name, "control_jobs", f"kind IN ({PREVIOUS}, {ADDED})", schema="adis"
    )


def downgrade() -> None:
    """Restore the previous check; refused while lifecycle jobs exist."""
    op.execute(
        f"""
        DO $$
        BEGIN
            IF EXISTS (SELECT 1 FROM adis.control_jobs WHERE kind IN ({ADDED})) THEN
                RAISE EXCEPTION 'lifecycle jobs exist; they are history and are not deleted';
            END IF;
        END $$;
        """  # noqa: S608 - module constants, no input
    )
    name = op.f("ck_control_jobs_kind")
    op.drop_constraint(name, "control_jobs", schema="adis", type_="check")
    op.create_check_constraint(name, "control_jobs", f"kind IN ({PREVIOUS})", schema="adis")
