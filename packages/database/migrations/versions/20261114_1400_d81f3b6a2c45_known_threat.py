"""known threat: the known-threat behavior class and training job kind

Revision ID: d81f3b6a2c45
Revises: c4a8e2f61d97

Phase 2 development Step 2.13 (docs/PHASE2_DEVELOPMENT_PLAN.md, packages/known_threat).

* ``detection_activities.behavior_class`` also accepts ``known_threat``: an eligible
  known-threat model raised the published decision;
* ``control_jobs.kind`` also accepts ``train_known_threat``.

Downgrading refuses while either is in use (incidents and jobs are history).
Values are written out literally (no application imports), like every revision.
"""

from collections.abc import Sequence

from alembic import op

revision: str = "d81f3b6a2c45"
down_revision: str | Sequence[str] | None = "c4a8e2f61d97"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

CLASSES = "'scan_sweep', 'credential', 'exfil_volume', 'flood_burst', 'anomaly_other'"
KINDS = (
    "'train_isolation_forest', 'train_autoencoder', 'learn_novelty_baseline', "
    "'check_novelty_drift', 'activate_model', 'retire_model', 'service_action', "
    "'start_sensor', 'stop_sensor', "
    "'train_network_detectors', 'calibrate_network_fusion', 'activate_detector_bundle', "
    "'start_detection_test', 'evaluate_detection_gates', 'set_detection_mode', "
    "'monitor_detection'"
)


def _replace(table: str, column: str, values: str) -> None:
    name = op.f(f"ck_{table}_{column}")
    op.drop_constraint(name, table, schema="adis", type_="check")
    op.create_check_constraint(name, table, f"{column} IN ({values})", schema="adis")


def upgrade() -> None:
    """Accept the known-threat class and job kind."""
    _replace("detection_activities", "behavior_class", f"{CLASSES}, 'known_threat'")
    _replace("control_jobs", "kind", f"{KINDS}, 'train_known_threat'")


def downgrade() -> None:
    """Restore the previous checks; refused while the new values are in use."""
    op.execute(
        """
        DO $$
        BEGIN
            IF EXISTS (SELECT 1 FROM adis.detection_activities
                       WHERE behavior_class = 'known_threat')
               OR EXISTS (SELECT 1 FROM adis.control_jobs WHERE kind = 'train_known_threat') THEN
                RAISE EXCEPTION 'known-threat activities or jobs exist; they are history';
            END IF;
        END $$;
        """
    )
    _replace("detection_activities", "behavior_class", CLASSES)
    _replace("control_jobs", "kind", KINDS)
