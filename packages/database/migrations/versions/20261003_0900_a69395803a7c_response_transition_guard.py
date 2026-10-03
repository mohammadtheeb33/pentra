"""response transition guard: the state machine and finished records, enforced in the database

Revision ID: a69395803a7c
Revises: e6c1a4b8d392

ADIS-P45-009. ``response_actions`` is the current state of a response and is updated by
the engine through ``packages.execution.states.TRANSITIONS`` (compare-and-set). Until now
nothing in the database stopped another writer from rewriting a finished response, for
example turning a failed verification into a success that immune memory would then learn.
The trigger enforces, for every update:

- the response's identity never changes (decision, generation, anomaly, threat, host,
  action, impact, target, dry run, lab mode, requester, idempotency key, observation and
  creation times);
- a status change follows the state machine (the same table as ``TRANSITIONS``);
- ``rolled_back`` and ``cancelled`` responses are final;
- once execution is over (``successful``, ``failed`` and every rollback status), the
  execution record (start, approval, execution and verification results) is frozen.

Values are written out literally (no application imports), like every revision.
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "a69395803a7c"
down_revision: str | Sequence[str] | None = "e6c1a4b8d392"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    """Create the guard function and its trigger."""
    op.execute(
        sa.text("""
        CREATE FUNCTION adis.guard_response_transition() RETURNS trigger
        LANGUAGE plpgsql SET search_path = pg_catalog AS $$
        BEGIN
          IF ROW(OLD.id, OLD.decision_id, OLD.generation, OLD.anomaly_result_id, OLD.threat_id,
                 OLD.host_id, OLD.action_type, OLD.impact, OLD.target_type, OLD.target_id,
                 OLD.dry_run, OLD.lab_mode, OLD.requested_by, OLD.idempotency_key,
                 OLD.observed_at, OLD.created_at)
             IS DISTINCT FROM
             ROW(NEW.id, NEW.decision_id, NEW.generation, NEW.anomaly_result_id, NEW.threat_id,
                 NEW.host_id, NEW.action_type, NEW.impact, NEW.target_type, NEW.target_id,
                 NEW.dry_run, NEW.lab_mode, NEW.requested_by, NEW.idempotency_key,
                 NEW.observed_at, NEW.created_at) THEN
            RAISE EXCEPTION 'a response''s identity is immutable' USING ERRCODE = '23514';
          END IF;
          IF OLD.status IN ('rolled_back', 'cancelled') THEN
            RAISE EXCEPTION 'a % response is final', OLD.status USING ERRCODE = '23514';
          END IF;
          IF NEW.status IS DISTINCT FROM OLD.status AND NOT (
               (OLD.status = 'recommended' AND NEW.status IN
                  ('executing', 'pending_approval', 'approved', 'cancelled', 'failed'))
            OR (OLD.status = 'pending_approval' AND NEW.status IN ('approved', 'cancelled'))
            OR (OLD.status = 'approved' AND NEW.status IN ('executing', 'cancelled', 'failed'))
            OR (OLD.status = 'executing' AND NEW.status IN
                  ('successful', 'failed', 'rolling_back'))
            OR (OLD.status IN ('successful', 'failed') AND NEW.status = 'rollback_pending')
            OR (OLD.status = 'rollback_pending' AND NEW.status IN
                  ('rolling_back', 'rollback_failed'))
            OR (OLD.status = 'rolling_back' AND NEW.status IN ('rolled_back', 'rollback_failed'))
            OR (OLD.status = 'rollback_failed' AND NEW.status = 'rollback_pending')
          ) THEN
            RAISE EXCEPTION 'a response cannot go from % to %', OLD.status, NEW.status
              USING ERRCODE = '23514';
          END IF;
          IF OLD.status IN ('successful', 'failed', 'rollback_pending', 'rolling_back',
                            'rollback_failed')
             AND ROW(OLD.started_at, OLD.approved_by, OLD.approved_at, OLD.execution_result,
                     OLD.verification_result)
                 IS DISTINCT FROM
                 ROW(NEW.started_at, NEW.approved_by, NEW.approved_at, NEW.execution_result,
                     NEW.verification_result) THEN
            RAISE EXCEPTION 'a finished execution''s record is immutable' USING ERRCODE = '23514';
          END IF;
          RETURN NEW;
        END $$
    """)
    )
    op.execute(
        sa.text(
            "CREATE TRIGGER guard_response_transition BEFORE UPDATE ON adis.response_actions "
            "FOR EACH ROW EXECUTE FUNCTION adis.guard_response_transition()"
        )
    )


def downgrade() -> None:
    """Remove the trigger and its function."""
    op.execute("DROP TRIGGER guard_response_transition ON adis.response_actions")
    op.execute("DROP FUNCTION adis.guard_response_transition()")
