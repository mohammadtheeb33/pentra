"""The retention pass's predicate, settings and job contract (Step 2.18-c), without a database."""

import pytest
from pydantic import ValidationError

from packages.config import Environment, RetentionSettings
from packages.control.contracts import PARAMS, RetentionParams, parse_params
from packages.database.models.control import JOB_KINDS
from packages.database.retention import TARGETS, Reference, RetentionError, Target, predicate


def test_targets_delete_results_before_vectors_before_events() -> None:
    assert [target.table for target in TARGETS] == [
        "anomaly_results",
        "feature_vectors",
        "security_events",
    ]


def test_every_reference_guards_the_rows_it_points_to() -> None:
    found = [
        Reference("adis", "threat_events", "event_id", "event_id"),
        Reference("adis", "anomaly_results", "event_id", "event_id"),
    ]
    sql = predicate(TARGETS[2], found)
    assert '"received_at" < :cutoff' in sql
    assert 'FROM "adis"."threat_events" r WHERE r."event_id" = t."event_id"' in sql
    assert 'FROM "adis"."anomaly_results" r WHERE r."event_id" = t."event_id"' in sql
    assert "jsonb_to_recordset(CAST(:protected AS jsonb))" in sql


def test_pending_results_are_the_outbox() -> None:
    assert "t.published_at IS NOT NULL" in predicate(TARGETS[0], [])


def test_unexpected_identifiers_are_refused() -> None:
    with pytest.raises(RetentionError):
        predicate(Target("x", "created_at; DROP TABLE y", "retention_raw_events_days"), [])


def test_settings_are_off_dry_and_never_shorter_than_a_week() -> None:
    settings = RetentionSettings.model_validate({"app_env": Environment.TEST})
    assert (settings.retention_enabled, settings.retention_dry_run) == (False, True)
    assert (
        settings.retention_raw_events_days,
        settings.retention_vectors_days,
        settings.retention_results_days,
    ) == (30, 90, 365)
    with pytest.raises(ValidationError):
        RetentionSettings.model_validate(
            {"app_env": Environment.TEST, "retention_raw_events_days": 6}
        )


def test_the_job_is_a_dry_run_unless_asked() -> None:
    assert "retention_run" in JOB_KINDS
    assert PARAMS["retention_run"] is RetentionParams
    assert parse_params("retention_run", {}) == RetentionParams(dry_run=True)
    with pytest.raises(ValidationError):
        parse_params("retention_run", {"dry_run": True, "tables": ["threats"]})
