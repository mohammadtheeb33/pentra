"""Partition maintenance and retention (temporary database; nothing in adis_db)."""

from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import text
from sqlalchemy.exc import IntegrityError

from adis.common.config import Settings
from adis.db.engine import DbRole
from adis.db.maintenance import apply_retention, ensure_partitions, retention_report

pytestmark = pytest.mark.postgres

NOW = datetime(2026, 10, 11, 12, tzinfo=UTC)


def settings_for(pg_settings: Settings, database: str) -> Settings:
    return Settings(_env_file=None, **{**pg_settings.model_dump(), "db_name": database})


def insert_system_event(connection, moment: datetime, uid: str) -> None:
    connection.execute(text(
        "INSERT INTO adis.system_events (event_timestamp, event_uid, hostname, event_type, "
        "data_origin) VALUES (:t, :u, 'syn-host', 'synthetic_test', 'synthetic')"
    ), {"t": moment, "u": uid})  # fmt: skip


def count(engine, sql: str) -> int:
    with engine.connect() as connection:
        return connection.execute(text(sql)).scalar()


@pytest.fixture
def old_data(clean):
    """System events in an old monthly partition, in the default partition and recent ones."""
    with clean[DbRole.MIGRATOR].begin() as connection:
        connection.execute(text(
            "SELECT adis.ensure_monthly_partitions('system_events', DATE '2026-06-01', 1)"
        ))  # fmt: skip
        insert_system_event(connection, datetime(2026, 6, 15, tzinfo=UTC),
                            "00000000-0000-4000-8000-000000000001")  # June partition
        insert_system_event(connection, datetime(2026, 7, 20, tzinfo=UTC),
                            "00000000-0000-4000-8000-000000000002")  # default partition
        insert_system_event(connection, NOW - timedelta(days=1),
                            "00000000-0000-4000-8000-000000000003")  # this month
        connection.execute(text("UPDATE adis.retention_policies SET enabled = false, "
                                "retain_days = NULL, approved_by = NULL, approved_at = NULL"))
    return clean


def test_nothing_is_removed_without_an_approved_policy(old_data, pg_settings, test_database):
    settings = settings_for(pg_settings, test_database)

    report = retention_report(settings, now=NOW)
    result = apply_retention(settings, now=NOW)

    assert any("not configured" in line for line in report)
    assert result == ["No retention policy is enabled and approved: nothing was removed."]
    assert count(old_data[DbRole.READONLY], "SELECT count(*) FROM adis.system_events") == 3


def test_enabling_requires_an_approval(old_data):
    with pytest.raises(IntegrityError), old_data[DbRole.MIGRATOR].begin() as connection:
        connection.execute(text(
            "UPDATE adis.retention_policies SET enabled = true, retain_days = 30 "
            "WHERE table_name = 'system_events'"
        ))  # fmt: skip


def test_approved_policy_drops_old_partitions_and_rows(old_data, pg_settings, test_database):
    with old_data[DbRole.MIGRATOR].begin() as connection:
        connection.execute(text(
            "UPDATE adis.retention_policies SET enabled = true, retain_days = 60, "
            "approved_by = 'test reviewer', approved_at = now() WHERE table_name = 'system_events'"
        ))  # fmt: skip
    settings = settings_for(pg_settings, test_database)

    report = retention_report(settings, now=NOW)
    lines = apply_retention(settings, now=NOW)

    assert any("system_events_p202606" in line for line in report)
    assert "dropped partitions ['system_events_p202606']" in lines[0]
    remaining = count(old_data[DbRole.READONLY], "SELECT count(*) FROM adis.system_events")
    assert remaining == 1  # June (dropped) and July (deleted from default) are gone
    assert count(old_data[DbRole.READONLY],
                 "SELECT count(*) FROM pg_class WHERE relname = 'system_events_p202606'") == 0


def test_partitions_are_created_ahead_and_not_over_rows_in_default(clean, pg_settings,
                                                                   test_database):
    settings = settings_for(pg_settings, test_database)
    with clean[DbRole.MIGRATOR].begin() as connection:
        insert_system_event(connection, datetime(2027, 3, 3, tzinfo=UTC),
                            "00000000-0000-4000-8000-000000000009")  # lands in default

    created = ensure_partitions(settings, months=12)

    assert all(value >= 0 for value in created.values())
    with clean[DbRole.READONLY].connect() as connection:
        names = set(connection.execute(text(
            "SELECT relname FROM pg_class WHERE relname LIKE 'system_events_p2027%'"
        )).scalars())  # fmt: skip
    assert "system_events_p202703" not in names  # rows for it are in the default partition
    assert "system_events_p202702" in names
