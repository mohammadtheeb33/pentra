"""SYNTHETIC development seed (temporary database)."""

from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import text

from adis.common.config import Settings
from adis.db import admin
from adis.db.engine import DbRole
from adis.db.seed import seed_synthetic

pytestmark = pytest.mark.postgres

ORIGIN_TABLES = (
    "network_segments", "network_assets", "network_exporters", "network_flows",
    "system_events", "authentication_events", "user_activity_events", "flow_summaries",
)  # fmt: skip


def test_seed_is_labelled_synthetic_and_idempotent(clean, pg_settings, test_database):
    settings = Settings(_env_file=None, **{**pg_settings.model_dump(), "db_name": test_database})
    hour = datetime(2026, 10, 11, 9, tzinfo=UTC)

    first = seed_synthetic(settings, now=hour + timedelta(minutes=5))
    second = seed_synthetic(settings, now=hour + timedelta(minutes=50))  # same hour

    assert first[2].startswith("  events: 617 stored, 0 already present")
    assert second[2].startswith("  events: 0 stored, 617 already present")
    with clean[DbRole.READONLY].connect() as connection:
        for table in ORIGIN_TABLES:
            origins = connection.execute(
                text(f"SELECT DISTINCT data_origin FROM adis.{table}")
            ).scalars().all()
            assert origins == ["synthetic"], (table, origins)
        flows = connection.execute(text("SELECT count(*) FROM adis.network_flows")).scalar()
        history = connection.execute(text("SELECT count(*) FROM adis.ingestion_history")).scalar()
        moved = connection.execute(text(
            "SELECT count(*) FROM adis.asset_addresses a JOIN adis.network_assets n "
            "ON n.id = a.asset_id WHERE n.asset_identifier = 'inventory:SYN-LAB-PC-014'"
        )).scalar()  # fmt: skip
        segmented = connection.execute(text(
            "SELECT count(*) FROM adis.network_flows WHERE source_segment_id IS NOT NULL"
        )).scalar()  # fmt: skip
    assert flows == 600
    assert history == 0  # seeded rows did not come from Kafka
    assert moved == 2  # DHCP address history
    assert segmented == 600
    assert any("flow_summaries" in line for line in first)


def test_seed_needs_confirmation_and_is_refused_in_production(monkeypatch, capsys):
    assert admin.main(["seed-synthetic"]) == 2
    assert "--yes" in capsys.readouterr().out
    monkeypatch.setenv("ADIS_ENVIRONMENT", "production")
    assert admin.main(["seed-synthetic", "--yes"]) == 2
    assert "never loaded" in capsys.readouterr().out
