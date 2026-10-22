"""flow_summaries computation, Alembic migrations and schema checks (temporary databases)."""

from datetime import UTC, datetime
from uuid import uuid4

import pytest
from alembic.autogenerate import compare_metadata
from alembic.migration import MigrationContext
from sqlalchemy import text

from adis.collectors.base_config import read_toml
from adis.db.bootstrap import create_database, drop_database, migrate_database
from adis.db.engine import DbRole, create_db_engine
from adis.db.models import Base
from adis.db.summaries import store_rows, summarize_range
from adis.db.writer import BatchWriter, SegmentIndex
from adis.flowsummary.config import SummaryConfig

from .conftest import fixture_payloads, kafka_records

pytestmark = pytest.mark.postgres

ROOT = __import__("pathlib").Path(__file__).resolve().parents[2]
START, END = datetime(2026, 10, 1, tzinfo=UTC), datetime(2026, 10, 31, tzinfo=UTC)
LAB_WINDOW = datetime(2026, 10, 10, 14, 35, tzinfo=UTC)


def lab_config() -> SummaryConfig:
    return SummaryConfig.model_validate(read_toml(ROOT / "config" / "flow_summary.toml"))


@pytest.fixture
def stored_flows(clean):
    with clean[DbRole.MIGRATOR].begin() as connection:
        connection.execute(text(
            "INSERT INTO adis.network_segments (name, subnet_cidr, segment_type, data_origin) "
            "VALUES ('students (synthetic)', '10.10.0.0/24', 'students', 'synthetic')"
        ))
    flows = [p for p in fixture_payloads() if p["category"] == "network_flows"]
    BatchWriter(clean[DbRole.INGEST], segment_index=SegmentIndex(ttl_seconds=0)).write(
        kafka_records(flows)
    )
    return clean


def rows_for(rows, **match):
    return [r for r in rows if all(r[k] == v for k, v in match.items())]


def test_summaries_count_overlapping_exporters_once(stored_flows):
    rows = summarize_range(stored_flows[DbRole.INGEST], lab_config(), START, END,
                           now=datetime(2026, 10, 11, tzinfo=UTC))

    (network,) = rows_for(rows, scope="network", aggregation_interval=300, window_start=LAB_WINDOW)
    assert network["data_origin"] == "synthetic"
    assert network["flow_count"] == 17  # 18 exporter records, one 5-tuple seen twice
    assert network["aggregation_metadata"]["data"]["overlapping_observations_suppressed"] == 1
    assert network["aggregation_metadata"]["window_complete"] is True
    assert network["estimated_byte_count"] > network["byte_count"]  # 1:100 sampled switch
    assert set(network["protocol_statistics"]) == {"tcp", "udp", "icmp"}


def test_exporter_and_segment_scopes(stored_flows):
    rows = summarize_range(stored_flows[DbRole.INGEST], lab_config(), START, END)
    exporters = rows_for(rows, scope="exporter", aggregation_interval=300, window_start=LAB_WINDOW)
    segments = rows_for(rows, scope="segment", aggregation_interval=300, window_start=LAB_WINDOW)

    assert sum(r["flow_count"] for r in exporters) == 18  # each exporter's own view
    core = [r for r in exporters if r["aggregation_metadata"]["sampling"]["sampled_records"]]
    assert len(core) == 1 and core[0]["estimated_byte_count"] == core[0]["byte_count"] * 100
    assert len(segments) == 1 and segments[0]["unique_source_count"] >= 1


def test_summaries_are_upserted_not_duplicated(stored_flows):
    engine = stored_flows[DbRole.INGEST]
    rows = summarize_range(engine, lab_config(), START, END)

    store_rows(engine, rows)
    store_rows(engine, summarize_range(engine, lab_config(), START, END))

    with stored_flows[DbRole.READONLY].connect() as connection:
        count = connection.execute(text("SELECT count(*) FROM adis.flow_summaries")).scalar()
        one_minute = connection.execute(text(
            "SELECT count(*) FROM adis.flow_summaries WHERE aggregation_interval = 60"
        )).scalar()
    assert count == len(rows)
    assert one_minute > 0


def test_models_match_the_migrated_database(engines, pg_settings, test_database):
    engine = create_db_engine(pg_settings, DbRole.MIGRATOR, database=test_database,
                              search_path="public", pool_size=1)
    try:
        with engine.connect() as connection:
            context = MigrationContext.configure(connection, opts={
                "include_schemas": True,
                "include_name": lambda name, type_, _: type_ != "schema" or name == "adis",
                "include_object": lambda obj, name, type_, reflected, compare_to: not (
                    type_ == "table" and reflected and compare_to is None
                ),
            })  # fmt: skip
            assert compare_metadata(context, Base.metadata) == []
            revision = connection.execute(
                text("SELECT version_num FROM adis.alembic_version")
            ).scalar()
    finally:
        engine.dispose()
    assert revision == "0002"


def test_upgrade_keeps_existing_data(pg_settings):
    name = f"adis_test_{uuid4().hex[:10]}"
    create_database(pg_settings, name, migrate=False)
    try:
        migrate_database(pg_settings, name, "0001")
        migrator = create_db_engine(pg_settings, DbRole.MIGRATOR, database=name, pool_size=1)
        with migrator.begin() as connection:
            connection.execute(text(
                "INSERT INTO adis.flow_summaries (window_start, window_end, aggregation_interval, "
                "scope, flow_count, packet_count, byte_count, estimated_packet_count, "
                "estimated_byte_count, unique_source_count, unique_destination_count) VALUES "
                "('2026-10-10T14:35:00Z', '2026-10-10T14:40:00Z', 300, 'network', 5, 50, 5000, "
                "50, 5000, 2, 3)"
            ))
        migrate_database(pg_settings, name, "head")
        with migrator.connect() as connection:
            row = connection.execute(text(
                "SELECT flow_count, data_origin FROM adis.flow_summaries"
            )).one()
            revision = connection.execute(
                text("SELECT version_num FROM adis.alembic_version")
            ).scalar()
        migrator.dispose()
        assert tuple(row) == (5, "telemetry") and revision == "0002"
    finally:
        drop_database(pg_settings, name)


def test_schema_tables_partitions_and_privileges(engines):
    with engines[DbRole.MIGRATOR].connect() as connection:
        tables = set(connection.execute(text(
            "SELECT c.relname FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace "
            "WHERE n.nspname = 'adis' AND c.relkind IN ('r', 'p') AND NOT c.relispartition"
        )).scalars())
        defaults = set(connection.execute(text(
            "SELECT c.relname FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace "
            "WHERE n.nspname = 'adis' AND c.relname LIKE '%\\_default'"
        )).scalars())

        def allowed(role, table, privilege):
            return connection.execute(
                text("SELECT has_table_privilege(:r, :t, :p)"),
                {"r": role, "t": f"adis.{table}", "p": privilege},
            ).scalar()

        assert tables == {
            "network_segments", "network_assets", "asset_addresses", "network_exporters",
            "network_flows", "system_events", "authentication_events", "user_activity_events",
            "collection_sources", "ingestion_history", "flow_summaries", "collector_health",
            "processing_errors", "retention_policies", "alembic_version",
        }  # fmt: skip
        assert len(defaults) == 5
        assert allowed("adis_ingest", "network_flows", "INSERT")
        assert not allowed("adis_ingest", "network_flows", "UPDATE")
        assert not allowed("adis_ingest", "network_flows", "DELETE")
        assert not allowed("adis_ingest", "retention_policies", "UPDATE")
        assert allowed("adis_readonly", "authentication_events", "SELECT")
        assert not allowed("adis_readonly", "network_segments", "INSERT")
