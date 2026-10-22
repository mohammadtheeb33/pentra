"""Read-only query API against a temporary PostgreSQL database (SYNTHETIC fixture data)."""

import pytest
from fastapi.testclient import TestClient
from pydantic import SecretStr
from sqlalchemy import text

from adis.common.config import Settings
from adis.db.engine import DbRole
from adis.db.writer import BatchWriter, SegmentIndex
from adis.gateway.main import create_app

from .conftest import fixture_payloads, kafka_records

pytestmark = pytest.mark.postgres

READ_KEY, AUTH_KEY = "read-key-for-tests", "auth-key-for-tests"
WINDOW = {"start": "2026-10-01T00:00:00Z", "end": "2026-10-31T00:00:00Z"}


def api_settings(pg_settings: Settings, database: str, **overrides) -> Settings:
    values = pg_settings.model_dump()
    values.update(
        db_name=database, db_api_enabled=True, kafka_enabled=False,
        api_read_key=SecretStr(READ_KEY), api_auth_read_key=SecretStr(AUTH_KEY),
        db_api_max_page_size=20,
    )  # fmt: skip
    values.update(overrides)
    return Settings(_env_file=None, **values)


@pytest.fixture(scope="module")
def loaded(pg_settings, test_database, engines):
    with engines[DbRole.MIGRATOR].begin() as connection:
        connection.execute(text("TRUNCATE adis.network_flows, adis.system_events, "
                                "adis.authentication_events, adis.user_activity_events, "
                                "adis.ingestion_history, adis.network_exporters, "
                                "adis.collection_sources, adis.network_segments, "
                                "adis.network_assets, adis.flow_summaries CASCADE"))
        connection.execute(text(
            "INSERT INTO adis.network_segments "
            "(name, subnet_cidr, segment_type, vlan_id, data_origin) "
            "VALUES ('students (synthetic)', '10.10.0.0/24', 'students', 110, 'synthetic'), "
            "('servers (synthetic)', '10.30.0.0/24', 'servers', 130, 'synthetic')"
        ))
        connection.execute(text(
            "INSERT INTO adis.network_assets (asset_identifier, hostname, ip_address, device_type, "
            "asset_status, data_origin) VALUES ('inventory:LAB-SRV-05', 'lab-srv-05', '10.30.0.5', "
            "'server', 'active', 'synthetic')"
        ))
    BatchWriter(engines[DbRole.INGEST], segment_index=SegmentIndex(ttl_seconds=0)).write(
        kafka_records(fixture_payloads())
    )
    return test_database


@pytest.fixture
def client(pg_settings, loaded):
    with TestClient(create_app(api_settings(pg_settings, loaded))) as test_client:
        yield test_client


def get(client, path, key=READ_KEY, **params):
    headers = {"X-ADIS-API-Key": key} if key else {}
    return client.get(path, params=params, headers=headers)


def test_query_api_is_off_unless_enabled(pg_settings, loaded):
    with TestClient(create_app(api_settings(pg_settings, loaded, db_api_enabled=False))) as c:
        assert get(c, "/api/network/flows").status_code == 404


def test_keys_are_required_and_scoped(client, pg_settings, loaded):
    assert get(client, "/api/network/flows", key=None).status_code == 401
    assert get(client, "/api/network/flows", key="wrong").status_code == 403
    assert get(client, "/api/security/auth-events", **WINDOW).status_code == 403  # read key
    assert get(client, "/api/security/auth-events", key=AUTH_KEY, **WINDOW).status_code == 200
    assert get(client, "/api/network/flows", key=AUTH_KEY, **WINDOW).status_code == 200
    no_keys = api_settings(pg_settings, loaded, api_read_key=None, api_auth_read_key=None)
    with TestClient(create_app(no_keys)) as c:
        assert get(c, "/api/network/flows").status_code == 503


def test_database_health(client):
    body = get(client, "/api/database/health").json()
    assert body["status"] == "ok" and body["migration_revision"] == "0002"
    assert body["timezone"] == "UTC"


def test_flows_can_be_filtered(client):
    def flows(**params):
        response = get(client, "/api/network/flows", **WINDOW, **params)
        assert response.status_code == 200, response.text
        return response.json()["items"]

    assert len(flows(limit=20)) == 20
    assert {f["source_ip"] for f in flows(source_ip="10.10.0.21")} == {"10.10.0.21"}
    assert {f["source_ip"] for f in flows(source_ip="10.40.0.0/24")} == {"10.40.0.12", "10.40.0.13"}
    assert {f["protocol"] for f in flows(protocol="udp")} == {17}
    assert {f["destination_port"] for f in flows(destination_port=443)} == {443}
    assert all(f["data_origin"] == "synthetic" for f in flows())
    assert flows(data_origin="telemetry") == []
    assert "metadata" not in flows()[0] and "metadata" in flows(include_metadata=True)[0]
    by_segment = flows(segment_id=1)
    assert by_segment and all(1 in (f["source_segment_id"], f["destination_segment_id"])
                              for f in by_segment)


def test_pagination(client):
    first = get(client, "/api/network/flows", **WINDOW, limit=10).json()
    second = get(client, "/api/network/flows", **WINDOW, limit=10, offset=10).json()
    last = get(client, "/api/network/flows", **WINDOW, limit=10, offset=30).json()

    assert first["next_offset"] == 10 and second["next_offset"] == 20
    assert {f["id"] for f in first["items"]}.isdisjoint({f["id"] for f in second["items"]})
    assert last["next_offset"] is None and len(last["items"]) == 1  # 31 flows
    assert get(client, "/api/network/flows", limit=21).status_code == 422


@pytest.mark.parametrize(
    "params",
    [
        {"source_ip": "not-an-ip"},
        {"protocol": "xyz"},
        {"start": "2026-10-01T00:00:00"},  # no UTC offset
        {"start": "2026-08-01T00:00:00Z", "end": "2026-10-01T00:00:00Z"},  # over 31 days
        {"start": "2026-10-02T00:00:00Z", "end": "2026-10-01T00:00:00Z"},
        {"destination_port": 70000},
        {"offset": -1},
    ],
)
def test_bad_input_is_rejected(client, params):
    assert get(client, "/api/network/flows", **params).status_code == 422


def test_filters_are_parameters_not_sql(client):
    injected = get(client, "/api/security/system-events", **WINDOW, hostname="x' OR '1'='1")
    assert injected.status_code == 200 and injected.json()["items"] == []


def test_system_auth_and_activity_events(client):
    system = get(client, "/api/security/system-events", **WINDOW).json()["items"]
    crash = get(client, "/api/security/system-events", **WINDOW, event_id=1000).json()["items"]
    failures = get(client, "/api/security/auth-events", key=AUTH_KEY, **WINDOW,
                   status="failure").json()["items"]
    activity = get(client, "/api/security/user-activity", key=AUTH_KEY, **WINDOW).json()["items"]

    assert len(system) == 7 and [e["event_type"] for e in crash] == ["application_crash"]
    assert len(failures) == 2 and {e["event_id"] for e in failures} == {4625}
    assert {a["activity_type"] for a in activity} == {"user_session_started", "user_session_ended"}


def test_flow_summaries_can_be_filtered(client, engines):
    from adis.db.summaries import store_rows, summarize_range
    from adis.flowsummary.config import SummaryConfig

    engine = engines[DbRole.INGEST]
    from datetime import UTC, datetime

    store_rows(engine, summarize_range(engine, SummaryConfig(), datetime(2026, 10, 1, tzinfo=UTC),
                                       datetime(2026, 10, 31, tzinfo=UTC)))
    five = get(client, "/api/network/summary", **WINDOW, interval=300, scope="network").json()
    one = get(client, "/api/network/summary", **WINDOW, interval=60, data_origin="synthetic").json()

    assert five["items"] and {r["aggregation_interval"] for r in five["items"]} == {300}
    assert {r["data_origin"] for r in one["items"]} == {"synthetic"}
    assert get(client, "/api/network/summary", interval=5).status_code == 422


def test_inventory_and_collectors(client):
    segments = get(client, "/api/network/segments").json()["items"]
    assets = get(client, "/api/network/assets", ip="10.30.0.0/24").json()["items"]
    status = get(client, "/api/collectors/status").json()

    assert [s["name"] for s in segments] == ["students (synthetic)", "servers (synthetic)"]
    assert [a["hostname"] for a in assets] == ["lab-srv-05"]
    assert len(status["network_exporters"]) == 5
    assert {s["source_name"].split("@")[0] for s in status["collection_sources"]} == {
        "windows_eventlog", "windows_security_log", "pcap", "network_flow_collector",
    }  # fmt: skip


def test_database_down_means_503(pg_settings, loaded):
    down = api_settings(pg_settings, loaded, db_port=1, db_connect_timeout_seconds=1)
    with TestClient(create_app(down)) as c:
        assert get(c, "/api/network/flows").status_code == 503
