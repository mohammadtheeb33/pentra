"""BatchWriter against a real (temporary) PostgreSQL database."""

import json
from collections import Counter
from uuid import UUID

import pytest
from sqlalchemy import text
from sqlalchemy.exc import OperationalError

from adis.common.config import Settings
from adis.db.engine import DbRole, create_db_engine
from adis.db.mapping import hmac_accounts
from adis.db.writer import BatchWriter, KafkaRecord, SegmentIndex

from .conftest import fixture_payloads, kafka_records

pytestmark = pytest.mark.postgres


def counts(engine, sql: str) -> dict:
    with engine.connect() as connection:
        return {row[0]: row[1] for row in connection.execute(text(sql))}


def scalar(engine, sql: str, **params):
    with engine.connect() as connection:
        return connection.execute(text(sql), params).scalar()


def test_every_category_is_stored_in_its_table(clean):
    payloads = fixture_payloads()
    writer = BatchWriter(clean[DbRole.INGEST], segment_index=SegmentIndex(ttl_seconds=0))

    result = writer.write(kafka_records(payloads))

    assert result.count("stored") == len(payloads) == 30 + 18
    assert result.stored_by_table == {
        "system_events": 7, "authentication_events": 8, "user_activity_events": 2,
        "network_flows": 13 + 18,
    }  # fmt: skip
    readonly = clean[DbRole.READONLY]
    for table in ("network_flows", "system_events", "authentication_events",
                  "user_activity_events"):  # fmt: skip
        origins = counts(readonly, f"SELECT data_origin, count(*) FROM adis.{table} GROUP BY 1")
        assert set(origins) == {"synthetic"}, table  # fixtures are labelled at their origin
    history = counts(
        readonly,
        "SELECT processing_status, count(*) FROM adis.ingestion_history GROUP BY 1",
    )
    assert history == {"stored": 48}


def test_flows_keep_exporter_type_direction_and_sampling(clean):
    BatchWriter(clean[DbRole.INGEST]).write(kafka_records(fixture_payloads()))
    readonly = clean[DbRole.READONLY]

    exporters = counts(
        readonly,
        "SELECT exporter_name, exporter_type FROM adis.network_exporters ORDER BY 1",
    )
    assert exporters == {
        "adis-demo-sensor pcap_derived pcap": "pcap_derived",
        "lab-access-router netflow 5": "netflow",
        "lab-branch-firewall ipfix 10 domain 3": "ipfix",
        "lab-core-switch netflow 9 domain 7": "netflow",
        "lab-edge-router ipfix 10 domain 1": "ipfix",
    }
    with readonly.connect() as connection:
        biflow = connection.execute(text(
            "SELECT direction_model, reverse_bytes, sampling_rate, counts_are_sampled, "
            "flow_source FROM adis.network_flows WHERE source_ip = '10.40.0.12'"
        )).one()
        sampled = connection.execute(text(
            "SELECT sampling_rate, counts_are_sampled FROM adis.network_flows "
            "WHERE source_ip = '10.10.0.33'"
        )).one()
        pcap = connection.execute(text(
            "SELECT DISTINCT flow_source, sampling_rate FROM adis.network_flows f "
            "JOIN adis.network_exporters e ON e.id = f.exporter_id "
            "WHERE e.exporter_type = 'pcap_derived'"
        )).all()
        ipv6 = scalar(readonly, "SELECT count(*) FROM adis.network_flows WHERE ip_version = 6")
    assert tuple(biflow) == ("bidirectional", 9600, 1, False, "exporter")
    assert tuple(sampled) == (100, True)
    assert pcap == [("pcap_derived", 1)]
    assert ipv6 >= 1


def test_redelivered_events_are_recorded_as_duplicates(clean):
    writer = BatchWriter(clean[DbRole.INGEST])
    payloads = fixture_payloads()
    writer.write(kafka_records(payloads))

    again = writer.write(kafka_records(payloads, start_offset=1000))

    assert again.count("duplicate") == len(payloads) and again.count("stored") == 0
    readonly = clean[DbRole.READONLY]
    assert scalar(readonly, "SELECT count(*) FROM adis.network_flows") == 31
    history = counts(
        readonly,
        "SELECT processing_status, count(*) FROM adis.ingestion_history GROUP BY 1",
    )
    assert history == {"stored": 48, "duplicate": 48}


def test_replaying_the_same_kafka_records_changes_nothing(clean):
    writer = BatchWriter(clean[DbRole.INGEST])
    records = kafka_records(fixture_payloads()[:10])
    writer.write(records)

    writer.write(records)

    assert scalar(clean[DbRole.READONLY], "SELECT count(*) FROM adis.ingestion_history") == 10


def test_a_repeat_inside_one_batch_is_a_duplicate(clean):
    payload = fixture_payloads()[0]
    records = kafka_records([payload, payload])

    result = BatchWriter(clean[DbRole.INGEST]).write(records)

    assert (result.count("stored"), result.count("duplicate")) == (1, 1)


def test_invalid_records_are_rejected_with_safe_details(clean):
    good = fixture_payloads()[0]
    records = kafka_records([good])
    secret = dict(good, metadata={**good["metadata"], "password": "hunter2"})
    bad = [
        KafkaRecord("system_logs", 0, 100, b"{not json"),
        KafkaRecord("system_logs", 0, 101, None),
        KafkaRecord("system_logs", 0, 102, json.dumps(secret, default=str).encode()),
        KafkaRecord("auth_events", 0, 103, records[0].value, records[0].headers),  # wrong topic
        KafkaRecord("system_logs", 0, 104, records[0].value,
                    (("adis-event-uid", b"00000000-0000-0000-0000-000000000001"),)),
    ]  # fmt: skip

    result = BatchWriter(clean[DbRole.INGEST]).write(records + bad)

    assert result.count("stored") == 1 and result.count("rejected") == 5
    assert result.errors_by_category == Counter({
        "invalid_json": 1, "empty_message": 1, "schema_validation": 1,
        "routing_mismatch": 1, "event_uid_header_mismatch": 1,
    })  # fmt: skip
    with clean[DbRole.READONLY].connect() as connection:
        details = connection.execute(
            text("SELECT safe_error_details::text FROM adis.processing_errors")
        ).scalars().all()
    assert len(details) == 5
    assert not any("hunter2" in d or "WIN-LAB-01" in d for d in details)
    assert any('"field": "metadata"' in d for d in details)


def test_a_row_refused_by_the_database_does_not_block_the_batch(clean):
    payloads = [p for p in fixture_payloads() if p["category"] == "network_flows"][:3]
    payloads[1] = json.loads(json.dumps(payloads[1]))
    payloads[1]["metadata"]["protocol_number"] = 300  # passes the schema, fails a CHECK

    result = BatchWriter(clean[DbRole.INGEST]).write(kafka_records(payloads))

    assert (result.count("stored"), result.count("failed")) == (2, 1)
    with clean[DbRole.READONLY].connect() as connection:
        detail = connection.execute(
            text("SELECT safe_error_details FROM adis.processing_errors")
        ).scalar_one()
    assert detail["constraint"] == "ck_network_flows_protocol"
    assert detail["sqlstate"] == "23514"


def test_accounts_can_be_pseudonymized(clean):
    auth = [p for p in fixture_payloads() if p["category"] in ("auth_events", "user_behavior")]
    writer = BatchWriter(clean[DbRole.INGEST], pseudonymize=hmac_accounts(b"test-key"))

    writer.write(kafka_records(auth))

    with clean[DbRole.READONLY].connect() as connection:
        rows = connection.execute(text(
            "SELECT DISTINCT account_identifier_kind, left(account_identifier, 5) "
            "FROM adis.authentication_events WHERE account_identifier IS NOT NULL"
        )).all()
        plain = connection.execute(text(
            "SELECT count(*) FROM adis.authentication_events "
            "WHERE account_identifier LIKE '%lab.user%'"
        )).scalar()
    assert rows == [("hmac_sha256", "hmac:")]
    assert plain == 0


def test_user_activity_links_to_a_known_asset_and_segments_are_resolved(clean):
    with clean[DbRole.MIGRATOR].begin() as connection:
        connection.execute(text(
            "INSERT INTO adis.network_assets "
            "(asset_identifier, hostname, device_type, data_origin) "
            "VALUES ('inventory:WIN-LAB-01', 'WIN-LAB-01', 'workstation', 'synthetic')"
        ))
        connection.execute(text(
            "INSERT INTO adis.network_segments "
            "(name, subnet_cidr, segment_type, data_origin) VALUES "
            "('lab students', '10.10.0.0/16', 'students', 'synthetic'), "
            "('lab student room 0', '10.10.0.0/24', 'students', 'synthetic')"
        ))
    BatchWriter(clean[DbRole.INGEST], segment_index=SegmentIndex(ttl_seconds=0)).write(
        kafka_records(fixture_payloads())
    )

    readonly = clean[DbRole.READONLY]
    linked = scalar(
        readonly, "SELECT count(*) FROM adis.user_activity_events WHERE asset_id IS NOT NULL"
    )
    segment = scalar(readonly, (
        "SELECT s.name FROM adis.network_flows f JOIN adis.network_segments s "
        "ON s.id = f.source_segment_id WHERE f.source_ip = '10.10.0.21' LIMIT 1"
    ))
    external = scalar(readonly, (
        "SELECT count(*) FROM adis.network_flows WHERE destination_ip << '198.51.100.0/24' "
        "AND destination_segment_id IS NOT NULL"
    ))
    assert linked == 2
    assert segment == "lab student room 0"  # most specific segment wins
    assert external == 0  # external addresses are not forced into segments or assets


def test_unreachable_database_raises_and_stores_nothing(clean, pg_settings):
    values = {**pg_settings.model_dump(), "db_port": 1, "db_connect_timeout_seconds": 1}
    unreachable = Settings(**values)
    engine = create_db_engine(unreachable, DbRole.INGEST, database="adis_db")
    try:
        with pytest.raises(OperationalError):
            BatchWriter(engine).write(kafka_records(fixture_payloads()[:2]))
    finally:
        engine.dispose()
    assert scalar(clean[DbRole.READONLY], "SELECT count(*) FROM adis.ingestion_history") == 0


def test_stored_event_uids_match_the_payloads(clean):
    payloads = fixture_payloads()
    BatchWriter(clean[DbRole.INGEST]).write(kafka_records(payloads))

    with clean[DbRole.READONLY].connect() as connection:
        stored = set(connection.execute(text(
            "SELECT event_uid FROM adis.network_flows "
            "UNION ALL SELECT event_uid FROM adis.system_events "
            "UNION ALL SELECT event_uid FROM adis.authentication_events "
            "UNION ALL SELECT event_uid FROM adis.user_activity_events"
        )).scalars())
    assert stored == {UUID(p["event_uid"]) for p in payloads}
