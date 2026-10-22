"""PostgreSQL test fixtures.

Database tests never touch adis_db: a temporary database adis_test_<random> is created on the
local server, migrated with Alembic, used through the three ADIS roles and dropped afterwards.

Opt in (local PostgreSQL running, .env with the ADIS_DB_* passwords):
    $env:ADIS_DB_INTEGRATION = "1"; python -m pytest -m postgres
"""

import os
import sys
from pathlib import Path
from uuid import uuid4

import pytest
from sqlalchemy import text

from adis.common.config import Settings
from adis.common.schema import NormalizedSecurityEvent
from adis.db.engine import DbRole, create_db_engine
from adis.db.writer import KafkaRecord
from adis.kafka.records import event_headers, event_value
from adis.kafka.topics import topic_for

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

ENABLED = os.environ.get("ADIS_DB_INTEGRATION") == "1"
TABLES = (
    "network_flows", "system_events", "authentication_events", "user_activity_events",
    "collector_health", "ingestion_history", "processing_errors", "flow_summaries",
    "asset_addresses", "network_assets", "network_exporters", "collection_sources",
    "network_segments",
)  # fmt: skip


@pytest.fixture(scope="session")
def pg_settings() -> Settings:
    if not ENABLED:
        pytest.skip("needs the local PostgreSQL; set ADIS_DB_INTEGRATION=1 to run")
    return Settings()


@pytest.fixture(scope="session")
def test_database(pg_settings: Settings):
    from adis.db.bootstrap import create_database, drop_database

    name = f"adis_test_{uuid4().hex[:10]}"
    create_database(pg_settings, name)
    try:
        yield name
    finally:
        drop_database(pg_settings, name)


@pytest.fixture(scope="session")
def engines(pg_settings: Settings, test_database: str):
    made = {
        role: create_db_engine(pg_settings, role, database=test_database, pool_size=2)
        for role in (DbRole.MIGRATOR, DbRole.INGEST, DbRole.READONLY)
    }
    yield made
    for engine in made.values():
        engine.dispose()


@pytest.fixture
def clean(engines):
    """Empty every ADIS table (keeps partitions, migration state and retention policies)."""
    with engines[DbRole.MIGRATOR].begin() as connection:
        connection.execute(text(f"TRUNCATE {', '.join(f'adis.{t}' for t in TABLES)} "
                                "RESTART IDENTITY CASCADE"))
    return engines


def kafka_records(payloads, *, start_offset: int = 0, partition: int = 0) -> list[KafkaRecord]:
    """The records the gateway would have published for these payloads."""
    records = []
    for offset, payload in enumerate(payloads, start=start_offset):
        event = NormalizedSecurityEvent.model_validate(payload)
        records.append(
            KafkaRecord(
                topic=topic_for(event.category),
                partition=partition,
                offset=offset,
                value=event_value(event),
                headers=tuple(event_headers(event)),
            )
        )
    return records


def fixture_payloads() -> list[dict]:
    """SYNTHETIC events of every category, produced by the real collector code."""
    from adis.collectors.flowcollector.normalize import (
        ExporterInfo,
        normalize_flow,
        parse_line,
    )  # fmt: skip
    from adis.collectors.gateway_client import Delivery, DeliveryResult
    from adis.demo import send_fixture_events
    from flow_collector.conftest import LAB_EXPORTERS, LAB_LINES

    payloads: list[dict] = []

    def capture(payload: dict) -> DeliveryResult:
        payloads.append(payload)
        return DeliveryResult(Delivery.DELIVERED, "captured")

    send_fixture_events(capture)
    seen = set()
    for line in LAB_LINES:
        record = parse_line(line)
        info = LAB_EXPORTERS.get(record.exporter_address)
        if info is None:
            continue
        synthetic = ExporterInfo(info.id, info.type, info.site, synthetic=True)
        payload = normalize_flow(record, synthetic)
        if payload["event_uid"] not in seen:
            seen.add(payload["event_uid"])
            payloads.append(payload)
    return payloads
