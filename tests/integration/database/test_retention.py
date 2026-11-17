"""The retention pass on a real PostgreSQL (Step 2.18-c).

Old, unreferenced rows go; a row any foreign key points to stays (the reference here is a
probe table created by the test, so catalog discovery is what protects it); a network in
``learning`` keeps its whole cycle; a dry run deletes nothing.
"""

from datetime import timedelta
from uuid import UUID

import pytest
from sqlalchemy import text

from packages.config import Environment, RetentionSettings
from packages.database import Database
from packages.database.repositories import SecurityEventRepository
from packages.database.retention import RetentionPass
from packages.events.canonical import AnyCanonicalEvent, parse_canonical_event
from tests.integration.database.test_network_scope_migration import _network
from tests.unit.detection.samples import START
from tests.unit.events.canonical.samples import network

pytestmark = pytest.mark.integration

SETTINGS = RetentionSettings.model_validate(
    {"app_env": Environment.TEST, "retention_batch_rows": 100}
)


def _flows(count: int, source: str) -> list[AnyCanonicalEvent]:
    return [
        parse_canonical_event(
            network(
                timestamp=(START + timedelta(seconds=index)).isoformat(),
                received_at=(START + timedelta(seconds=index)).isoformat(),
                host_id="sensor",
                src_ip=source,
                dst_port=1_000 + index,
            )
        )
        for index in range(count)
    ]


async def _store(
    database: Database, events: list[AnyCanonicalEvent], net: UUID | None, age_days: int
) -> list[UUID]:
    ids = [event.event_id for event in events]
    async with database.transaction() as session:
        await SecurityEventRepository(session).store_events_batch(events)
        await session.execute(
            text(
                "UPDATE adis.security_events SET network_id = :n, "
                "received_at = now() - make_interval(days => :d) WHERE event_id = ANY(:ids)"
            ),
            {"n": net, "d": age_days, "ids": ids},
        )
    return ids


async def _remaining(database: Database, ids: list[UUID]) -> int:
    async with database.session() as session:
        found = await session.scalar(
            text("SELECT count(*) FROM adis.security_events WHERE event_id = ANY(:ids)"),
            {"ids": ids},
        )
    return int(found or 0)


async def _set_mode(database: Database, net: UUID, mode: str, created_days_ago: int) -> None:
    async with database.transaction() as session:
        await session.execute(
            text(
                "UPDATE adis.network_profiles SET detection_mode = :m, "
                "created_at = now() - make_interval(days => :d) WHERE id = :n"
            ),
            {"m": mode, "d": created_days_ago, "n": net},
        )


async def test_old_unreferenced_rows_go_and_referenced_or_protected_rows_stay(
    migrated_database: Database,
) -> None:
    enforcing = await _network(migrated_database)
    learning = await _network(migrated_database)
    await _set_mode(migrated_database, enforcing, "enforcing", 200)
    await _set_mode(migrated_database, learning, "learning", 60)  # cycle began 60 days ago

    old = await _store(migrated_database, _flows(250, "203.0.113.7"), enforcing, 40)
    young = await _store(migrated_database, _flows(5, "203.0.113.8"), enforcing, 3)
    cycle = await _store(migrated_database, _flows(5, "203.0.113.9"), learning, 40)
    lab = await _store(migrated_database, _flows(5, "198.51.100.4"), None, 40)
    referenced = old[:2]
    async with migrated_database.transaction() as session:
        await session.execute(
            text(
                "CREATE TABLE adis.retention_probe (event_id uuid NOT NULL "
                "REFERENCES adis.security_events (event_id))"
            )
        )
        await session.execute(
            text("INSERT INTO adis.retention_probe SELECT unnest(CAST(:ids AS uuid[]))"),
            {"ids": referenced},
        )
    try:
        retention = RetentionPass(migrated_database, SETTINGS)

        dry = await retention.run(dry_run=True)
        events = next(t for t in dry["tables"] if t["table"] == "security_events")
        assert events["rows"] == len(old) - len(referenced) + len(lab)
        assert "adis.retention_probe.event_id" in events["references"]
        assert await _remaining(migrated_database, old) == len(old)  # a dry run deletes nothing
        assert str(learning) in dry["protected"]
        assert str(enforcing) not in dry["protected"]

        done = await retention.run(dry_run=False)
        events = next(t for t in done["tables"] if t["table"] == "security_events")
        assert done["complete"]
        assert events["batches"] >= 3  # 248 + 5 rows in batches of 100
        assert await _remaining(migrated_database, old) == len(referenced)
        assert await _remaining(migrated_database, referenced) == len(referenced)
        assert await _remaining(migrated_database, young) == len(young)
        assert await _remaining(migrated_database, cycle) == len(cycle)
        assert await _remaining(migrated_database, lab) == 0
    finally:
        async with migrated_database.transaction() as session:
            await session.execute(text("DROP TABLE adis.retention_probe"))
