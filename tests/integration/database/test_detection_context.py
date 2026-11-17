"""Context entries, sensor gaps, the seasonal reference and window source checks on PostgreSQL.

Step 2.21, migration e4b8d1f6a372.
"""

from datetime import UTC, datetime, timedelta
from uuid import UUID, uuid4

import pytest
from sqlalchemy import text

from packages.control.contracts import ContextEntryParams
from packages.database import Database
from packages.database.detection_context import ContextError, ContextStore, SensorHealth
from packages.database.repositories import FeatureVectorRepository, SecurityEventRepository
from packages.database.repositories.seasonal_history import SeasonalHistoryRepository
from packages.events.canonical import parse_canonical_event
from packages.fusion.errors import FusionPersistenceError
from packages.fusion.storage import DatabaseFusionStore
from tests.integration.database.test_entity_windows import _entity_network
from tests.unit.events.canonical.samples import network
from tests.unit.fusion.window_samples import window

pytestmark = pytest.mark.integration

NOW = datetime(2026, 11, 17, 12, 0, tzinfo=UTC)


def _create(network_id: UUID, **changes: object) -> ContextEntryParams:
    return ContextEntryParams.model_validate(
        {
            "network_id": network_id,
            "action": "create",
            "entity": "ip:10.20.0.5",
            "evidence_class": "scan_sweep",
            "owner": "IT security team",
            "expires_at": NOW + timedelta(days=30),
            **changes,
        }
    )


async def test_an_entry_is_created_extended_and_revoked(migrated_database: Database) -> None:
    net = await _entity_network(migrated_database)
    store = ContextStore(migrated_database)
    reason = "licensed vulnerability scanner of the IT department"
    created = await store.apply(_create(net), actor="admin-1", reason=reason, now=NOW)
    entry_id = UUID(created["entry_id"])
    [entry] = await store.entries(net, now=NOW)
    assert (entry.id, entry.evidence_class, entry.target_scope) == (
        entry_id,
        "scan_sweep",
        "internal_only",
    )
    extend = ContextEntryParams(
        network_id=net, action="extend", entry_id=entry_id, expires_at=NOW + timedelta(days=90)
    )
    await store.apply(extend, actor="admin-1", reason=reason, now=NOW)
    revoke = ContextEntryParams(network_id=net, action="revoke", entry_id=entry_id)
    await store.apply(revoke, actor="admin-2", reason=reason, now=NOW + timedelta(days=1))
    [revoked] = await store.entries(net, now=NOW)
    assert revoked.revoked_at == NOW + timedelta(days=1)
    with pytest.raises(ContextError, match="revoked"):
        await store.apply(revoke, actor="admin-2", reason=reason, now=NOW)


async def test_requests_outside_the_rules_are_refused(migrated_database: Database) -> None:
    net = await _entity_network(migrated_database)
    store = ContextStore(migrated_database)
    reason = "a written reason of enough length"
    with pytest.raises(ContextError, match="outside the network"):
        await store.apply(_create(net, entity="ip:192.0.2.9"), actor="a", reason=reason, now=NOW)
    with pytest.raises(ContextError, match="180 days"):
        await store.apply(
            _create(net, expires_at=NOW + timedelta(days=181)), actor="a", reason=reason, now=NOW
        )
    with pytest.raises(ContextError, match="not found"):
        await store.apply(
            ContextEntryParams(network_id=net, action="revoke", entry_id=uuid4()),
            actor="a",
            reason=reason,
            now=NOW,
        )


async def test_a_silent_sensor_opens_and_closes_one_gap(migrated_database: Database) -> None:
    net = await _entity_network(migrated_database)
    health = SensorHealth(migrated_database, silent_seconds=300)
    assert await health.check(NOW) == {"opened": [], "closed": []}  # never delivered: no gap
    last = NOW - timedelta(minutes=10)
    event = parse_canonical_event(
        network(timestamp=last.isoformat(), received_at=last.isoformat(), host_id="campus-core")
    )
    async with migrated_database.transaction() as session:
        await SecurityEventRepository(session).store_events_batch([event])
        await session.execute(
            text("UPDATE adis.security_events SET network_id = :n WHERE event_id = :e"),
            {"n": net, "e": event.event_id},
        )
    assert await health.check(NOW) == {"opened": [str(net)], "closed": []}
    assert await health.check(NOW) == {"opened": [], "closed": []}  # one open gap only
    resumed = parse_canonical_event(
        network(timestamp=NOW.isoformat(), received_at=NOW.isoformat(), host_id="campus-core")
    )
    async with migrated_database.transaction() as session:
        await SecurityEventRepository(session).store_events_batch([resumed])
        await session.execute(
            text("UPDATE adis.security_events SET network_id = :n WHERE event_id = :e"),
            {"n": net, "e": resumed.event_id},
        )
    assert await health.check(NOW) == {"opened": [], "closed": [str(net)]}
    async with migrated_database.session() as session:
        row = (
            await session.execute(
                text("SELECT started_at, ended_at FROM adis.sensor_gaps WHERE network_id = :n"),
                {"n": net},
            )
        ).one()
    assert tuple(row) == (last, NOW)


async def test_the_seasonal_reference_and_the_window_source_check(
    migrated_database: Database,
) -> None:
    net = await _entity_network(migrated_database)
    anchor = parse_canonical_event(network(host_id="campus-core"))
    async with migrated_database.transaction() as session:
        await SecurityEventRepository(session).store_events_batch([anchor])
    earlier = window(-7 * 24 * 60, network=net, out_flows_5m=40)
    current = window(0, network=net, out_flows_5m=400)
    stored = [
        vector.model_copy(update={"anchor_event_id": anchor.event_id})
        for vector in (earlier, current)
    ]
    async with migrated_database.transaction() as session:
        await FeatureVectorRepository(session).store_window_vectors(stored)
    async with migrated_database.session() as session:
        samples = await SeasonalHistoryRepository(session).samples(
            stored[1],
            (
                (
                    stored[0].window_end - timedelta(hours=1),
                    stored[0].window_end + timedelta(hours=1),
                ),
            ),
            per_slot=10,
        )
    assert [(sample.as_of, sample.features["out_flows_5m"]) for sample in samples] == [
        (stored[0].window_end, 40)
    ]
    store = DatabaseFusionStore(migrated_database)
    assert await store.find(stored[1], "v7-test") is None  # committed and as published
    forged = stored[1].model_copy(update={"features": {**stored[1].features, "out_flows_5m": 1}})
    with pytest.raises(FusionPersistenceError, match="disagrees"):
        await store.find(forged, "v7-test")
