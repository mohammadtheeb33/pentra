"""Entity windows and daily profiles on a real PostgreSQL (Step 2.20, migration c7e4a9d2f851).

A closed day's profiles are built from the stored flows of an entity-scoped network and
read back as its snapshot; a built day is refused; window vectors may share an anchor
event (the per-event uniqueness holds for per-event vectors only).
"""

from datetime import timedelta
from ipaddress import ip_address
from uuid import UUID

import pytest
from sqlalchemy import text

from packages.database import Database
from packages.database.profiles import ProfileError, ProfileStore
from packages.database.repositories import FeatureVectorRepository, SecurityEventRepository
from packages.events.canonical import AnyCanonicalEvent, parse_canonical_event
from packages.features.entity import EntityScope
from packages.features.observation import ObservationPoint
from packages.features.window_record import EntityWindowVector
from packages.features.windows import extract_entity_window, flow_record
from tests.integration.database.test_network_scope_migration import _network
from tests.unit.detection.samples import START
from tests.unit.events.canonical.samples import network

pytestmark = pytest.mark.integration

CIDRS = ["10.20.0.0/24"]


def _flows(count: int) -> list[AnyCanonicalEvent]:
    return [
        parse_canonical_event(
            network(
                timestamp=(START + timedelta(minutes=index)).isoformat(),
                received_at=(START + timedelta(minutes=index, seconds=2)).isoformat(),
                host_id="campus-core",
                src_ip="10.20.0.5",
                dst_ip=f"198.51.100.{index % 7 + 1}",
                dst_port=443,
            )
        )
        for index in range(count)
    ]


async def _entity_network(database: Database) -> UUID:
    net = await _network(database)
    async with database.transaction() as session:
        await session.execute(
            text(
                "UPDATE adis.network_profiles SET scope_mode = 'entity', "
                "cidrs = CAST(:cidrs AS jsonb) WHERE id = :n"
            ),
            {"n": net, "cidrs": '["10.20.0.0/24"]'},
        )
    return net


async def _store(database: Database, events: list[AnyCanonicalEvent], net: UUID) -> None:
    async with database.transaction() as session:
        await SecurityEventRepository(session).store_events_batch(events)
        await session.execute(
            text("UPDATE adis.security_events SET network_id = :n WHERE event_id = ANY(:ids)"),
            {"n": net, "ids": [event.event_id for event in events]},
        )


async def test_a_closed_day_builds_once_and_reads_back_as_its_snapshot(
    migrated_database: Database,
) -> None:
    net = await _entity_network(migrated_database)
    await _store(migrated_database, _flows(30), net)
    profiles = ProfileStore(migrated_database, page_size=7)
    day = START.date()
    summary = await profiles.build_day(net, day)
    assert (summary["entities"], summary["records"], summary["days_covered"]) == (1, 30, 1)
    with pytest.raises(ProfileError, match="already built"):
        await profiles.build_day(net, day)
    snapshot = await profiles.snapshot(net, day)
    assert snapshot is not None
    assert snapshot.profile("ip:10.20.0.5").peers == {
        ip_address(f"198.51.100.{n}") for n in range(1, 8)
    }
    assert snapshot.popularity(ip_address("198.51.100.1")) == 1
    assert not snapshot.ready(snapshot.built_at)  # one processed day of the seven needed
    assert await profiles.snapshot(net, day + timedelta(days=1)) is None


async def test_a_host_scoped_network_has_no_profiles(migrated_database: Database) -> None:
    net = await _network(migrated_database)
    with pytest.raises(ProfileError, match="not detected per entity"):
        await ProfileStore(migrated_database).build_day(net, START.date())


async def test_window_vectors_share_anchors_and_store_idempotently(
    migrated_database: Database,
) -> None:
    net = await _entity_network(migrated_database)
    events = _flows(3)
    scope = EntityScope.of(CIDRS)
    records = [flow_record(event, "ip:10.20.0.5", scope) for event in events]
    held = [record for record in records if record is not None]
    vectors = []
    for minutes in (3, 4):  # two ticks, both anchored on the last flow
        as_of = START + timedelta(minutes=minutes)
        at = ObservationPoint(host_id="ip:10.20.0.5", as_of=as_of, known_at=as_of)
        vectors.append(
            EntityWindowVector.build(
                network_id=net,
                at=at,
                anchor_event_id=events[-1].event_id,
                features=extract_entity_window(held, at),
                profile_day=None,
            )
        )
    async with migrated_database.transaction() as session:
        first = await FeatureVectorRepository(session).store_window_vectors(vectors)
    async with migrated_database.transaction() as session:
        again = await FeatureVectorRepository(session).store_window_vectors(vectors)
    assert len(first.inserted) == 2
    assert again.existing == tuple(vector.id for vector in vectors)
    async with migrated_database.session() as session:
        rows = await session.execute(
            text(
                "SELECT window_trigger, feature_schema_version, state_complete "
                "FROM adis.feature_vectors WHERE event_id = :e"
            ),
            {"e": events[-1].event_id},
        )
        assert sorted(tuple(row) for row in rows) == [("tick", "5.0", True)] * 2
