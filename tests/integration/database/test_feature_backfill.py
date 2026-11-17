"""The feature backfill and the feature-state schema on a real PostgreSQL (Step 2.10)."""

from datetime import timedelta
from uuid import UUID, uuid4

import pytest
from sqlalchemy import select, text
from sqlalchemy.exc import IntegrityError

from packages.database import Database
from packages.database.ids import uuid7
from packages.database.models import FeatureStateGapRecord, FeatureVectorRecord
from packages.database.repositories import (
    FeatureStateGapRepository,
    FeatureVectorRepository,
    SecurityEventRepository,
    StateGap,
)
from packages.events.canonical import AnyCanonicalEvent, parse_canonical_event
from packages.features import FEATURE_SET_V4, ObservationPoint, extract_feature_vector
from scripts.backfill_feature_vectors import backfill
from tests.integration.database.test_network_scope_migration import _network
from tests.unit.detection.samples import START
from tests.unit.events.canonical.samples import network

pytestmark = pytest.mark.integration

HOST = "host-b"


def _flows(minutes: range, *, source: str) -> list[AnyCanonicalEvent]:
    events = []
    for second in minutes:
        at = START + timedelta(seconds=second)
        events.append(
            parse_canonical_event(
                network(
                    timestamp=at.isoformat(),
                    received_at=at.isoformat(),
                    host_id=HOST,
                    src_ip=source,
                    dst_port=1_000 + second % 50,
                )
            )
        )
    return events


async def _store(database: Database, events: list[AnyCanonicalEvent], net: UUID | None) -> None:
    async with database.transaction() as session:
        await SecurityEventRepository(session).store_events_batch(events)
        await session.execute(
            text("UPDATE adis.security_events SET network_id = :n WHERE event_id = ANY(:ids)"),
            {"n": net, "ids": [event.event_id for event in events]},
        )


async def test_backfill_reproduces_each_networks_vectors_once(migrated_database: Database) -> None:
    first = await _network(migrated_database)
    own = _flows(range(0, 600, 7), source="203.0.113.7")
    lab = _flows(range(3, 600, 11), source="198.51.100.4")  # same host name, the lab's
    await _store(migrated_database, own, first)
    await _store(migrated_database, lab, None)
    since, until = START + timedelta(minutes=2), START + timedelta(minutes=10)

    totals = await backfill(
        migrated_database, feature_set_version=FEATURE_SET_V4, since=since, until=until
    )
    again = await backfill(
        migrated_database, feature_set_version=FEATURE_SET_V4, since=since, until=until
    )

    assert totals.scopes == 2
    assert totals.inserted == totals.events > 0
    assert (again.inserted, again.existing, again.conflicts) == (0, totals.events, 0)
    async with migrated_database.session() as session:
        rows = (
            await session.execute(
                select(
                    FeatureVectorRecord.event_id,
                    FeatureVectorRecord.network_id,
                    FeatureVectorRecord.features,
                    FeatureVectorRecord.state_complete,
                ).where(FeatureVectorRecord.feature_schema_version == FEATURE_SET_V4)
            )
        ).all()
    by_event = {row[0]: row for row in rows}
    for events, net in ((own, first), (lab, None)):
        for event in events:
            if not since <= event.received_at < until:
                assert event.event_id not in by_event
                continue
            _, stored_network, features, complete = by_event[event.event_id]
            reference = extract_feature_vector(
                events, ObservationPoint.for_event(event), feature_set_version=FEATURE_SET_V4
            )
            assert (stored_network, complete) == (net, True)
            assert features == reference.feature_values()


async def test_an_incomplete_vector_needs_its_ingest_counters(migrated_database: Database) -> None:
    events = _flows(range(0, 30, 10), source="203.0.113.7")
    await _store(migrated_database, events, None)
    vector = extract_feature_vector(
        events, ObservationPoint.for_event(events[-1]), feature_set_version=FEATURE_SET_V4
    )
    from packages.features import EventFeatureVector

    record = EventFeatureVector.from_vector(events[-1].event_id, vector)
    async with migrated_database.transaction() as session:
        await FeatureVectorRepository(session).store_vectors(
            [record], {}, {record.id: {"events": 3, "connections": 3}}
        )
    async with migrated_database.session() as session:
        row = await session.get(FeatureVectorRecord, record.id)
    assert row is not None
    assert (row.state_complete, row.ingest) == (False, {"events": 3, "connections": 3})
    with pytest.raises(IntegrityError, match="ck_feature_vectors_ingest_of_incomplete"):
        async with migrated_database.transaction() as session:
            await session.execute(
                text("UPDATE adis.feature_vectors SET ingest = NULL WHERE id = :id"),
                {"id": record.id},
            )


async def test_gaps_open_update_and_close(migrated_database: Database) -> None:
    gap = StateGap(uuid7(), None, HOST, START, 5)
    async with migrated_database.transaction() as session:
        await FeatureStateGapRepository(session).record([gap])
    closed = StateGap(gap.id, None, HOST, START, 9, START + timedelta(minutes=6), "compacted")
    async with migrated_database.transaction() as session:
        await FeatureStateGapRepository(session).record([closed])
    async with migrated_database.session() as session:
        row = await session.get(FeatureStateGapRecord, gap.id)
    assert row is not None
    assert (row.dropped_events, row.recovery) == (9, "compacted")
    with pytest.raises(IntegrityError, match="ck_feature_state_gaps_closed"):
        async with migrated_database.transaction() as session:
            await FeatureStateGapRepository(session).record(
                [StateGap(uuid4(), None, HOST, START, 1, None, "rebuilt")]
            )
