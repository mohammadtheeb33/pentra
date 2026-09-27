"""The feature_vectors table and the history query against real PostgreSQL."""

from collections.abc import Sequence
from datetime import timedelta
from uuid import uuid4

import pytest
from sqlalchemy import text
from sqlalchemy.exc import IntegrityError

from packages.database import Database
from packages.database.repositories import (
    EventCursor,
    FeatureVectorRepository,
    SecurityEventRepository,
)
from packages.events.canonical import AnyCanonicalEvent, CanonicalEvent
from packages.features import EventFeatureVector, ObservationPoint, extract_feature_vector
from tests.unit.features.timeline import AS_OF, HOST, OTHER_HOST, flow, login, system

pytestmark = pytest.mark.integration

S = timedelta(seconds=1)


def _vector(event: CanonicalEvent, *history: CanonicalEvent) -> EventFeatureVector:
    vector = extract_feature_vector([event, *history], ObservationPoint.for_event(event))
    return EventFeatureVector.from_vector(event.event_id, vector)


async def _store_vectors(
    database: Database, vectors: Sequence[EventFeatureVector]
) -> tuple[set[object], set[object]]:
    async with database.transaction() as session:
        result = await FeatureVectorRepository(session).store_vectors(vectors)
    return set(result.inserted), set(result.existing)


async def test_vectors_are_stored_once_and_read_back_exactly(
    migrated_database: Database,
) -> None:
    event = login()
    vector = _vector(event, flow(bytes_sent=2**62, bytes_received=2**62), login(ago=40 * S))

    first = await _store_vectors(migrated_database, [vector])
    again = await _store_vectors(migrated_database, [vector, vector])

    assert first == ({vector.id}, set())
    assert again == (set(), {vector.id})
    async with migrated_database.session() as session:
        stored = await FeatureVectorRepository(session).find_features([vector.id, uuid4()])
        row = (
            await session.execute(
                text(
                    "SELECT event_id, host_id, window_start, window_end, feature_schema_version "
                    "FROM adis.feature_vectors"
                )
            )
        ).one()
    assert stored == {vector.id: vector.features}
    assert stored[vector.id]["bytes_sent_5m"] == 2**62  # big integers survive jsonb
    assert isinstance(stored[vector.id]["event_rate"], float)
    assert tuple(row) == (
        event.event_id,
        HOST,
        vector.window_start,
        vector.window_end,
        "1.0",
    )


@pytest.mark.parametrize(
    ("column", "value"),
    [
        pytest.param("window_start", "now()", id="empty-window"),
        pytest.param("features", "'[1, 2]'::jsonb", id="features-not-an-object"),
    ],
)
async def test_constraints_refuse_malformed_rows(
    migrated_database: Database, column: str, value: str
) -> None:
    columns = {
        "id": "gen_random_uuid()",
        "event_id": "gen_random_uuid()",
        "host_id": "'web-1'",
        "window_start": "now() - interval '5 minutes'",
        "window_end": "now()",
        "feature_schema_version": "'1.0'",
        "features": "'{}'::jsonb",
        column: value,
    }
    statement = (
        f"INSERT INTO adis.feature_vectors ({', '.join(columns)}) "  # noqa: S608 - test literals
        f"VALUES ({', '.join(columns.values())})"
    )

    with pytest.raises(IntegrityError):
        async with migrated_database.transaction() as session:
            await session.execute(text(statement))


async def test_row_level_security_is_enabled(migrated_database: Database) -> None:
    async with migrated_database.session() as session:
        enabled = await session.scalar(
            text(
                "SELECT c.relrowsecurity FROM pg_class c "
                "JOIN pg_namespace n ON n.oid = c.relnamespace "
                "WHERE n.nspname = 'adis' AND c.relname = 'feature_vectors'"
            )
        )

    assert enabled is True


async def _store_events(database: Database, events: Sequence[AnyCanonicalEvent]) -> None:
    async with database.transaction() as session:
        await SecurityEventRepository(session).store_events_batch(list(events))


async def test_host_history_filters_by_host_time_and_receipt(
    migrated_database: Database,
) -> None:
    old = system(ago=10 * timedelta(minutes=1))
    kept: list[AnyCanonicalEvent] = [
        login(ago=4 * timedelta(minutes=1)),
        flow(ago=30 * S),
        system(ago=5 * S),
    ]
    received_late = login(ago=20 * S, latency=40 * S)  # received after the bound
    other_host = login(ago=10 * S, host=OTHER_HOST)
    await _store_events(migrated_database, [old, *kept, received_late, other_host])

    async with migrated_database.session() as session:
        history = await SecurityEventRepository(session).find_host_history(
            HOST, since=AS_OF - timedelta(minutes=5), received_until=AS_OF
        )

    assert [row.event_id for row in history] == [event.event_id for event in kept]


async def test_host_history_is_paginated_oldest_first(migrated_database: Database) -> None:
    events: list[AnyCanonicalEvent] = [system(ago=seconds * S) for seconds in range(50, 0, -1)]
    await _store_events(migrated_database, events)
    pages: list[list[object]] = []
    after: EventCursor | None = None

    async with migrated_database.session() as session:
        repository = SecurityEventRepository(session)
        while True:
            page = await repository.find_host_history(
                HOST,
                since=AS_OF - timedelta(minutes=5),
                received_until=AS_OF,
                limit=20,
                after=after,
            )
            pages.append([row.event_id for row in page])
            if len(page) < 20:
                break
            after = EventCursor.after_record(page[-1])

    assert [len(page) for page in pages] == [20, 20, 10]
    assert [event_id for page in pages for event_id in page] == [e.event_id for e in events]
