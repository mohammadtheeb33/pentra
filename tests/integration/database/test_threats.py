"""Threats against real PostgreSQL: derivation, linking, concurrency, paging and guards."""

import asyncio
from datetime import UTC, datetime, timedelta
from uuid import UUID, uuid4

import pytest
from sqlalchemy import func, select, text
from sqlalchemy.exc import DBAPIError, IntegrityError

from packages.database import Database
from packages.database.models import ThreatEventRecord, ThreatRecord
from packages.database.repositories import (
    SecurityEventRepository,
    ThreatRepository,
    event_cursor,
    threat_cursor,
)
from packages.events.canonical import AnyCanonicalEvent, parse_canonical_event
from packages.threats import (
    PageCursor,
    Threat,
    ThreatCreate,
    ThreatEventNotFoundError,
    ThreatIntegrityError,
    ThreatNotFoundError,
    ThreatSeverity,
    ThreatStatus,
    ThreatUpdate,
)
from tests.integration.database.cluster_support import insert_cluster
from tests.unit.events.canonical.samples import authentication, system

pytestmark = pytest.mark.integration

T0 = datetime(2026, 9, 25, 12, 0, tzinfo=UTC)


def login(
    at: datetime, *, host: str = "web-1", received: datetime | None = None
) -> AnyCanonicalEvent:
    """A failed login of ``host`` at ``at``, received at ``received`` (default: ``at``)."""
    return parse_canonical_event(
        authentication(
            host_id=host,
            timestamp=at.isoformat(),
            received_at=(received or at).isoformat(),
        )
    )


async def store(database: Database, *events: AnyCanonicalEvent) -> None:
    async with database.transaction() as session:
        await SecurityEventRepository(session).store_events_batch(list(events))


def request(first: AnyCanonicalEvent, **changes: object) -> ThreatCreate:
    return ThreatCreate.model_validate(
        {
            "first_event_id": first.event_id,
            "threat_type": "brute_force",
            "severity": "high",
            "anomaly_score": 0.91,
            "confidence": 0.8,
            **changes,
        }
    )


async def open_threat(database: Database, first: AnyCanonicalEvent, **changes: object) -> Threat:
    async with database.transaction() as session:
        return await ThreatRepository(session).create(request(first, **changes))


async def links(database: Database, threat_id: UUID) -> set[UUID]:
    async with database.session() as session:
        return set(
            await session.scalars(
                select(ThreatEventRecord.event_id).where(ThreatEventRecord.threat_id == threat_id)
            )
        )


# ------------------------------------------------------------------------------- create


async def test_a_threat_is_opened_from_its_first_event(migrated_database: Database) -> None:
    first = login(T0)
    await store(migrated_database, first)
    cluster = await insert_cluster(migrated_database)

    threat = await open_threat(
        migrated_database, first, known_threat=True, cluster_id=cluster, metadata={"rule": "ssh"}
    )

    assert threat.first_event_id == first.event_id
    assert threat.host_id == "web-1"  # derived from the event, never supplied
    assert (threat.status, threat.severity) == (ThreatStatus.OPEN, ThreatSeverity.HIGH)
    assert (threat.first_seen, threat.last_seen, threat.event_count) == (T0, T0, 1)
    assert (threat.known_threat, threat.cluster_id, threat.metadata) == (
        True,
        cluster,
        {"rule": "ssh"},
    )
    assert (threat.anomaly_score, threat.confidence) == (0.91, 0.8)
    assert threat.updated_at == threat.created_at
    assert await links(migrated_database, threat.id) == {first.event_id}
    async with migrated_database.session() as session:
        assert await ThreatRepository(session).find(threat.id) == threat


async def test_a_forged_future_timestamp_cannot_stretch_the_threat(
    migrated_database: Database,
) -> None:
    first = login(T0 + timedelta(days=30), received=T0)  # claims to happen a month later
    await store(migrated_database, first)

    threat = await open_threat(migrated_database, first)

    assert threat.first_seen == threat.last_seen == T0  # min(timestamp, received_at)


async def test_an_unstored_first_event_opens_nothing(migrated_database: Database) -> None:
    with pytest.raises(ThreatEventNotFoundError):
        await open_threat(migrated_database, login(T0))  # never stored
    async with migrated_database.session() as session:
        assert await session.scalar(select(func.count()).select_from(ThreatRecord)) == 0


async def test_the_first_event_must_name_its_host(migrated_database: Database) -> None:
    unattributed = parse_canonical_event(
        {key: value for key, value in system().items() if key != "host_id"}
    )
    await store(migrated_database, unattributed)
    with pytest.raises(ThreatIntegrityError):
        await open_threat(migrated_database, unattributed)


# -------------------------------------------------------------------------------- events


async def test_adding_events_grows_the_count_and_the_window(migrated_database: Database) -> None:
    first, earlier, later = (
        login(T0),
        login(T0 - timedelta(minutes=10)),
        login(T0 + timedelta(hours=1)),
    )
    await store(migrated_database, first, earlier, later)
    threat = await open_threat(migrated_database, first)

    async with migrated_database.transaction() as session:
        outcome = await ThreatRepository(session).add_events(
            threat.id, [later.event_id, first.event_id, earlier.event_id, later.event_id]
        )
    async with migrated_database.session() as session:
        repository = ThreatRepository(session)
        grown = await repository.find(threat.id)
        page = await repository.events(threat.id)

    assert outcome.added == (later.event_id, earlier.event_id)
    assert outcome.already_linked == (first.event_id,)
    assert grown is not None
    assert grown.event_count == 3
    assert (grown.first_seen, grown.last_seen) == (earlier.timestamp, later.timestamp)
    assert grown.updated_at > threat.updated_at
    assert [row.event_id for row in page] == [earlier.event_id, first.event_id, later.event_id]


async def test_relinking_known_events_changes_nothing(migrated_database: Database) -> None:
    first = login(T0)
    await store(migrated_database, first)
    threat = await open_threat(migrated_database, first)

    async with migrated_database.transaction() as session:
        outcome = await ThreatRepository(session).add_events(threat.id, [first.event_id])
        again = await ThreatRepository(session).find(threat.id)

    assert (outcome.added, outcome.already_linked) == ((), (first.event_id,))
    assert again == threat  # not even updated_at moved


async def test_linking_is_all_or_nothing(migrated_database: Database) -> None:
    first, stored_event = login(T0), login(T0 + timedelta(minutes=1))
    await store(migrated_database, first, stored_event)
    threat = await open_threat(migrated_database, first)

    with pytest.raises(ThreatEventNotFoundError, match="1 of the events"):
        async with migrated_database.transaction() as session:
            await ThreatRepository(session).add_events(threat.id, [stored_event.event_id, uuid4()])

    assert await links(migrated_database, threat.id) == {first.event_id}
    async with migrated_database.session() as session:
        unchanged = await ThreatRepository(session).find(threat.id)
    assert unchanged is not None
    assert unchanged.event_count == 1


async def test_linking_needs_a_threat_and_a_bounded_batch(migrated_database: Database) -> None:
    first = login(T0)
    await store(migrated_database, first)
    threat = await open_threat(migrated_database, first)
    async with migrated_database.transaction() as session:
        repository = ThreatRepository(session)
        with pytest.raises(ThreatNotFoundError):
            await repository.add_events(uuid4(), [first.event_id])
        for invalid in ([], [uuid4() for _ in range(1001)]):
            with pytest.raises(ValueError, match="between 1 and 1000"):
                await repository.add_events(threat.id, invalid)
        with pytest.raises(ThreatNotFoundError):
            await repository.events(uuid4())


async def test_events_from_other_hosts_can_join_a_threat(migrated_database: Database) -> None:
    first, pivot = login(T0), login(T0 + timedelta(minutes=3), host="db-1")  # lateral movement
    await store(migrated_database, first, pivot)
    threat = await open_threat(migrated_database, first)

    async with migrated_database.transaction() as session:
        await ThreatRepository(session).add_events(threat.id, [pivot.event_id])
        grown = await ThreatRepository(session).find(threat.id)

    assert grown is not None
    assert (grown.host_id, grown.event_count) == ("web-1", 2)  # the threat keeps its origin


async def test_an_event_may_belong_to_several_threats(migrated_database: Database) -> None:
    shared, other = login(T0), login(T0 + timedelta(minutes=5))
    await store(migrated_database, shared, other)
    older = await open_threat(migrated_database, shared)
    newer = await open_threat(migrated_database, other, threat_type="port_scan")
    async with migrated_database.transaction() as session:
        await ThreatRepository(session).add_events(newer.id, [shared.event_id])

    async with migrated_database.session() as session:
        containing = await ThreatRepository(session).threats_for_event(shared.event_id)

    assert [threat.id for threat in containing] == [newer.id, older.id]  # most recent first


async def test_concurrent_additions_keep_the_count_exact(migrated_database: Database) -> None:
    first = login(T0)
    events = [login(T0 + timedelta(seconds=index + 1)) for index in range(12)]
    await store(migrated_database, first, *events)
    threat = await open_threat(migrated_database, first)

    async def add(batch: list[AnyCanonicalEvent]) -> None:
        async with migrated_database.transaction() as session:
            await ThreatRepository(session).add_events(threat.id, [e.event_id for e in batch])

    # Overlapping batches from concurrent transactions, in different orders.
    await asyncio.gather(add(events[0:8]), add(list(reversed(events[4:12]))), add(events[2:10]))

    async with migrated_database.session() as session:
        final = await ThreatRepository(session).find(threat.id)
    linked = await links(migrated_database, threat.id)
    assert final is not None
    assert final.event_count == len(linked) == 13
    assert final.last_seen == events[-1].timestamp


async def test_interleaved_additions_cannot_deadlock(migrated_database: Database) -> None:
    """Transaction A links one, B tries two then one, A links two: B must wait for A.

    Without the threat row lock taken before inserting links, B would hold ``two``
    while waiting for A's ``one``, and A would wait for B's ``two``: a deadlock.
    """
    first, one, two = login(T0), login(T0 + timedelta(minutes=1)), login(T0 + timedelta(minutes=2))
    await store(migrated_database, first, one, two)
    threat = await open_threat(migrated_database, first)
    outcomes = []

    async def other_transaction() -> None:
        async with migrated_database.transaction() as session:
            outcomes.append(
                await ThreatRepository(session).add_events(threat.id, [two.event_id, one.event_id])
            )

    async with migrated_database.transaction() as session:
        repository = ThreatRepository(session)
        await repository.add_events(threat.id, [one.event_id])
        other = asyncio.create_task(other_transaction())
        await asyncio.sleep(0.5)
        assert not other.done()  # waiting for the threat row lock
        await asyncio.wait_for(repository.add_events(threat.id, [two.event_id]), timeout=10)
    await asyncio.wait_for(other, timeout=10)

    [late] = outcomes
    assert (late.added, late.already_linked) == ((), (two.event_id, one.event_id))
    async with migrated_database.session() as session:
        final = await ThreatRepository(session).find(threat.id)
    assert final is not None
    assert final.event_count == 3


# ------------------------------------------------------------------------------ listing


async def test_threats_are_listed_newest_first_with_filters_and_stable_pages(
    migrated_database: Database,
) -> None:
    events = [login(T0 + timedelta(minutes=index), host=f"host-{index % 2}") for index in range(7)]
    await store(migrated_database, *events)
    threats = [
        await open_threat(migrated_database, event, known_threat=index % 3 == 0)
        for index, event in enumerate(events)
    ]
    async with migrated_database.transaction() as session:
        repository = ThreatRepository(session)
        await repository.update_status(threats[1].id, ThreatStatus.RESOLVED)
        await repository.update_status(threats[4].id, ThreatStatus.FALSE_POSITIVE)

    async with migrated_database.session() as session:
        repository = ThreatRepository(session)
        pages: list[list[Threat]] = []
        cursor: PageCursor | None = None
        while True:
            page = await repository.list_threats(limit=3, after=cursor)
            if not page:
                break
            pages.append(page)
            # Clients get an opaque cursor back.
            cursor = PageCursor.decode(threat_cursor(page[-1]).encode())
        listed = [threat.id for page in pages for threat in page]
        active = await repository.list_threats(
            statuses=[ThreatStatus.OPEN, ThreatStatus.INVESTIGATING]
        )
        host_zero = await repository.list_threats(host_id="host-0")
        known = await repository.list_threats(known_threat=True)
        nothing = await repository.list_threats(statuses=[])

    assert listed == [threat.id for threat in reversed(threats)]
    assert [len(page) for page in pages] == [3, 3, 1]
    assert {threat.id for threat in active} == {t.id for t in threats} - {
        threats[1].id,
        threats[4].id,
    }
    assert {threat.host_id for threat in host_zero} == {"host-0"}
    assert [threat.id for threat in known] == [threats[6].id, threats[3].id, threats[0].id]
    assert nothing == []


async def test_a_threats_events_are_paged_oldest_first(migrated_database: Database) -> None:
    first = login(T0)
    events = [login(T0 + timedelta(minutes=index + 1)) for index in range(5)]
    await store(migrated_database, first, *events)
    threat = await open_threat(migrated_database, first)
    async with migrated_database.transaction() as session:
        await ThreatRepository(session).add_events(
            threat.id, [e.event_id for e in reversed(events)]
        )

    seen: list[UUID] = []
    cursor: PageCursor | None = None
    async with migrated_database.session() as session:
        while page := await ThreatRepository(session).events(threat.id, limit=2, after=cursor):
            seen.extend(row.event_id for row in page)
            cursor = event_cursor(page[-1])

    assert seen == [first.event_id, *(e.event_id for e in events)]


async def test_limits_are_bounded(migrated_database: Database) -> None:
    async with migrated_database.session() as session:
        repository = ThreatRepository(session)
        for limit in (0, 1001):
            with pytest.raises(ValueError, match="limit"):
                await repository.list_threats(limit=limit)
            with pytest.raises(ValueError, match="limit"):
                await repository.threats_for_event(uuid4(), limit=limit)


# ------------------------------------------------------------------------------ updates


async def test_the_status_can_move_through_every_state(migrated_database: Database) -> None:
    first = login(T0)
    await store(migrated_database, first)
    threat = await open_threat(migrated_database, first)
    previous = threat.updated_at
    for status in (
        ThreatStatus.INVESTIGATING,
        ThreatStatus.CONTAINED,
        ThreatStatus.RESOLVED,
        ThreatStatus.OPEN,  # reopened
        ThreatStatus.FALSE_POSITIVE,
    ):
        async with migrated_database.transaction() as session:
            moved = await ThreatRepository(session).update_status(threat.id, status)
        assert moved.status is status
        assert moved.updated_at > previous
        assert (moved.event_count, moved.first_seen, moved.host_id) == (1, T0, "web-1")
        previous = moved.updated_at


async def test_the_assessment_can_be_updated_and_the_cluster_cleared(
    migrated_database: Database,
) -> None:
    first = login(T0)
    await store(migrated_database, first)
    threat = await open_threat(
        migrated_database,
        first,
        cluster_id=await insert_cluster(migrated_database),
        metadata={"a": 1},
    )

    async with migrated_database.transaction() as session:
        repository = ThreatRepository(session)
        changed = await repository.update(
            threat.id,
            ThreatUpdate.model_validate(
                {
                    "threat_type": "credential_stuffing",
                    "severity": "critical",
                    "anomaly_score": 0.99,
                    "confidence": 0.95,
                    "known_threat": True,
                    "metadata": {"b": [1, 2]},
                }
            ),
        )
        cleared = await repository.update(
            threat.id, ThreatUpdate.model_validate({"cluster_id": None})
        )

    assert (changed.threat_type, changed.severity) == (
        "credential_stuffing",
        ThreatSeverity.CRITICAL,
    )
    assert (changed.anomaly_score, changed.confidence, changed.known_threat) == (0.99, 0.95, True)
    assert changed.metadata == {"b": [1, 2]}  # replaced, not merged
    assert changed.cluster_id == threat.cluster_id  # untouched when not sent
    assert cleared.cluster_id is None
    assert cleared.status is ThreatStatus.OPEN


async def test_a_threat_can_only_reference_a_stored_cluster(migrated_database: Database) -> None:
    first = login(T0)
    await store(migrated_database, first)
    with pytest.raises(ThreatIntegrityError, match="cluster"):
        await open_threat(migrated_database, first, cluster_id=uuid4())
    threat = await open_threat(migrated_database, first)
    with pytest.raises(ThreatIntegrityError, match="cluster"):
        async with migrated_database.transaction() as session:
            await ThreatRepository(session).update(
                threat.id, ThreatUpdate.model_validate({"cluster_id": str(uuid4())})
            )
    assert "fk_threats_cluster_id_clusters" in await _refused(
        migrated_database,
        "UPDATE adis.threats SET cluster_id = gen_random_uuid() WHERE id = :id",
        id=threat.id,
    )


async def test_updating_a_missing_threat_fails(migrated_database: Database) -> None:
    async with migrated_database.transaction() as session:
        repository = ThreatRepository(session)
        with pytest.raises(ThreatNotFoundError):
            await repository.update_status(uuid4(), ThreatStatus.RESOLVED)
        with pytest.raises(ThreatNotFoundError):
            await repository.update(uuid4(), ThreatUpdate.model_validate({"severity": "low"}))


# ------------------------------------------------------------------- database guards


async def _refused(database: Database, statement: str, **params: object) -> str:
    """Run ``statement`` in its own transaction; return the database's refusal."""
    with pytest.raises((IntegrityError, DBAPIError)) as error:
        async with database.transaction() as session:
            await session.execute(text(statement), params)
    return str(error.value.orig)


@pytest.mark.parametrize(
    ("assignment", "reason"),
    [
        ("status = 'closed'", "ck_threats_status"),
        ("severity = 'severe'", "ck_threats_severity"),
        ("threat_type = 'Brute Force'", "ck_threats_threat_type_format"),
        ("anomaly_score = 1.5", "ck_threats_anomaly_score_range"),
        ("confidence = -0.1", "ck_threats_confidence_range"),
        ("metadata = '[]'::jsonb", "ck_threats_metadata_object"),
        ("host_id = 'other'", "threat identity is immutable"),
        ("first_event_id = gen_random_uuid()", "threat identity is immutable"),
        ("created_at = created_at - interval '1 day'", "threat identity is immutable"),
        ("event_count = event_count - 1", "aggregates can only grow"),
        ("first_seen = first_seen + interval '1 day'", "aggregates can only grow"),
        ("last_seen = last_seen - interval '1 day'", "aggregates can only grow"),
    ],
)
async def test_the_database_refuses_invalid_changes_that_bypass_the_repository(
    migrated_database: Database, assignment: str, reason: str
) -> None:
    first = login(T0)
    await store(migrated_database, first)
    threat = await open_threat(migrated_database, first)

    refusal = await _refused(
        migrated_database,
        f"UPDATE adis.threats SET {assignment} WHERE id = :id",  # noqa: S608 - fixed test cases
        id=threat.id,
    )

    assert reason in refusal


async def test_linked_events_cannot_be_deleted_and_threats_take_their_links(
    migrated_database: Database,
) -> None:
    first, unknown = login(T0), uuid4()
    await store(migrated_database, first)
    threat = await open_threat(migrated_database, first)

    assert "fk_threat" in await _refused(
        migrated_database,
        "DELETE FROM adis.security_events WHERE event_id = :id",
        id=first.event_id,
    )
    assert "fk_threat_events_event_id_security_events" in await _refused(
        migrated_database,
        "INSERT INTO adis.threat_events (threat_id, event_id) VALUES (:threat, :event)",
        threat=threat.id,
        event=unknown,
    )
    async with migrated_database.transaction() as session:
        await session.execute(text("DELETE FROM adis.threats WHERE id = :id"), {"id": threat.id})
    assert await links(migrated_database, threat.id) == set()
    async with migrated_database.session() as session:
        assert await SecurityEventRepository(session).find_event(first.event_id) is not None
