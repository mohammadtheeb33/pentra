"""Fusion ``weighted-mean-v6`` through the real store: scope, results and incidents (2.11)."""

from datetime import timedelta
from uuid import UUID

import pytest
from sqlalchemy import func, select, text

from apps.detector.fusion_pipeline import _incident
from packages.database import Database
from packages.database.models import (
    DetectionActivityMemberRecord,
    DetectionActivityRecord,
    DetectionIncidentRecord,
)
from packages.database.repositories import FeatureVectorRepository, SecurityEventRepository
from packages.events.canonical import AnyCanonicalEvent, parse_canonical_event
from packages.features import EventFeatureVector, ObservationPoint, extract_feature_vector
from packages.features.catalog import FEATURE_SET_V3
from packages.fusion.engine import fuse_network
from packages.fusion.incidents import IncidentPolicy
from packages.fusion.network import DecisionContext
from packages.fusion.storage import DatabaseFusionStore
from tests.integration.database.test_network_scope_migration import _network
from tests.unit.detection.samples import START
from tests.unit.events.canonical.samples import network
from tests.unit.fusion.test_network_decision import v6
from tests.unit.fusion.test_novelty import inputs

pytestmark = pytest.mark.integration

POLICY = IncidentPolicy(
    merge_gap=timedelta(minutes=15),
    max_duration=timedelta(hours=24),
    activity_merge_gap=timedelta(minutes=10),
)
SOURCE = "203.0.113.7"


async def _scan(database: Database, net: UUID, minutes: range) -> list[EventFeatureVector]:
    """A port scan from one source: stored events and their 3.0 vectors in ``net``."""
    events: list[AnyCanonicalEvent] = [
        parse_canonical_event(
            network(
                timestamp=(at := START + timedelta(minutes=minute, seconds=s)).isoformat(),
                received_at=at.isoformat(),
                host_id="sensor-1",
                src_ip=SOURCE,
                dst_port=1 + (minute * 60 + s) % 1_000,
            )
        )
        for minute in minutes
        for s in range(0, 60, 2)
    ]
    vectors = [
        EventFeatureVector.from_vector(
            event.event_id,
            extract_feature_vector(
                events, ObservationPoint.for_event(event), feature_set_version=FEATURE_SET_V3
            ),
        )
        for event in events
    ]
    async with database.transaction() as session:
        await SecurityEventRepository(session).store_events_batch(events)
        await session.execute(
            text("UPDATE adis.security_events SET network_id = :n WHERE event_id = ANY(:ids)"),
            {"n": net, "ids": [event.event_id for event in events]},
        )
        await FeatureVectorRepository(session).store_vectors(
            vectors, {vector.id: net for vector in vectors}
        )
    return vectors


async def _decide_and_save(
    store: DatabaseFusionStore, vector: EventFeatureVector
) -> tuple[str | None, UUID]:
    scope = await store.scope(vector)
    result = fuse_network(
        vector,
        inputs(vector),
        v6(),
        context=DecisionContext(
            network_id=scope.network_id,
            requested_mode="learning",  # no bundle: danger rules and statistics only
            state_complete=scope.state_complete,
            ingest=scope.ingest,
        ),
    )
    incident = _incident(vector, result, scope)
    await store.save(vector, result, producer="fusion", trace_id="a" * 32, incident=incident)
    return result.detection_level, result.id


async def _counts(database: Database) -> tuple[int, int, int]:
    async with database.session() as session:
        return (
            await session.scalar(select(func.count()).select_from(DetectionIncidentRecord)) or 0,
            await session.scalar(select(func.count()).select_from(DetectionActivityRecord)) or 0,
            await session.scalar(select(func.count()).select_from(DetectionActivityMemberRecord))
            or 0,
        )


async def test_scope_reads_network_completeness_and_source_in_one_query(
    migrated_database: Database,
) -> None:
    net = await _network(migrated_database)
    [vector, *_] = await _scan(migrated_database, net, range(0, 1))
    scope = await DatabaseFusionStore(migrated_database).scope(vector)
    assert (scope.network_id, scope.state_complete, scope.ingest, scope.source_ip) == (
        net,
        True,
        None,
        SOURCE,
    )


async def test_a_long_scan_is_one_incident_and_replays_add_nothing(
    migrated_database: Database,
) -> None:
    net = await _network(migrated_database)
    vectors = await _scan(migrated_database, net, range(0, 30))
    store = DatabaseFusionStore(migrated_database, incidents=POLICY)
    levels = [await _decide_and_save(store, vector) for vector in vectors]
    alerting = [level for level, _ in levels if level in ("medium", "high", "critical")]
    assert alerting, "the scan must alert for this test to mean anything"

    incidents, activities, members = await _counts(migrated_database)
    assert incidents == 1
    assert activities >= 1
    assert members >= len(alerting)

    for vector in vectors[-5:]:  # replays of saved winners
        await _decide_and_save(store, vector)
    assert await _counts(migrated_database) == (incidents, activities, members)


async def test_a_pause_beyond_the_gap_opens_a_second_incident(migrated_database: Database) -> None:
    net = await _network(migrated_database)
    first = await _scan(migrated_database, net, range(0, 6))
    later = await _scan(migrated_database, net, range(60, 66))  # an hour later
    store = DatabaseFusionStore(migrated_database, incidents=POLICY)
    for vector in [*first, *later]:
        await _decide_and_save(store, vector)
    async with migrated_database.session() as session:
        rows = (
            await session.execute(
                select(
                    DetectionIncidentRecord.status, DetectionIncidentRecord.closed_reason
                ).order_by(DetectionIncidentRecord.first_seen)
            )
        ).all()
    assert [tuple(row) for row in rows] == [("closed", "gap"), ("open", None)]
