"""Authoritative point-in-time baselines on real PostgreSQL and Supabase."""

from collections.abc import Sequence
from datetime import timedelta
from unittest.mock import patch

import pytest
from sqlalchemy import text
from sqlalchemy.exc import SQLAlchemyError

from packages.config import StatisticalSettings
from packages.database import Database
from packages.database.repositories import FeatureVectorRepository, SecurityEventRepository
from packages.database.repositories.statistical_history import StatisticalHistoryRepository
from packages.events.canonical import parse_canonical_event
from packages.features import EventFeatureVector, FeatureVector
from packages.statistical.baseline import StatisticalDetector
from packages.statistical.errors import BaselineIntegrityError, BaselineUnavailableError
from packages.statistical.history import DatabaseBaselineSource
from tests.unit.events.canonical.samples import authentication
from tests.unit.statistical.samples import NOW, history, point, record

pytestmark = pytest.mark.integration


async def store_points(
    database: Database, points: Sequence[FeatureVector]
) -> list[EventFeatureVector]:
    """Persist test feature vectors with the required real source-event projections."""
    records = [record(value) for value in points]
    events = [
        parse_canonical_event(
            authentication(
                event_id=str(value.event_id),
                host_id=value.host_id,
                timestamp=value.window_end.isoformat(),
                received_at=value.known_at.isoformat(),
            )
        )
        for value in records
    ]
    async with database.transaction() as session:
        await SecurityEventRepository(session).store_events_batch(events)
        await FeatureVectorRepository(session).store_vectors(records)
    return records


async def test_history_matches_pure_selection_and_excludes_future_information(
    migrated_database: Database,
) -> None:
    current = point(value=80)
    expected_history = history()
    points = [
        *expected_history,
        *history(host="other", value=80),
        point(1, value=80),
        current,
        point(-1, value=80),
        point(-200, value=80, known_at=NOW),
        point(-205, value=80, known_at=NOW + timedelta(seconds=1)),
        point(-1500, value=80),
    ]
    await store_points(migrated_database, points)
    source = DatabaseBaselineSource(migrated_database)
    candidates = await source.load(record(current), history_seconds=86400, max_samples=288)
    detector = StatisticalDetector(StatisticalSettings(_env_file=None))
    assert detector.score(current, candidates) == detector.score(current, expected_history)
    assert await source.healthy()
    assert all(
        value.host_id == current.host_id
        and value.known_at < current.known_at
        and value.as_of <= current.as_of - timedelta(minutes=5)
        for value in candidates
    )


async def test_sampling_is_bounded_and_matches_dense_offline_history(
    migrated_database: Database,
) -> None:
    points = [point(-5 - i / 10, value=i % 7) for i in range(2000)]
    await store_points(migrated_database, [*points, point()])
    candidates = await DatabaseBaselineSource(migrated_database).load(
        record(point()), history_seconds=86400, max_samples=20
    )
    assert len(candidates) <= 40
    detector = StatisticalDetector(StatisticalSettings(_env_file=None, statistical_max_samples=20))
    assert detector.score(point(), candidates) == detector.score(point(), points)


async def test_current_vector_publication_must_wait_for_database_commit(
    migrated_database: Database,
) -> None:
    await store_points(migrated_database, history())
    current = record(point())
    event = parse_canonical_event(
        authentication(
            event_id=str(current.event_id),
            host_id=current.host_id,
            timestamp=current.window_end.isoformat(),
            received_at=current.known_at.isoformat(),
        )
    )
    source = DatabaseBaselineSource(migrated_database)
    async with migrated_database.transaction() as session:
        await SecurityEventRepository(session).store_events_batch([event])
        await FeatureVectorRepository(session).store_vectors([current])
        with pytest.raises(BaselineUnavailableError, match="not committed"):
            await source.load(current, history_seconds=86400, max_samples=288)
    assert len(await source.load(current, history_seconds=86400, max_samples=288)) == 25


async def test_source_conflict_and_orphan_history_are_not_zero_scores(
    migrated_database: Database,
) -> None:
    await store_points(migrated_database, [*history(), point()])
    source = DatabaseBaselineSource(migrated_database)
    with pytest.raises(BaselineIntegrityError, match="source of truth"):
        await source.load(record(point(value=80)), history_seconds=86400, max_samples=288)
    async with migrated_database.transaction() as session:
        await session.execute(
            text("DELETE FROM adis.security_events WHERE event_id=:id"),
            {"id": record(point(-5)).event_id},
        )
    with pytest.raises(BaselineIntegrityError, match="provenance"):
        await source.load(record(point()), history_seconds=86400, max_samples=288)


async def test_database_failure_is_sanitized_and_explicit(migrated_database: Database) -> None:
    source = DatabaseBaselineSource(migrated_database)
    with (
        patch.object(
            StatisticalHistoryRepository, "current", side_effect=SQLAlchemyError("secret-url")
        ),
        pytest.raises(BaselineUnavailableError) as error,
    ):
        await source.load(record(point()), history_seconds=86400, max_samples=288)
    assert "secret-url" not in str(error.value)


async def test_repeatable_read_excludes_concurrent_backfill_from_inflight_snapshot(
    migrated_database: Database,
) -> None:
    await store_points(migrated_database, [*history(), point()])
    original = StatisticalHistoryRepository.current

    async def insert_after_snapshot(
        repo: StatisticalHistoryRepository, vector: EventFeatureVector
    ) -> EventFeatureVector | None:
        value = await original(repo, vector)
        await store_points(migrated_database, [point(-200, value=80)])
        return value

    source = DatabaseBaselineSource(migrated_database)
    with patch.object(StatisticalHistoryRepository, "current", insert_after_snapshot):
        first = await source.load(record(point()), history_seconds=86400, max_samples=288)
    second = await source.load(record(point()), history_seconds=86400, max_samples=288)
    assert len(first) == 25
    assert len(second) == 26
    # History revisions get different result identities, never conflicting same-id scores.
    detector = StatisticalDetector(StatisticalSettings(_env_file=None))
    assert (
        detector.score(point(), first).baseline_fingerprint
        != detector.score(point(), second).baseline_fingerprint
    )
