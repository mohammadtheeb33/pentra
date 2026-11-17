"""Dynamic detection levels against real PostgreSQL: causal, bounded score history."""

from datetime import datetime, timedelta
from typing import Any

import pytest

from packages.config import DetectionLevelSettings, Environment
from packages.database import Database
from packages.database.models import AnomalyResultRecord
from packages.database.repositories import FeatureVectorRepository, SecurityEventRepository
from packages.database.repositories.anomaly_results import AnomalyResultRepository
from packages.events.canonical import AnyCanonicalEvent, parse_canonical_event
from packages.features import EventFeatureVector, ObservationPoint, extract_feature_vector
from packages.fusion.contracts import FusionResult, contribution
from packages.fusion.engine import fuse
from packages.fusion.history import DatabaseScoreHistorySource
from packages.fusion.levels import LevelPolicy, ScoreSample, adapt
from packages.fusion.policy import FusionPolicy
from tests.unit.detection.samples import START
from tests.unit.events.canonical.samples import authentication
from tests.unit.fusion.helpers import policy, results, version

pytestmark = pytest.mark.integration

LEVELS = LevelPolicy.from_settings(
    DetectionLevelSettings.model_validate(
        {"app_env": Environment.TEST, "detection_level_min_host_samples": 5}
    )
)


def _events(
    host_id: str, minutes: range, *, received_late: bool = False
) -> list[AnyCanonicalEvent]:
    events = []
    for minute in minutes:
        at = START + timedelta(minutes=minute)
        received = at + timedelta(hours=10) if received_late else at
        events.append(
            parse_canonical_event(
                authentication(
                    timestamp=at.isoformat(), received_at=received.isoformat(), host_id=host_id
                )
            )
        )
    return events


async def _store(
    database: Database,
    events: list[AnyCanonicalEvent],
    score: float,
    fusion_policy: FusionPolicy,
) -> list[EventFeatureVector]:
    """Persist the events, their vectors and a final result of ``score`` for each."""
    vectors = [
        EventFeatureVector.from_vector(
            event.event_id, extract_feature_vector(events, ObservationPoint.for_event(event))
        )
        for event in events
    ]
    async with database.transaction() as session:
        await SecurityEventRepository(session).store_events_batch(events)
        await FeatureVectorRepository(session).store_vectors(vectors)
        repository = AnomalyResultRepository(session)
        for vector in vectors:
            signals = {
                name: contribution(name, result, vector, expected_version=version(result))
                for name, result in results(vector, (score, score, score)).items()
            }
            await repository.store(
                fuse(vector, signals, fusion_policy), producer="test", trace_id="a" * 32
            )
    return vectors


async def test_history_is_causal_per_host_and_version(migrated_database: Database) -> None:
    current_policy = policy()
    other_version = policy(fusion_policy_revision="other")
    await _store(migrated_database, _events("host-a", range(0, 60)), 0.2, current_policy)
    await _store(migrated_database, _events("host-b", range(0, 60)), 0.6, current_policy)
    await _store(migrated_database, _events("host-a", range(60, 70)), 0.6, other_version)
    # Observed earlier but received after the current event: not known yet.
    await _store(
        migrated_database, _events("host-a", range(70, 80), received_late=True), 0.6, current_policy
    )
    # The current event, and one observed after it.
    [current, later] = await _store(
        migrated_database, _events("host-a", range(90, 92)), 0.2, current_policy
    )
    source = DatabaseScoreHistorySource(migrated_database)

    samples = await source.load(current, fusion_version=current_policy.version, policy=LEVELS)

    assert len(samples) == 60
    assert all(sample.score == pytest.approx(0.2) for sample in samples)
    assert all(sample.observed_at < current.window_end for sample in samples)
    assert [sample.observed_at for sample in samples] == sorted(
        sample.observed_at for sample in samples
    )
    assert later.window_end > current.window_end


async def test_history_is_bounded_and_spread_over_the_hour_context(
    migrated_database: Database,
) -> None:
    fusion_policy = policy()
    # 30 results per day at the current UTC hour over 3 earlier days, 200 in the last hours.
    events: list[AnyCanonicalEvent] = []
    current_at = START + timedelta(days=3, hours=1)
    for day in (1, 2, 3):
        hour_start = current_at.replace(minute=0) - timedelta(days=day)
        for minute in range(30):
            at = hour_start + timedelta(minutes=minute)
            events.append(
                parse_canonical_event(
                    authentication(
                        timestamp=at.isoformat(), received_at=at.isoformat(), host_id="host-c"
                    )
                )
            )
    for minute in range(200):
        at = current_at - timedelta(minutes=200 - minute)
        events.append(
            parse_canonical_event(
                authentication(
                    timestamp=at.isoformat(), received_at=at.isoformat(), host_id="host-c"
                )
            )
        )
    current_event = parse_canonical_event(
        authentication(
            timestamp=current_at.isoformat(), received_at=current_at.isoformat(), host_id="host-c"
        )
    )
    stored = await _store(migrated_database, [*events, current_event], 0.3, fusion_policy)
    current = stored[-1]
    bounded = LEVELS.model_copy(update={"max_samples": 60, "host_hour_days": 3})

    samples = await DatabaseScoreHistorySource(migrated_database).load(
        current, fusion_version=fusion_policy.version, policy=bounded
    )

    assert len(samples) <= 60
    hours = {sample.observed_at.date() for sample in samples if sample.observed_at.hour == 1}
    assert len(hours) == 3  # every earlier day of the hour context is represented
    evidence = adapt(bounded, samples, observed_at=current.window_end)
    assert evidence.history_size == len(samples)


async def test_the_stored_result_keeps_its_level_queryable(migrated_database: Database) -> None:
    [vector] = await _store(migrated_database, _events("host-d", range(0, 1)), 0.75, policy())
    async with migrated_database.session() as session:
        rows = (
            await session.execute(
                AnomalyResultRecord.__table__.select().where(
                    AnomalyResultRecord.feature_vector_id == vector.id
                )
            )
        ).all()
    [row] = rows
    assert row.detection_level == "high"
    assert row.payload["detection_level"] == "high"
    assert FusionResult.model_validate(row.payload).detection_level == "high"


async def _reference(
    database: Database, vector: EventFeatureVector, fusion_version: str, levels: LevelPolicy
) -> list[ScoreSample]:
    """The history read as it was before Step 2.14: nine freshly built range queries."""
    from sqlalchemy import select, union_all

    from packages.database.models import FeatureVectorRecord, SecurityEventRecord
    from packages.database.repositories.network_scope import same_network_as_vector

    def ranged(start: datetime, end: datetime, limit: int) -> Any:  # noqa: ANN401 - a select
        return (
            select(
                AnomalyResultRecord.id,
                FeatureVectorRecord.window_end,
                AnomalyResultRecord.final_score,
            )
            .join(
                FeatureVectorRecord, FeatureVectorRecord.id == AnomalyResultRecord.feature_vector_id
            )
            .join(SecurityEventRecord, SecurityEventRecord.event_id == FeatureVectorRecord.event_id)
            .where(
                FeatureVectorRecord.host_id == vector.host_id,
                same_network_as_vector(vector.id, FeatureVectorRecord.network_id),
                FeatureVectorRecord.window_end >= start,
                FeatureVectorRecord.window_end < min(end, vector.window_end),
                AnomalyResultRecord.host_id == vector.host_id,
                AnomalyResultRecord.fusion_version == fusion_version,
                SecurityEventRecord.received_at < vector.known_at,
            )
            .order_by(FeatureVectorRecord.window_end.desc(), AnomalyResultRecord.id.desc())
            .limit(limit)
        )

    observed = vector.window_end
    days = levels.host_hour_days + 1
    per_day = max(1, levels.max_samples // (2 * days))
    ranges = [
        ranged(observed - timedelta(hours=levels.host_hours), observed, levels.max_samples // 2)
    ]
    for day in range(days):
        start = observed.replace(minute=0, second=0, microsecond=0) - timedelta(days=day)
        ranges.append(ranged(start, start + timedelta(hours=1), per_day))
    query = union_all(*(item.subquery().select() for item in ranges))
    unique: dict[object, ScoreSample] = {}
    async with database.session() as session:
        for row in (await session.execute(query)).all():
            unique.setdefault(
                row[0], ScoreSample(anomaly_id=row[0], observed_at=row[1], score=row[2])
            )
    return sorted(unique.values(), key=lambda item: (item.observed_at, str(item.anomaly_id)))


async def test_the_prepared_read_returns_exactly_the_reference_samples(
    migrated_database: Database,
) -> None:
    fusion_policy = policy()
    events = []
    start = START + timedelta(days=8)
    for minute in range(0, 9 * 24 * 60, 7):  # nine days, one event every seven minutes
        at = START + timedelta(minutes=minute)
        events.append(
            parse_canonical_event(
                authentication(
                    timestamp=at.isoformat(), received_at=at.isoformat(), host_id="host-r"
                )
            )
        )
    stored = await _store(migrated_database, events, 0.25, fusion_policy)
    bounded = LEVELS.model_copy(update={"max_samples": 200})
    source = DatabaseScoreHistorySource(migrated_database)
    for vector in [v for v in stored if v.window_end >= start][::97]:
        for levels in (LEVELS, bounded):
            prepared = await source.load(
                vector, fusion_version=fusion_policy.version, policy=levels
            )
            reference = await _reference(migrated_database, vector, fusion_policy.version, levels)
            assert prepared == reference
            assert prepared
