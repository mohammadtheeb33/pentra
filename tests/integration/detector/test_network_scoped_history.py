"""Score and statistical history stay inside the vector's network (Step 2.9, real PostgreSQL).

The same host name in two networks: a vector of network A never reads network B's final
scores (dynamic thresholds) or feature history (statistical baseline), and lab vectors
read neither.
"""

from uuid import UUID

import pytest
from sqlalchemy import text

from packages.database import Database
from packages.database.repositories import FeatureVectorRepository, SecurityEventRepository
from packages.database.repositories.anomaly_results import AnomalyResultRepository
from packages.events.canonical import AnyCanonicalEvent
from packages.features import EventFeatureVector, ObservationPoint, extract_feature_vector
from packages.fusion.contracts import contribution
from packages.fusion.engine import fuse
from packages.fusion.history import DatabaseScoreHistorySource
from packages.fusion.policy import FusionPolicy
from packages.statistical.history import DatabaseBaselineSource
from tests.integration.database.test_network_scope_migration import _network
from tests.integration.detector.test_score_history import LEVELS, _events
from tests.unit.fusion.helpers import policy, results, version

pytestmark = pytest.mark.integration

HOST = "host-x"


async def _store_in(
    database: Database,
    events: list[AnyCanonicalEvent],
    score: float,
    fusion_policy: FusionPolicy,
    network: UUID | None,
) -> list[EventFeatureVector]:
    """Events, vectors and results of ``score``, all attributed to ``network``."""
    vectors = [
        EventFeatureVector.from_vector(
            event.event_id, extract_feature_vector(events, ObservationPoint.for_event(event))
        )
        for event in events
    ]
    async with database.transaction() as session:
        await SecurityEventRepository(session).store_events_batch(events)
        await session.execute(
            text(
                "UPDATE adis.security_events SET network_id = :network WHERE event_id = ANY(:ids)"
            ),
            {"network": network, "ids": [event.event_id for event in events]},
        )
        await FeatureVectorRepository(session).store_vectors(
            vectors, {vector.id: network for vector in vectors}
        )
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


async def test_score_history_is_per_network(migrated_database: Database) -> None:
    fusion_policy = policy()
    first, second = await _network(migrated_database), await _network(migrated_database)
    await _store_in(migrated_database, _events(HOST, range(0, 60)), 0.2, fusion_policy, first)
    await _store_in(migrated_database, _events(HOST, range(0, 60)), 0.6, fusion_policy, second)
    await _store_in(migrated_database, _events(HOST, range(0, 60)), 0.4, fusion_policy, None)
    [current_first] = await _store_in(
        migrated_database, _events(HOST, range(90, 91)), 0.2, fusion_policy, first
    )
    [current_lab] = await _store_in(
        migrated_database, _events(HOST, range(91, 92)), 0.4, fusion_policy, None
    )
    source = DatabaseScoreHistorySource(migrated_database)

    first_samples = await source.load(
        current_first, fusion_version=fusion_policy.version, policy=LEVELS
    )
    lab_samples = await source.load(
        current_lab, fusion_version=fusion_policy.version, policy=LEVELS
    )

    assert len(first_samples) == 60
    assert {round(sample.score, 6) for sample in first_samples} == {0.2}
    assert len(lab_samples) == 60
    assert {round(sample.score, 6) for sample in lab_samples} == {0.4}


async def test_statistical_history_is_per_network(migrated_database: Database) -> None:
    """Network B's vectors are newer, so a leak would replace network A's in every window."""
    fusion_policy = policy()
    first, second = await _network(migrated_database), await _network(migrated_database)
    own = await _store_in(migrated_database, _events(HOST, range(0, 40)), 0.2, fusion_policy, first)
    other = await _store_in(
        migrated_database, _events(HOST, range(40, 80)), 0.6, fusion_policy, second
    )
    [current] = await _store_in(
        migrated_database, _events(HOST, range(90, 91)), 0.2, fusion_policy, first
    )
    source = DatabaseBaselineSource(migrated_database)

    history = await source.load(current, history_seconds=86_400, max_samples=2048)

    seen = {vector.as_of for vector in history}
    assert seen
    assert seen <= {vector.window_end for vector in own}
    assert not seen & {vector.window_end for vector in other}
