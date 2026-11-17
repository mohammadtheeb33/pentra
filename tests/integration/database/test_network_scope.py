"""Network scope on a real PostgreSQL: resolver, scoped history, stored and derived network ids."""

from uuid import UUID, uuid4

import pytest
from sqlalchemy import select, text

from packages.database import Database
from packages.database.models import AnomalyResultRecord, FeatureVectorRecord
from packages.database.repositories import (
    LAB_SCOPE,
    FeatureVectorRepository,
    NetworkScope,
    SecurityEventRepository,
)
from packages.fusion.storage import DatabaseFusionStore
from packages.workspaces.networks import NetworkResolver
from tests.integration.database.test_anomaly_results import scored
from tests.integration.database.test_feature_training import store_training_history
from tests.integration.database.test_network_scope_migration import _network
from tests.unit.detection.samples import PLAN

pytestmark = pytest.mark.integration


class _Clock:
    def __init__(self) -> None:
        self.now = 0.0

    def __call__(self) -> float:
        return self.now


async def test_resolver_follows_bindings_and_rechecks_unbound_agents(
    migrated_database: Database,
) -> None:
    bound_agent, later_agent = uuid4(), uuid4()
    network = await _network(migrated_database, agent_id=bound_agent)
    unbound = await _network(migrated_database)
    clock = _Clock()
    resolver = NetworkResolver(migrated_database, unbound_seconds=30, clock=clock)

    assert await resolver.networks([bound_agent, later_agent]) == {
        bound_agent: network,
        later_agent: None,
    }
    async with migrated_database.transaction() as session:
        await session.execute(
            text("UPDATE adis.network_profiles SET agent_id = :agent WHERE id = :id"),
            {"agent": later_agent, "id": unbound},
        )
    assert (await resolver.networks([later_agent]))[later_agent] is None  # still remembered
    clock.now = 31
    assert (await resolver.networks([later_agent]))[later_agent] == unbound


async def test_history_vectors_and_results_carry_their_network(
    migrated_database: Database,
) -> None:
    vectors = await store_training_history(migrated_database)
    network = await _network(migrated_database, agent_id=uuid4())
    newest = vectors[-1]
    async with migrated_database.transaction() as session:
        # The stored events are the lab's; attribute the newest event to the network.
        await session.execute(
            text("UPDATE adis.security_events SET network_id = :network WHERE event_id = :id"),
            {"network": network, "id": newest.event_id},
        )
        await session.execute(
            text("UPDATE adis.feature_vectors SET network_id = :network WHERE id = :id"),
            {"network": network, "id": newest.id},
        )

    async with migrated_database.session() as session:
        repository = SecurityEventRepository(session)
        everything = await repository.find_host_history(
            "training-host", since=PLAN.since.replace(year=2000), received_until=newest.known_at
        )
        lab = await repository.find_host_history(
            "training-host",
            since=PLAN.since.replace(year=2000),
            received_until=newest.known_at,
            scope=LAB_SCOPE,
        )
        networked = await repository.find_host_history(
            "training-host",
            since=PLAN.since.replace(year=2000),
            received_until=newest.known_at,
            scope=NetworkScope(network),
        )
    assert len(everything) == len(lab) + 1
    assert [row.event_id for row in networked] == [newest.event_id]

    store = DatabaseFusionStore(migrated_database)
    for vector in (newest, vectors[-2]):
        await store.save(vector, scored(vector), producer="fusion", trace_id="a" * 32)
    async with migrated_database.session() as session:
        attributed = dict(
            (
                await session.execute(
                    select(AnomalyResultRecord.feature_vector_id, AnomalyResultRecord.network_id)
                )
            ).all()
        )
    assert attributed == {newest.id: network, vectors[-2].id: None}


async def test_store_vectors_writes_each_vectors_network(migrated_database: Database) -> None:
    vectors = await store_training_history(migrated_database)
    network = await _network(migrated_database)
    async with migrated_database.transaction() as session:
        await session.execute(text("DELETE FROM adis.feature_vectors"))
        await FeatureVectorRepository(session).store_vectors(vectors[:2], {vectors[0].id: network})
    async with migrated_database.session() as session:
        stored: dict[UUID, UUID | None] = dict(
            (
                await session.execute(
                    select(FeatureVectorRecord.id, FeatureVectorRecord.network_id)
                )
            ).all()
        )
    assert stored == {vectors[0].id: network, vectors[1].id: None}
