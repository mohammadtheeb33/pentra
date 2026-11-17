"""The fusion store's batch lookup and receipts on PostgreSQL (Step 2.14)."""

from uuid import uuid4

import pytest

from packages.database import Database
from packages.fusion.engine import fuse_network
from packages.fusion.errors import FusionPersistenceError
from packages.fusion.network import DecisionContext
from packages.fusion.storage import DatabaseFusionStore
from tests.integration.database.test_network_scope_migration import _network
from tests.integration.detector.test_network_fusion import _scan
from tests.unit.fusion.test_network_decision import v6
from tests.unit.fusion.test_novelty import inputs

pytestmark = pytest.mark.integration


async def test_one_lookup_and_one_receipt_statement_for_a_batch(
    migrated_database: Database,
) -> None:
    net = await _network(migrated_database)
    vectors = await _scan(migrated_database, net, range(0, 1))
    store = DatabaseFusionStore(migrated_database)
    policy = v6()
    first = fuse_network(
        vectors[0],
        inputs(vectors[0]),
        policy,
        context=DecisionContext(network_id=net, requested_mode="learning"),
    )
    await store.save(vectors[0], first, producer="fusion", trace_id="a" * 32)
    found = await store.find_many(vectors[:5], policy.version)
    assert set(found) == {vector.id for vector in vectors[:5]}
    assert found[vectors[0].id] is not None
    assert all(found[vector.id] is None for vector in vectors[1:5])
    assert found == {vector.id: await store.find(vector, policy.version) for vector in vectors[:5]}

    ghost = vectors[0].model_copy(update={"id": uuid4()})  # never stored: per-vector path
    assert ghost.id not in await store.find_many([ghost], policy.version)

    await store.mark_published_many([first.id])
    again = await store.find_many(vectors[:1], policy.version)
    assert again[vectors[0].id] is not None
    assert again[vectors[0].id].published  # type: ignore[union-attr]
    await store.mark_published_many([first.id])  # set once, a repeat is harmless
    with pytest.raises(FusionPersistenceError):
        await store.mark_published_many([uuid4()])
