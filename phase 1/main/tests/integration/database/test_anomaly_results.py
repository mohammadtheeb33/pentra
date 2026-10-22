"""Real PostgreSQL/Supabase atomic evidence, outbox, concurrency, lineage and constraints."""

import asyncio

import pytest
from sqlalchemy import delete, func, select, text
from sqlalchemy.exc import DBAPIError, IntegrityError

from packages.database import Database
from packages.database.models import AnomalyResultRecord, FeatureVectorRecord
from packages.database.repositories import FeatureVectorRepository
from packages.database.repositories.anomaly_results import AnomalyResultRepository
from packages.features import EventFeatureVector
from packages.fusion.contracts import FusionResult, contribution
from packages.fusion.engine import fuse
from packages.fusion.errors import FeatureNotCommittedError, FusionPersistenceError
from packages.fusion.storage import DatabaseFusionStore
from tests.integration.database.test_feature_training import store_training_history
from tests.unit.fusion.helpers import policy, results, version

pytestmark = pytest.mark.integration


def scored(vector: EventFeatureVector, *, revision: str = "v1", score: float = 0.5) -> FusionResult:
    """Valid final evidence generated through the public fusion boundary."""
    values = results(vector, (score, score, score))
    inputs = {
        name: contribution(name, result, vector, expected_version=version(result))
        for name, result in values.items()
    }
    return fuse(vector, inputs, policy(fusion_policy_revision=revision))


async def test_persisted_projection_and_delivery_are_atomic_and_immutable(
    migrated_database: Database,
) -> None:
    vector = (await store_training_history(migrated_database))[-1]
    store = DatabaseFusionStore(migrated_database)
    assert await store.find(vector, policy().version) is None
    result = scored(vector)
    saved = await store.save(vector, result, producer="fusion", trace_id="a" * 32)
    assert saved.result == result
    assert not saved.published
    async with migrated_database.session() as session:
        row = await session.get(AnomalyResultRecord, result.id)
        assert row is not None
        assert row.if_score == row.ae_score == row.stat_score == row.final_score == 0.5
        assert row.confidence is None
        assert row.model_versions == result.model_dump(mode="json")["model_versions"]
        assert row.effective_weights == policy().weights
        assert row.fusion_version == policy().version
        assert row.event_id == vector.event_id
        assert row.payload == result.model_dump(mode="json")
    assert len(await store.pending()) == 1
    for statement in (
        "UPDATE adis.anomaly_results SET final_score=0.1",
        "UPDATE adis.anomaly_results SET payload='{}'::jsonb",
    ):
        with pytest.raises(DBAPIError, match="immutable"):
            async with migrated_database.transaction() as session:
                await session.execute(text(statement))
    await store.mark_published(result.id)
    await store.mark_published(result.id)
    assert await store.pending() == ()
    reloaded = await store.find(vector, result.fusion_version)
    assert reloaded is not None
    assert reloaded.published
    assert reloaded.envelope == saved.envelope
    with pytest.raises(DBAPIError, match="immutable"):
        async with migrated_database.transaction() as session:
            await session.execute(text("UPDATE adis.anomaly_results SET published_at=NULL"))


async def test_concurrent_first_writer_wins_and_policy_revision_allows_rescore(
    migrated_database: Database,
) -> None:
    vector = (await store_training_history(migrated_database))[-1]
    store = DatabaseFusionStore(migrated_database)
    candidates = [scored(vector, score=score) for score in (0.1, 0.8, 0.4) * 3]
    outcomes = await asyncio.gather(
        *(
            store.save(vector, result, producer="fusion", trace_id="a" * 32)
            for result in candidates
        ),
        return_exceptions=True,
    )
    saved = []
    for outcome in outcomes:
        if isinstance(outcome, BaseException):
            raise outcome
        saved.append(outcome)
    assert all(item.envelope == saved[0].envelope for item in saved)
    assert saved[0].result in candidates
    revised = scored(vector, revision="v2")
    await store.save(vector, revised, producer="fusion", trace_id="b" * 32)
    assert len(await store.pending()) == 2
    async with migrated_database.session() as session:
        assert await session.scalar(select(func.count()).select_from(AnomalyResultRecord)) == 2


async def test_conflicting_input_cannot_reuse_existing_anomaly(migrated_database: Database) -> None:
    vector = (await store_training_history(migrated_database))[-1]
    store = DatabaseFusionStore(migrated_database)
    changed = vector.model_copy(update={"host_id": "wrong-host"})
    with pytest.raises(FusionPersistenceError):
        await store.find(changed, policy().version)
    await store.save(vector, scored(vector), producer="fusion", trace_id="a" * 32)
    with pytest.raises(FusionPersistenceError):
        await store.find(changed, policy().version)


async def test_feature_publication_must_wait_for_its_transaction(
    migrated_database: Database,
) -> None:
    vector = (await store_training_history(migrated_database))[-1]
    async with migrated_database.transaction() as session:
        await session.execute(
            delete(FeatureVectorRecord).where(FeatureVectorRecord.id == vector.id)
        )
    store = DatabaseFusionStore(migrated_database)
    async with migrated_database.transaction() as session:
        await FeatureVectorRepository(session).store_vectors([vector])
        with pytest.raises(FeatureNotCommittedError):
            await store.find(vector, policy().version)
    assert await store.find(vector, policy().version) is None


async def test_result_and_source_foreign_keys_prevent_orphaning(
    migrated_database: Database,
) -> None:
    vector = (await store_training_history(migrated_database))[-1]
    store = DatabaseFusionStore(migrated_database)
    result = scored(vector)
    await store.save(vector, result, producer="fusion", trace_id="a" * 32)
    with pytest.raises(IntegrityError):
        async with migrated_database.transaction() as session:
            await session.execute(
                delete(FeatureVectorRecord).where(FeatureVectorRecord.id == vector.id)
            )
    with pytest.raises(IntegrityError):
        async with migrated_database.transaction() as session:
            await session.execute(
                text("DELETE FROM adis.security_events WHERE event_id=:id"), {"id": vector.event_id}
            )


async def test_failed_insert_leaves_no_partial_row(migrated_database: Database) -> None:
    vector = (await store_training_history(migrated_database))[-1]
    result = scored(vector)
    store = DatabaseFusionStore(migrated_database)
    with pytest.raises(IntegrityError):
        async with migrated_database.transaction() as session:
            await AnomalyResultRepository(session).store(
                result.model_copy(update={"final_anomaly_score": 1.1}),
                producer="fusion",
                trace_id="a" * 32,
            )
    assert await store.find(vector, result.fusion_version) is None
