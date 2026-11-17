"""Migration 4d7e2a9c1b58 (network scope) on a real PostgreSQL: guards, triggers, round trip."""

import asyncio
from uuid import UUID, uuid4

import pytest
from alembic import command
from alembic.script import ScriptDirectory
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError, IntegrityError

from packages.database import Database
from tests.integration.database.conftest import alembic_config

pytestmark = pytest.mark.integration


async def _network(database: Database, *, agent_id: UUID | None = None) -> UUID:
    """A workspace and one network profile in it."""
    async with database.transaction() as session:
        workspace = await session.scalar(
            text(
                "INSERT INTO adis.workspaces (name, kind, created_by) "
                "VALUES ('Team', 'shared', 'tester') RETURNING id"
            )
        )
        network = await session.scalar(
            text(
                """
                INSERT INTO adis.network_profiles
                    (id, workspace_id, agent_id, name, source_kind, cidrs, settings,
                     authorized_by, authorization_note)
                VALUES (gen_random_uuid(), :workspace, :agent, :name, 'pcap', '[]', '{}', 'tester',
                        'owned by the test suite')
                RETURNING id
                """
            ),
            {"workspace": workspace, "agent": agent_id, "name": f"net-{uuid4().hex[:8]}"},
        )
    assert isinstance(network, UUID)
    return network


async def _version(
    database: Database, *, model_type: str, network_id: UUID | None, status: str = "candidate"
) -> UUID:
    """A sealed, validated registry row (no artifact download is involved here)."""
    async with database.transaction() as session:
        row = await session.scalar(
            text(
                """
                INSERT INTO adis.model_versions
                    (id, model_name, model_type, network_id, version, artifact_path,
                     artifact_bucket, artifact_checksum, feature_schema_version,
                     preprocessing_version, training_dataset, training_started_at,
                     training_completed_at, metrics, hyperparameters, metadata, status,
                     is_active, validated_at)
                VALUES (gen_random_uuid(), :name, :type, :network, :version, 'p', 'b',
                        repeat('a', 64), '1.0', 'v1', '{}', now(), now(), '{}', '{}', '{}',
                        :status, :active, now())
                RETURNING id
                """
            ),
            {
                "name": model_type,
                "type": model_type,
                "network": network_id,
                "version": f"v-{uuid4().hex[:12]}",
                "status": status,
                "active": status == "active",
            },
        )
    assert isinstance(row, UUID)
    return row


async def test_one_active_version_per_family_and_network(migrated_database: Database) -> None:
    first, second = await _network(migrated_database), await _network(migrated_database)
    for network in (None, first, second):
        await _version(
            migrated_database, model_type="isolation_forest", network_id=network, status="active"
        )
    for network in (None, first):
        with pytest.raises(IntegrityError, match="uq_model_versions_active_scope"):
            await _version(
                migrated_database,
                model_type="isolation_forest",
                network_id=network,
                status="active",
            )


async def test_model_network_is_immutable(migrated_database: Database) -> None:
    network = await _network(migrated_database)
    version = await _version(migrated_database, model_type="autoencoder", network_id=network)
    with pytest.raises(DBAPIError, match="model identity is immutable"):
        async with migrated_database.transaction() as session:
            await session.execute(
                text("UPDATE adis.model_versions SET network_id = NULL WHERE id = :id"),
                {"id": version},
            )


async def test_agent_binding_is_immutable_once_set(migrated_database: Database) -> None:
    unbound = await _network(migrated_database)
    bound = await _network(migrated_database, agent_id=uuid4())
    async with migrated_database.transaction() as session:
        await session.execute(
            text("UPDATE adis.network_profiles SET agent_id = gen_random_uuid() WHERE id = :id"),
            {"id": unbound},
        )
        await session.execute(
            text("UPDATE adis.network_profiles SET description = 'x' WHERE id = :id"),
            {"id": bound},
        )
    with pytest.raises(DBAPIError, match="agent binding is immutable"):
        async with migrated_database.transaction() as session:
            await session.execute(
                text("UPDATE adis.network_profiles SET agent_id = NULL WHERE id = :id"),
                {"id": bound},
            )


async def _bundle(database: Database, network: UUID, forest: UUID, autoencoder: UUID) -> UUID:
    bundle = uuid4()
    async with database.transaction() as session:
        await session.execute(
            text(
                """
                INSERT INTO adis.detector_bundles
                    (id, network_id, isolation_forest_version_id, autoencoder_version_id,
                     created_by, reason)
                VALUES (:id, :network, :forest, :autoencoder, 'tester', 'test bundle')
                """
            ),
            {"id": bundle, "network": network, "forest": forest, "autoencoder": autoencoder},
        )
    return bundle


async def test_bundle_members_must_be_the_networks_validated_versions(
    migrated_database: Database,
) -> None:
    network, other = await _network(migrated_database), await _network(migrated_database)
    forest = await _version(migrated_database, model_type="isolation_forest", network_id=network)
    autoencoder = await _version(migrated_database, model_type="autoencoder", network_id=network)
    bundle = await _bundle(migrated_database, network, forest, autoencoder)

    foreign = await _version(migrated_database, model_type="autoencoder", network_id=other)
    lab = await _version(migrated_database, model_type="autoencoder", network_id=None)
    training = await _version(
        migrated_database, model_type="autoencoder", network_id=network, status="training"
    )
    for wrong in (foreign, lab, training, forest):  # forest: the wrong family
        with pytest.raises(DBAPIError, match="bundle member autoencoder_version_id"):
            await _bundle(migrated_database, network, forest, wrong)
    for statement in (
        "UPDATE adis.detector_bundles SET reason = 'changed' WHERE id = :id",
        "DELETE FROM adis.detector_bundles WHERE id = :id",
    ):
        with pytest.raises(DBAPIError, match="detector bundles are immutable"):
            async with migrated_database.transaction() as session:
                await session.execute(text(statement), {"id": bundle})


async def test_a_network_can_only_activate_its_own_bundle(migrated_database: Database) -> None:
    network, other = await _network(migrated_database), await _network(migrated_database)
    forest = await _version(migrated_database, model_type="isolation_forest", network_id=network)
    autoencoder = await _version(migrated_database, model_type="autoencoder", network_id=network)
    bundle = await _bundle(migrated_database, network, forest, autoencoder)
    statement = text(
        "INSERT INTO adis.network_active_bundles (network_id, bundle_id, activated_by) "
        "VALUES (:network, :bundle, 'tester')"
    )
    with pytest.raises(IntegrityError, match="fk_network_active_bundles_bundle_id"):
        async with migrated_database.transaction() as session:
            await session.execute(statement, {"network": other, "bundle": bundle})
    async with migrated_database.transaction() as session:
        await session.execute(statement, {"network": network, "bundle": bundle})


async def test_detection_journal_is_append_only(migrated_database: Database) -> None:
    network = await _network(migrated_database)
    async with migrated_database.transaction() as session:
        await session.execute(
            text(
                "INSERT INTO adis.network_detection_events "
                "(network_id, action, from_mode, to_mode, actor, reason) "
                "VALUES (:network, 'mode_changed', 'learning', 'shadow', 'tester', 'models ready')"
            ),
            {"network": network},
        )
    with pytest.raises(DBAPIError, match="append only"):
        async with migrated_database.transaction() as session:
            await session.execute(text("DELETE FROM adis.network_detection_events"))
    async with migrated_database.session() as session:
        mode = await session.scalar(
            text("SELECT detection_mode FROM adis.network_profiles WHERE id = :id"),
            {"id": network},
        )
    assert mode == "learning"


async def test_round_trip(migrated_database: Database) -> None:
    """Downgrade below the revision and upgrade again on the emptied schema."""
    config = alembic_config()
    await asyncio.to_thread(command.downgrade, config, "e8c41f7a2d63")
    async with migrated_database.session() as session:
        assert await session.scalar(text("SELECT to_regclass('adis.detector_bundles')")) is None
    await asyncio.to_thread(command.upgrade, config, "head")
    head = ScriptDirectory.from_config(config).get_current_head()
    async with migrated_database.session() as session:
        assert await session.scalar(text("SELECT version_num FROM adis.alembic_version")) == head
