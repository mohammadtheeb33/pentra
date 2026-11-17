"""Role models in detector bundles and range roles on a real PostgreSQL (Step 2.21-a)."""

from datetime import UTC, datetime
from typing import Any
from uuid import UUID, uuid4

import pytest
from sqlalchemy import select, text
from sqlalchemy.exc import DBAPIError

from ml.training.isolation_forest import TrainingResult
from packages.control.contracts import RangeRolesParams
from packages.database import Database
from packages.database.models import DetectorBundleRoleRecord, ModelVersionRecord
from packages.database.range_roles import RangeRolesError, RangeRolesStore
from packages.features.roles import scope_fingerprint
from packages.model_registry.bundles import BundleError, DetectorBundles
from packages.model_registry.domain import ModelKey, ModelVersion, TrainingRun
from packages.model_registry.service import ModelRegistry
from tests.integration.database.test_detector_bundles import _Accepting
from tests.integration.database.test_model_registry import (
    AUDIT,
    trained_model,  # noqa: F401 - module-scoped fixture
)
from tests.integration.database.test_network_scope_migration import _network
from tests.unit.detection.samples import PLAN
from tests.unit.model_registry.helpers import MemoryStorage

pytestmark = pytest.mark.integration
CIDRS = ["10.20.0.0/16"]
ROLES = [{"cidr": "10.20.5.0/24", "role": "lab"}]


@pytest.fixture
def registry(migrated_database: Database) -> ModelRegistry:
    return ModelRegistry(
        migrated_database,
        MemoryStorage(),
        validators={family: _Accepting() for family in ("isolation_forest", "autoencoder")},
    )


async def _entity_network(database: Database) -> UUID:
    network = await _network(database)
    async with database.transaction() as session:
        await session.execute(
            text(
                "UPDATE adis.network_profiles SET scope_mode = 'entity', "
                "cidrs = CAST(:cidrs AS jsonb) WHERE id = :id"
            ),
            {"cidrs": '["10.20.0.0/16"]', "id": network},
        )
    return network


async def _version(
    registry: ModelRegistry, family: str, network: UUID, role: str | None
) -> ModelVersion:
    key = ModelKey(model_type=family, model_name=f"{family}-{role}", version=uuid4().hex[:10])
    await registry.register_training_run(
        TrainingRun(
            key=key,
            network_id=network,
            scope_role=role,
            feature_schema_version="5.0",
            preprocessing_version="test-1.0",
            training_dataset={"source": "test-fixture", "split_plan": PLAN.model_dump(mode="json")},
            hyperparameters={},
            training_started_at=datetime.now(UTC),
        ),
        audit=AUDIT,
    )
    await registry.register_model_version(key, b"artifact", metadata={}, metrics={}, audit=AUDIT)
    return await registry.mark_candidate(key, audit=AUDIT)


async def _pair(
    registry: ModelRegistry, network: UUID, role: str | None
) -> dict[str, ModelVersion]:
    return {
        family: await _version(registry, family, network, role)
        for family in ("isolation_forest", "autoencoder")
    }


async def test_a_bundle_with_role_models_activates_them_with_its_own(
    registry: ModelRegistry, migrated_database: Database
) -> None:
    network = await _entity_network(migrated_database)
    own, lab = await _pair(registry, network, None), await _pair(registry, network, "lab")
    bundles = DetectorBundles(migrated_database, registry)
    bundle = await bundles.create(
        network,
        {family: version.key for family, version in own.items()},
        audit=AUDIT,
        roles={"lab": {family: version.key for family, version in lab.items()}},
        scope={"cidrs": CIDRS, "range_roles": ROLES},
        feature_set="5.0",
    )
    assert bundle.roles == {"lab": {family: version.id for family, version in lab.items()}}
    assert bundle.scope_fingerprint == scope_fingerprint(CIDRS, ROLES)
    assert (await bundles.role_keys(bundle))["lab"]["autoencoder"] == lab["autoencoder"].key

    await bundles.activate(bundle.id, audit=AUDIT)
    async with migrated_database.session() as session:
        active = (
            await session.scalars(
                select(ModelVersionRecord).where(
                    ModelVersionRecord.network_id == network, ModelVersionRecord.is_active
                )
            )
        ).all()
    assert {(row.model_type, row.scope_role) for row in active} == {
        ("isolation_forest", None),
        ("autoencoder", None),
        ("isolation_forest", "lab"),
        ("autoencoder", "lab"),
    }

    # A later bundle without role models retires them.
    newer = await _pair(registry, network, None)
    second = await bundles.create(
        network,
        {family: version.key for family, version in newer.items()},
        audit=AUDIT,
        scope={"cidrs": CIDRS, "range_roles": ROLES},
        feature_set="5.0",
    )
    await bundles.activate(second.id, audit=AUDIT)
    async with migrated_database.session() as session:
        roles = await session.scalar(
            select(ModelVersionRecord.id).where(
                ModelVersionRecord.network_id == network,
                ModelVersionRecord.scope_role.is_not(None),
                ModelVersionRecord.is_active,
            )
        )
    assert roles is None


async def test_members_must_match_their_role_and_feature_set(
    registry: ModelRegistry, migrated_database: Database
) -> None:
    network = await _entity_network(migrated_database)
    own, lab = await _pair(registry, network, None), await _pair(registry, network, "lab")
    bundles = DetectorBundles(migrated_database, registry)
    keys = {family: version.key for family, version in own.items()}
    lab_keys = {family: version.key for family, version in lab.items()}
    scope: dict[str, list[Any]] = {"cidrs": CIDRS, "range_roles": ROLES}

    with pytest.raises(BundleError, match="role model, not the network"):
        await bundles.create(network, lab_keys, audit=AUDIT, scope=scope)
    with pytest.raises(BundleError, match="not trained for it"):
        await bundles.create(network, keys, audit=AUDIT, roles={"wifi": lab_keys}, scope=scope)
    with pytest.raises(BundleError, match="scope"):
        await bundles.create(network, keys, audit=AUDIT, roles={"lab": lab_keys})
    with pytest.raises(BundleError, match=r"feature set 4\.0"):
        await bundles.create(network, keys, audit=AUDIT, scope=scope, feature_set="4.0")


async def test_the_database_guards_role_members_and_role_identity(
    registry: ModelRegistry, migrated_database: Database
) -> None:
    network = await _entity_network(migrated_database)
    own, lab = await _pair(registry, network, None), await _pair(registry, network, "lab")
    bundle = await DetectorBundles(migrated_database, registry).create(
        network,
        {family: version.key for family, version in own.items()},
        audit=AUDIT,
        roles={"lab": {family: version.key for family, version in lab.items()}},
        scope={"cidrs": CIDRS, "range_roles": ROLES},
        feature_set="5.0",
    )
    with pytest.raises(DBAPIError, match="validated version of its family"):
        async with migrated_database.transaction() as session:
            session.add(
                DetectorBundleRoleRecord(
                    bundle_id=bundle.id,
                    network_id=network,
                    role="wifi",
                    family="autoencoder",
                    model_version_id=lab["autoencoder"].id,
                )
            )
    with pytest.raises(DBAPIError, match="immutable"):
        async with migrated_database.transaction() as session:
            await session.execute(
                text("UPDATE adis.model_versions SET scope_role = 'wifi' WHERE id = :id"),
                {"id": lab["autoencoder"].id},
            )
    with pytest.raises(ValueError, match="belongs to a network"):
        TrainingRun(
            key=ModelKey(model_type="autoencoder", model_name="x", version="lab-only"),
            scope_role="lab",
            feature_schema_version="5.0",
            preprocessing_version="test-1.0",
            training_dataset={},
            hyperparameters={},
            training_started_at=datetime.now(UTC),
        )


async def test_range_roles_are_set_only_inside_an_entity_networks_ranges(
    registry: ModelRegistry,
    migrated_database: Database,
    trained_model: TrainingResult,  # noqa: F811 - keeps the module fixture order
) -> None:
    network = await _entity_network(migrated_database)
    store = RangeRolesStore(migrated_database)
    report = await store.apply(
        RangeRolesParams.model_validate({"network_id": network, "ranges": ROLES}), actor="admin"
    )
    assert report["changed"]
    assert report["roles"] == ["lab"]
    assert report["scope_fingerprint"] == scope_fingerprint(CIDRS, ROLES)
    current = await DetectorBundles(migrated_database, registry).scope_fingerprint(network)
    assert current == report["scope_fingerprint"]
    with pytest.raises(RangeRolesError, match="inside the network"):
        await store.apply(
            RangeRolesParams.model_validate(
                {"network_id": network, "ranges": [{"cidr": "10.30.0.0/24", "role": "lab"}]}
            ),
            actor="admin",
        )
    host_network = await _network(migrated_database)
    with pytest.raises(RangeRolesError, match="entity-scoped"):
        await store.apply(
            RangeRolesParams.model_validate({"network_id": host_network, "ranges": []}),
            actor="admin",
        )
