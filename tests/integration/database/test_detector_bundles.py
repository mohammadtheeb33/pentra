"""Network-scoped registry versions and detector bundles on a real PostgreSQL (Step 2.9-d)."""

from datetime import UTC, datetime
from uuid import UUID, uuid4

import pytest
from sqlalchemy import func, select

from ml.training.isolation_forest import TrainingResult
from packages.database import Database
from packages.database.models import (
    ModelStatus,
    NetworkActiveBundleRecord,
    NetworkDetectionEventRecord,
)
from packages.detection.artifacts import serialize_model
from packages.model_registry.bundles import CALIBRATED_MODELS, BundleError, DetectorBundles
from packages.model_registry.domain import JsonObject, ModelKey, ModelVersion, TrainingRun
from packages.model_registry.errors import InvalidTransitionError, NoActiveModelError
from packages.model_registry.service import ModelRegistry
from tests.integration.database.test_model_registry import (
    AUDIT,
    trained_model,  # noqa: F401 - module-scoped fixture
)
from tests.integration.database.test_network_scope_migration import _network
from tests.unit.detection.samples import PLAN
from tests.unit.model_registry.helpers import MemoryStorage

pytestmark = pytest.mark.integration


class _Accepting:
    """Accepts any non-empty artifact.

    Family validators have their own tests; this file tests bundle mechanics (scope,
    membership, lifecycle and modes).
    """

    def validate(self, data: bytes, entry: ModelVersion) -> None:
        if not data:
            raise ValueError("empty artifact")


@pytest.fixture
def registry(migrated_database: Database) -> ModelRegistry:
    return ModelRegistry(
        migrated_database,
        MemoryStorage(),
        validators={
            family: _Accepting()
            for family in ("isolation_forest", "autoencoder", "fusion_calibration")
        },
    )


async def _version(
    registry: ModelRegistry,
    trained: TrainingResult,
    family: str,
    network: UUID | None,
    *,
    metadata: JsonObject | None = None,
) -> ModelVersion:
    """A validated candidate of ``family`` for ``network``."""
    key = ModelKey(model_type=family, model_name=family, version=f"v-{uuid4().hex[:10]}")
    await registry.register_training_run(
        TrainingRun(
            key=key,
            network_id=network,
            feature_schema_version="1.0",
            preprocessing_version="iforest-1.0" if family == "isolation_forest" else "test-1.0",
            training_dataset={"source": "test-fixture", "split_plan": PLAN.model_dump(mode="json")},
            hyperparameters={},
            training_started_at=datetime.now(UTC),
        ),
        audit=AUDIT,
    )
    data = serialize_model(trained.model) if family == "isolation_forest" else b"artifact"
    await registry.register_model_version(
        key,
        data,
        metadata=metadata
        or (
            {"artifact_metadata": trained.model.metadata.model_dump(mode="json")}
            if family == "isolation_forest"
            else {}
        ),
        metrics={},
        audit=AUDIT,
    )
    return await registry.mark_candidate(key, audit=AUDIT)


async def test_network_versions_never_activate_alone_nor_fall_back(
    registry: ModelRegistry,
    migrated_database: Database,
    trained_model: TrainingResult,  # noqa: F811
) -> None:
    network = await _network(migrated_database)
    lab = await _version(registry, trained_model, "isolation_forest", None)
    await registry.activate_version(lab.key, audit=AUDIT)
    own = await _version(registry, trained_model, "isolation_forest", network)

    with pytest.raises(InvalidTransitionError, match="detector bundle"):
        await registry.activate_version(own.key, audit=AUDIT)
    with pytest.raises(NoActiveModelError):
        await registry.get_active_version("isolation_forest", network_id=network)
    assert (await registry.get_active_version("isolation_forest")).id == lab.id


async def test_bundle_creation_checks_family_network_and_calibration(
    registry: ModelRegistry,
    migrated_database: Database,
    trained_model: TrainingResult,  # noqa: F811
) -> None:
    network, other = await _network(migrated_database), await _network(migrated_database)
    forest = await _version(registry, trained_model, "isolation_forest", network)
    autoencoder = await _version(registry, trained_model, "autoencoder", network)
    foreign = await _version(registry, trained_model, "autoencoder", other)
    bundles = DetectorBundles(migrated_database, registry)

    with pytest.raises(BundleError, match="needs autoencoder"):
        await bundles.create(network, {"isolation_forest": forest.key}, audit=AUDIT)
    with pytest.raises(BundleError, match="not trained for this network"):
        await bundles.create(
            network, {"isolation_forest": forest.key, "autoencoder": foreign.key}, audit=AUDIT
        )
    with pytest.raises(BundleError, match="not a autoencoder version"):
        await bundles.create(
            network, {"isolation_forest": forest.key, "autoencoder": forest.key}, audit=AUDIT
        )
    models = {"isolation_forest": forest.key, "autoencoder": autoencoder.key}
    first = await bundles.create(network, models, audit=AUDIT)
    assert await bundles.create(network, models, audit=AUDIT) == first
    assert not first.calibrated

    wrong = await _version(
        registry,
        trained_model,
        "fusion_calibration",
        network,
        metadata={CALIBRATED_MODELS: {"isolation_forest": str(forest.id)}},
    )
    with pytest.raises(BundleError, match="measured with other models"):
        await bundles.create(network, {**models, "fusion_calibration": wrong.key}, audit=AUDIT)
    right = await _version(
        registry,
        trained_model,
        "fusion_calibration",
        network,
        metadata={
            CALIBRATED_MODELS: {
                "isolation_forest": str(forest.id),
                "autoencoder": str(autoencoder.id),
            }
        },
    )
    calibrated = await bundles.create(
        network, {**models, "fusion_calibration": right.key}, audit=AUDIT
    )
    assert calibrated.calibrated
    assert calibrated.id != first.id


async def test_activation_switches_every_family_of_the_network_only(
    registry: ModelRegistry,
    migrated_database: Database,
    trained_model: TrainingResult,  # noqa: F811
) -> None:
    network = await _network(migrated_database)
    lab = await _version(registry, trained_model, "isolation_forest", None)
    await registry.activate_version(lab.key, audit=AUDIT)
    bundles = DetectorBundles(migrated_database, registry)
    old = await bundles.create(
        network,
        {
            "isolation_forest": (
                await _version(registry, trained_model, "isolation_forest", network)
            ).key,
            "autoencoder": (await _version(registry, trained_model, "autoencoder", network)).key,
        },
        audit=AUDIT,
    )
    await bundles.activate(old.id, audit=AUDIT)
    new_forest = await _version(registry, trained_model, "isolation_forest", network)
    same_autoencoder = (await bundles.member_keys(old))["autoencoder"]
    new = await bundles.create(
        network,
        {"isolation_forest": new_forest.key, "autoencoder": same_autoencoder},
        audit=AUDIT,
    )

    await bundles.activate(new.id, audit=AUDIT)

    assert (await bundles.active(network)) == new
    active = await registry.get_active_version("isolation_forest", network_id=network)
    assert active.id == new_forest.id
    previous = await registry.get_version((await bundles.member_keys(old))["isolation_forest"])
    assert previous.status == ModelStatus.RETIRED
    kept = await registry.get_active_version("autoencoder", network_id=network)
    assert kept.key == same_autoencoder
    assert (await registry.get_active_version("isolation_forest")).id == lab.id  # lab untouched
    async with migrated_database.session() as session:
        assert (
            await session.scalar(select(func.count()).select_from(NetworkActiveBundleRecord)) == 1
        )
        actions = (
            await session.scalars(
                select(NetworkDetectionEventRecord.action).where(
                    NetworkDetectionEventRecord.network_id == network
                )
            )
        ).all()
    assert actions == ["bundle_activated", "bundle_activated"]


async def test_modes_need_an_active_and_for_enforcing_a_calibrated_bundle(
    registry: ModelRegistry,
    migrated_database: Database,
    trained_model: TrainingResult,  # noqa: F811
) -> None:
    network = await _network(migrated_database)
    bundles = DetectorBundles(migrated_database, registry)
    with pytest.raises(BundleError, match="no active detector bundle"):
        await bundles.set_mode(network, "shadow", audit=AUDIT)
    bundle = await bundles.create(
        network,
        {
            "isolation_forest": (
                await _version(registry, trained_model, "isolation_forest", network)
            ).key,
            "autoencoder": (await _version(registry, trained_model, "autoencoder", network)).key,
        },
        audit=AUDIT,
    )
    await bundles.activate(bundle.id, audit=AUDIT)

    assert await bundles.set_mode(network, "shadow", audit=AUDIT) == "learning"
    with pytest.raises(BundleError, match="calibrated"):
        await bundles.set_mode(network, "enforcing", audit=AUDIT)
    assert await bundles.set_mode(network, "learning", audit=AUDIT) == "shadow"
    assert await bundles.mode(network) == "learning"
