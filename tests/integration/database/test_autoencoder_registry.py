"""AE lifecycle and startup through real PostgreSQL, retaining one registry for all families."""

from unittest.mock import patch

import pytest

from apps.detector.autoencoder import AutoencoderRuntime
from ml.datasets.features import DatabaseFeatureSource
from ml.training.registered_autoencoder import train_registered
from packages.autoencoder.metadata import AEParameters, NormalDataPolicy
from packages.database import Database
from packages.model_registry.autoencoder import AutoencoderValidator
from packages.model_registry.domain import AuditContext, ModelKey
from packages.model_registry.errors import (
    ArtifactNotFoundError,
    IntegrityError,
    NoActiveModelError,
    StorageError,
)
from packages.model_registry.service import ModelRegistry
from tests.integration.database.test_feature_training import store_training_history
from tests.unit.detection.samples import PLAN
from tests.unit.model_registry.helpers import MemoryStorage

pytestmark = pytest.mark.integration
AUDIT = AuditContext(actor="ae-test", reason="Synthetic fixture verification only")
POLICY = NormalDataPolicy(
    mode="reviewed_normal",
    reason="Synthetic extracted test history only",
    host_ids=("training-host",),
)
PARAMETERS = AEParameters(hidden_dims=(8, 4), latent_dim=2, epochs=2)


@pytest.fixture
def storage() -> MemoryStorage:
    """Immutable object adapter; real Supabase Storage is exercised separately."""
    return MemoryStorage()


@pytest.fixture
def registry(migrated_database: Database, storage: MemoryStorage) -> ModelRegistry:
    """Real registry service with the new family-specific validator."""
    return ModelRegistry(
        migrated_database, storage, validators={"autoencoder": AutoencoderValidator()}
    )


async def test_candidate_activation_retirement_and_rollback_load_exact_ae(
    migrated_database: Database, registry: ModelRegistry
) -> None:
    vectors = await store_training_history(migrated_database)
    key = ModelKey(model_type="autoencoder", model_name="ae-network", version="v1")
    result, candidate = await train_registered(
        DatabaseFeatureSource(migrated_database),
        registry,
        key=key,
        plan=PLAN,
        parameters=PARAMETERS,
        normal_policy=POLICY,
        audit=AUDIT,
    )
    assert candidate.status == "candidate"
    assert not candidate.is_active
    assert candidate.preprocessing_version == "autoencoder-1.0"
    assert candidate.metadata["artifact_metadata"] == result.model.metadata.model_dump(mode="json")
    assert "training" in candidate.metrics
    assert "normal_validation" in candidate.metrics
    with pytest.raises(NoActiveModelError):
        await AutoencoderRuntime.load_active(registry, model_name=key.model_name)
    await registry.activate_version(key, audit=AUDIT)
    runtime = await AutoencoderRuntime.load_active(registry, model_name=key.model_name)
    # Artifact/registry access stops after startup, including during a Storage outage.
    with patch.object(registry, "resolve_active_artifact", side_effect=StorageError("outage")):
        score = await runtime.detect_async(vectors[-1])
    assert score.registry_version_id == candidate.id
    assert score.anomaly_score == result.model.score(vectors[-1].to_vector()).anomaly_score
    next_key = key.model_copy(update={"version": "v2"})
    _, replacement = await train_registered(
        DatabaseFeatureSource(migrated_database),
        registry,
        key=next_key,
        plan=PLAN,
        parameters=PARAMETERS,
        normal_policy=POLICY,
        audit=AUDIT,
    )
    await registry.activate_version(next_key, audit=AUDIT)
    assert (await registry.get_version(key)).status == "retired"
    assert (await registry.get_active_version("autoencoder")).id == replacement.id
    await registry.activate_version(key, audit=AUDIT)
    assert (await registry.get_active_version("autoencoder")).id == candidate.id
    assert runtime.model_version == "v1"


@pytest.mark.parametrize("failure", ["missing", "corrupt", "outage"])
async def test_bad_storage_never_loads_an_ae(
    migrated_database: Database, registry: ModelRegistry, storage: MemoryStorage, failure: str
) -> None:
    await store_training_history(migrated_database)
    key = ModelKey(model_type="autoencoder", model_name="autoencoder", version="v1")
    await train_registered(
        DatabaseFeatureSource(migrated_database),
        registry,
        key=key,
        plan=PLAN,
        parameters=PARAMETERS,
        normal_policy=POLICY,
        audit=AUDIT,
    )
    await registry.activate_version(key, audit=AUDIT)
    if failure == "missing":
        storage.objects.clear()
        with pytest.raises(ArtifactNotFoundError):
            await AutoencoderRuntime.load_active(registry, model_name=key.model_name)
    elif failure == "corrupt":
        storage.objects[key.artifact_path] = b"corrupt"
        with pytest.raises(IntegrityError):
            await AutoencoderRuntime.load_active(registry, model_name=key.model_name)
    else:
        with (
            patch.object(storage, "read", side_effect=StorageError("outage")),
            pytest.raises(StorageError),
        ):
            await AutoencoderRuntime.load_active(registry, model_name=key.model_name)


async def test_normal_selection_failure_marks_training_failed(
    migrated_database: Database, registry: ModelRegistry
) -> None:
    await store_training_history(migrated_database)
    key = ModelKey(model_type="autoencoder", model_name="autoencoder", version="failed-v1")
    with pytest.raises(ValueError, match="insufficient"):
        await train_registered(
            DatabaseFeatureSource(migrated_database),
            registry,
            key=key,
            plan=PLAN,
            parameters=PARAMETERS,
            normal_policy=POLICY.model_copy(update={"host_ids": ("absent",)}),
            audit=AUDIT,
        )
    entry = await registry.get_version(key)
    assert entry.status == "failed"
    assert not entry.is_active
    assert entry.artifact_checksum is None


async def test_storage_upload_failure_does_not_promote(
    migrated_database: Database, registry: ModelRegistry, storage: MemoryStorage
) -> None:
    await store_training_history(migrated_database)
    key = ModelKey(model_type="autoencoder", model_name="autoencoder", version="upload-fail")
    with (
        patch.object(storage, "write", side_effect=StorageError("outage")),
        pytest.raises(StorageError),
    ):
        await train_registered(
            DatabaseFeatureSource(migrated_database),
            registry,
            key=key,
            plan=PLAN,
            parameters=PARAMETERS,
            normal_policy=POLICY,
            audit=AUDIT,
        )
    entry = await registry.get_version(key)
    assert entry.status == "training"
    assert not entry.is_active
    with pytest.raises(NoActiveModelError):
        await registry.get_active_version("autoencoder")
