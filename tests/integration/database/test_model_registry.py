"""Real PostgreSQL lifecycle, concurrency, immutability and Isolation Forest loading."""

import asyncio
from datetime import UTC, datetime
from unittest.mock import patch

import pytest
from sqlalchemy import text
from sqlalchemy.exc import IntegrityError as SqlIntegrityError
from sqlalchemy.exc import SQLAlchemyError

from apps.detector.runtime import RuntimeDetector
from ml.training.isolation_forest import TrainingResult, train
from ml.training.registered import train_registered
from packages.database import Database
from packages.database.models.model_versions import ModelStatus
from packages.database.repositories.model_versions import ModelVersionRepository
from packages.detection.artifacts import serialize_model
from packages.detection.model import ForestParameters
from packages.features import EventFeatureVector
from packages.model_registry.domain import AuditContext, ModelKey, ModelVersion, TrainingRun
from packages.model_registry.errors import (
    ArtifactNotFoundError,
    CompatibilityError,
    IntegrityError,
    InvalidTransitionError,
    NoActiveModelError,
    RegistryConflictError,
    RegistryDatabaseError,
    StorageError,
    UnknownVersionError,
)
from packages.model_registry.isolation_forest import IsolationForestValidator
from packages.model_registry.service import ModelRegistry
from tests.unit.detection.samples import PLAN, dataset, sample
from tests.unit.model_registry.helpers import MemoryStorage

pytestmark = pytest.mark.integration
AUDIT = AuditContext(actor="test-operator", reason="held-out evaluation approved in test")
KEY = ModelKey(model_type="isolation_forest", model_name="network", version="registry-v1")


@pytest.fixture(scope="module")
def trained_model() -> TrainingResult:
    """A real small forest reused read-only; only the named registry identity varies."""
    return train(
        dataset(),
        plan=PLAN,
        model_version=KEY.version,
        parameters=ForestParameters(n_estimators=8, max_samples=64),
    )


@pytest.fixture
def storage() -> MemoryStorage:
    """Create-only object storage with explicit corruption injection in failure tests."""
    return MemoryStorage()


@pytest.fixture
def registry(migrated_database: Database, storage: MemoryStorage) -> ModelRegistry:
    """Production service over the real migrated database and deterministic object adapter."""
    return ModelRegistry(
        migrated_database, storage, validators={"isolation_forest": IsolationForestValidator()}
    )


async def reserve(
    registry: ModelRegistry,
    trained: TrainingResult,
    key: ModelKey = KEY,
    *,
    schema: str = "1.0",
    preprocessing: str = "iforest-1.0",
) -> ModelVersion:
    """Reserve a version from real training inputs."""
    return await registry.register_training_run(
        TrainingRun(
            key=key,
            feature_schema_version=schema,
            preprocessing_version=preprocessing,
            training_dataset={"source": "test-fixture", "split_plan": PLAN.model_dump(mode="json")},
            hyperparameters=trained.model.metadata.parameters.model_dump(mode="json"),
            training_started_at=datetime.now(UTC),
        ),
        audit=AUDIT,
    )


async def seal(
    registry: ModelRegistry,
    trained: TrainingResult,
    key: ModelKey = KEY,
    *,
    data: bytes | None = None,
) -> ModelVersion:
    """Attach immutable artifact bytes without deployment or candidate promotion."""
    return await registry.register_model_version(
        key,
        serialize_model(trained.model) if data is None else data,
        metadata={"artifact_metadata": trained.model.metadata.model_dump(mode="json")},
        metrics={"validation": trained.validation.model_dump(mode="json")},
        audit=AUDIT,
    )


async def candidate(
    registry: ModelRegistry, trained: TrainingResult, key: ModelKey = KEY
) -> ModelVersion:
    """Produce a validated but inactive version."""
    await reserve(registry, trained, key)
    await seal(registry, trained, key)
    return await registry.mark_candidate(key, audit=AUDIT)


async def test_registration_retrieval_uniqueness_listing_and_explicit_candidate(
    registry: ModelRegistry,
    trained_model: TrainingResult,
) -> None:
    reserved = await reserve(registry, trained_model)
    assert reserved.status == ModelStatus.TRAINING
    assert not reserved.is_active
    assert reserved.artifact_checksum is None
    with pytest.raises(RegistryConflictError):
        await reserve(registry, trained_model)
    sealed = await seal(registry, trained_model)
    assert sealed.artifact_path == KEY.artifact_path
    assert sealed.artifact_checksum
    assert len(sealed.artifact_checksum) == 64
    assert sealed.status == ModelStatus.TRAINING
    assert (await registry.get_version(KEY)) == sealed
    assert await registry.list_versions(model_type="unknown") == []
    assert await registry.list_versions(model_name=KEY.model_name, limit=1) == [sealed]
    assert await registry.list_versions(after=sealed.id) == []
    ready = await registry.mark_candidate(KEY, audit=AUDIT)
    assert ready.status == ModelStatus.CANDIDATE
    assert ready.validated_at
    assert not ready.is_active
    with pytest.raises(NoActiveModelError):
        await registry.get_active_version(KEY.model_type)
    assert [event.action for event in await registry.history(KEY)] == [
        "model_registered",
        "model_artifact_registered",
        "model_candidate_created",
    ]


async def test_activation_replacement_rollback_and_explicit_retirement(
    registry: ModelRegistry,
    trained_model: TrainingResult,
) -> None:
    other = KEY.model_copy(update={"model_name": "network-replacement"})
    first = await candidate(registry, trained_model)
    await candidate(registry, trained_model, other)
    await registry.activate_version(KEY, audit=AUDIT)
    await registry.activate_version(other, audit=AUDIT)
    assert (await registry.get_version(KEY)).status == ModelStatus.RETIRED
    assert (await registry.get_active_version(KEY.model_type)).key == other
    with pytest.raises(NoActiveModelError):
        await registry.get_active_version(KEY.model_type, model_name=KEY.model_name)
    rollback = await registry.activate_version(KEY, audit=AUDIT)
    assert rollback.id == first.id
    assert rollback.is_active
    assert (await registry.get_version(other)).status == ModelStatus.RETIRED
    await registry.retire_version(KEY, audit=AUDIT)
    with pytest.raises(NoActiveModelError):
        await registry.resolve_active_artifact(KEY.model_type)
    history = await registry.history(KEY)
    assert [event.to_status for event in history if event.action == "model_activated"] == [
        "active",
        "active",
    ]
    assert all(event.actor == AUDIT.actor and event.reason == AUDIT.reason for event in history)


async def test_unknown_and_invalid_transitions(
    registry: ModelRegistry, trained_model: TrainingResult
) -> None:
    with pytest.raises(UnknownVersionError):
        await registry.get_version(KEY)
    await reserve(registry, trained_model)
    with pytest.raises(InvalidTransitionError):
        await registry.activate_version(KEY, audit=AUDIT)
    with pytest.raises(InvalidTransitionError):
        await registry.mark_candidate(KEY, audit=AUDIT)
    with pytest.raises(InvalidTransitionError):
        await registry.retire_version(KEY, audit=AUDIT)
    failed = await registry.mark_failed(KEY, audit=AUDIT)
    assert failed.status == ModelStatus.FAILED
    with pytest.raises(InvalidTransitionError):
        await seal(registry, trained_model)
    with pytest.raises(InvalidTransitionError):
        await registry.activate_version(KEY, audit=AUDIT)


async def test_evaluation_freezes_at_candidate_and_parameters_at_artifact_creation(
    registry: ModelRegistry,
    trained_model: TrainingResult,
) -> None:
    await reserve(registry, trained_model)
    params = trained_model.model.metadata.parameters.model_dump(mode="json")
    await registry.store_hyperparameters(KEY, params, audit=AUDIT)
    await seal(registry, trained_model)
    with pytest.raises(InvalidTransitionError):
        await registry.store_hyperparameters(KEY, params, audit=AUDIT)
    await registry.store_metrics(KEY, {"evaluation": 0.75}, audit=AUDIT)
    await registry.mark_candidate(KEY, audit=AUDIT)
    with pytest.raises(InvalidTransitionError):
        await registry.store_metrics(KEY, {"evaluation": 0.99}, audit=AUDIT)
    assert (await registry.get_version(KEY)).metrics == {"evaluation": 0.75}


@pytest.mark.parametrize("fault", ["missing", "corrupt"])
async def test_invalid_artifact_blocks_activation_and_runtime_without_fallback(
    registry: ModelRegistry,
    storage: MemoryStorage,
    trained_model: TrainingResult,
    fault: str,
) -> None:
    await candidate(registry, trained_model)
    await registry.activate_version(KEY, audit=AUDIT)
    expected: type[Exception]
    if fault == "missing":
        del storage.objects[KEY.artifact_path]
        expected = ArtifactNotFoundError
    else:
        storage.objects[KEY.artifact_path] += b"tampered-after-validation"
        expected = IntegrityError
    with pytest.raises(expected):
        await registry.activate_version(KEY, audit=AUDIT)
    with pytest.raises(expected):
        await RuntimeDetector.load_active(registry, model_name=KEY.model_name)


@pytest.mark.parametrize(
    ("schema", "preprocessing", "error"),
    [
        ("9.0", "iforest-1.0", CompatibilityError),  # a feature set the runtime lacks
        ("1.0", "unknown", CompatibilityError),
        ("2.0", "iforest-1.0", IntegrityError),  # a supported set the artifact is not on
    ],
)
async def test_compatibility_rejected_before_upload(
    registry: ModelRegistry,
    storage: MemoryStorage,
    trained_model: TrainingResult,
    schema: str,
    preprocessing: str,
    error: type[Exception],
) -> None:
    await reserve(registry, trained_model, schema=schema, preprocessing=preprocessing)
    with pytest.raises(error):
        await seal(registry, trained_model)
    assert storage.objects == {}
    assert (await registry.get_version(KEY)).artifact_checksum is None


async def test_registry_loads_real_forest_and_records_registry_identity(
    registry: ModelRegistry,
    trained_model: TrainingResult,
) -> None:
    await candidate(registry, trained_model)
    active = await registry.activate_version(KEY, audit=AUDIT)
    runtime = await RuntimeDetector.load_active(registry, model_name=KEY.model_name)
    vector = sample(42)
    result = runtime.detect(vector)
    assert result.registry_version_id == active.id
    assert result.registry_model_name == KEY.model_name
    assert result.anomaly_score == trained_model.model.score(vector.to_vector()).anomaly_score
    with pytest.raises(NoActiveModelError):
        await registry.resolve_active_artifact(KEY.model_type, expected_version="wrong-version")


async def test_simultaneous_activation_serializes_whole_family_across_names(
    registry: ModelRegistry,
    trained_model: TrainingResult,
) -> None:
    keys = [KEY.model_copy(update={"model_name": f"network-{i}"}) for i in range(4)]
    for key in keys:
        await candidate(registry, trained_model, key)
    for _ in range(3):
        await asyncio.gather(*(registry.activate_version(key, audit=AUDIT) for key in keys))
        entries = await registry.list_versions(model_type=KEY.model_type)
        assert sum(entry.is_active for entry in entries) == 1
        assert sum(entry.status == ModelStatus.ACTIVE for entry in entries) == 1
        assert all(entry.status in (ModelStatus.ACTIVE, ModelStatus.RETIRED) for entry in entries)


async def test_database_alone_rejects_second_active_version(
    registry: ModelRegistry,
    migrated_database: Database,
    trained_model: TrainingResult,
) -> None:
    other = KEY.model_copy(update={"model_name": "other"})
    await candidate(registry, trained_model)
    target = await candidate(registry, trained_model, other)
    await registry.activate_version(KEY, audit=AUDIT)
    with pytest.raises(SqlIntegrityError, match="uq_model_versions_active_family"):
        async with migrated_database.transaction() as session:
            await session.execute(
                text("UPDATE adis.model_versions SET status='active', is_active=true WHERE id=:id"),
                {"id": target.id},
            )
    assert (await registry.get_active_version(KEY.model_type)).key == KEY


@pytest.mark.parametrize(
    "statement",
    [
        "UPDATE adis.model_versions SET version='renamed'",
        "UPDATE adis.model_versions SET artifact_checksum=repeat('0', 64)",
        "UPDATE adis.model_versions SET hyperparameters='{}'::jsonb",
        "UPDATE adis.model_versions SET metrics='{}'::jsonb",
        "DELETE FROM adis.model_versions",
        "DELETE FROM adis.model_version_events",
        "UPDATE adis.model_version_events SET reason='rewritten'",
    ],
)
async def test_database_guards_immutable_versions_and_journal(
    registry: ModelRegistry,
    migrated_database: Database,
    trained_model: TrainingResult,
    statement: str,
) -> None:
    await candidate(registry, trained_model)
    with pytest.raises(SqlIntegrityError):
        async with migrated_database.transaction() as session:
            await session.execute(text(statement))
    assert len(await registry.history(KEY)) == 3


async def test_activation_and_journal_commit_atomically(
    registry: ModelRegistry,
    trained_model: TrainingResult,
) -> None:
    other = KEY.model_copy(update={"model_name": "other"})
    await candidate(registry, trained_model)
    await candidate(registry, trained_model, other)
    await registry.activate_version(KEY, audit=AUDIT)
    before = await registry.history(KEY)
    original = ModelVersionRepository.record_event

    def fail_activation(
        self: ModelVersionRepository,
        row: object,
        action: str,
        previous: str | None,
        audit: AuditContext,
    ) -> None:
        if action == "model_activated":
            raise SQLAlchemyError("injected failure after retiring old row")
        original(self, row, action, previous, audit)  # type: ignore[arg-type]

    with (
        patch.object(ModelVersionRepository, "record_event", fail_activation),
        pytest.raises(RegistryDatabaseError),
    ):
        await registry.activate_version(other, audit=AUDIT)
    assert (await registry.get_active_version(KEY.model_type)).key == KEY
    assert (await registry.get_version(other)).status == ModelStatus.CANDIDATE
    assert await registry.history(KEY) == before


async def test_orphan_upload_retry_and_conflicting_content(
    registry: ModelRegistry,
    storage: MemoryStorage,
    trained_model: TrainingResult,
) -> None:
    await reserve(registry, trained_model)
    data = serialize_model(trained_model.model)
    storage.objects[KEY.artifact_path] = data
    entry = await seal(registry, trained_model, data=data)
    assert (await seal(registry, trained_model, data=data)) == entry
    storage.objects[KEY.artifact_path] = b"different existing object"
    with pytest.raises(IntegrityError):
        await seal(registry, trained_model, data=data)


async def test_storage_failure_does_not_seal_or_promote(
    registry: ModelRegistry,
    storage: MemoryStorage,
    trained_model: TrainingResult,
) -> None:
    await reserve(registry, trained_model)
    with (
        patch.object(storage, "write", side_effect=StorageError("injected outage")),
        pytest.raises(StorageError),
    ):
        await seal(registry, trained_model)
    entry = await registry.get_version(KEY)
    assert entry.status == ModelStatus.TRAINING
    assert entry.artifact_checksum is None


class FixtureSource:
    """Training source exercises the registered orchestration with actual feature vectors."""

    def __init__(self, *, fail: bool = False) -> None:
        self.fail = fail

    async def load(
        self, *, since: datetime, until: datetime, feature_schema_version: str
    ) -> list[EventFeatureVector]:
        if self.fail:
            raise ValueError("injected training data failure")
        return dataset()


async def test_training_registers_candidate_and_never_deploys(registry: ModelRegistry) -> None:
    result, entry = await train_registered(
        FixtureSource(),
        registry,
        key=KEY,
        plan=PLAN,
        parameters=ForestParameters(n_estimators=8),
        audit=AUDIT,
    )
    assert entry.status == ModelStatus.CANDIDATE
    assert not entry.is_active
    assert entry.metrics["test"] == result.test.model_dump(mode="json")
    with pytest.raises(NoActiveModelError):
        await registry.get_active_version(KEY.model_type)


async def test_training_failure_is_auditable(registry: ModelRegistry) -> None:
    with pytest.raises(ValueError, match="injected training"):
        await train_registered(
            FixtureSource(fail=True),
            registry,
            key=KEY,
            plan=PLAN,
            parameters=ForestParameters(n_estimators=8),
            audit=AUDIT,
        )
    assert (await registry.get_version(KEY)).status == ModelStatus.FAILED
    assert (await registry.history(KEY))[-1].action == "model_training_failed"


async def test_runtime_compatibility_is_checked_again_before_activation(
    registry: ModelRegistry,
    trained_model: TrainingResult,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    await candidate(registry, trained_model)
    monkeypatch.setattr(
        "packages.model_registry.isolation_forest.SUPPORTED_FEATURE_SCHEMA_VERSIONS", ("2.0",)
    )
    with pytest.raises(CompatibilityError):
        await registry.activate_version(KEY, audit=AUDIT)
    assert (await registry.get_version(KEY)).status == ModelStatus.CANDIDATE


async def test_single_generic_registry_reserves_unknown_family_but_refuses_unvalidated_artifacts(
    registry: ModelRegistry,
    storage: MemoryStorage,
    trained_model: TrainingResult,
) -> None:
    key = KEY.model_copy(update={"model_type": "future_test_family"})
    await reserve(registry, trained_model, key)
    assert len(await registry.list_versions(model_type=key.model_type)) == 1
    with pytest.raises(CompatibilityError, match="no runtime validator"):
        await seal(registry, trained_model, key)
    assert storage.objects == {}
