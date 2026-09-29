"""DQN artifacts through the real registry (PostgreSQL); training seals, never promotes."""

from pathlib import Path
from typing import Any

import numpy as np
import pytest

from ml.rl import ResponseEnvironment, SimulatedScenarioSource
from ml.training.dqn import trainer as trainer_module
from ml.training.dqn.registered import train_registered
from ml.training.dqn.trainer import DQNTrainer, DQNTrainingError
from packages.database import Database
from packages.dqn.artifacts import deserialize_policy
from packages.dqn.metadata import DQNParameters
from packages.model_registry.domain import AuditContext, ModelKey
from packages.model_registry.dqn import DQNValidator
from packages.model_registry.errors import (
    InvalidTransitionError,
    NoActiveModelError,
    RegistryConflictError,
)
from packages.model_registry.service import ModelRegistry
from tests.unit.model_registry.helpers import MemoryStorage

pytestmark = pytest.mark.integration
AUDIT = AuditContext(actor="dqn-test", reason="Synthetic simulator verification only")
PARAMETERS = DQNParameters(
    hidden_dims=(16,),
    batch_size=16,
    replay_capacity=400,
    warmup_steps=32,
    target_sync_interval=25,
    epsilon_decay_steps=200,
    episodes=6,
    evaluation_interval=3,
    evaluation_episodes=2,
    test_episodes=2,
    seed=5,
)


class Interrupted(BaseException):
    """Stands in for an operator interrupt (not an ``Exception``)."""


@pytest.fixture
def storage() -> MemoryStorage:
    """Immutable object adapter; real Supabase Storage is exercised separately."""
    return MemoryStorage()


@pytest.fixture
def registry(migrated_database: Database, storage: MemoryStorage) -> ModelRegistry:
    """The real registry service with the DQN validator."""
    return ModelRegistry(migrated_database, storage, validators={"dqn": DQNValidator()})


def environment() -> ResponseEnvironment:
    return ResponseEnvironment(SimulatedScenarioSource())


async def test_training_seals_an_inactive_recommendation_only_artifact(
    registry: ModelRegistry, storage: MemoryStorage
) -> None:
    """Candidacy needs the acceptance gates (ml.evaluation.policies), not training."""
    key = ModelKey(model_type="dqn", model_name="dqn", version="v1")

    result, candidate = await train_registered(
        environment(), registry, key=key, parameters=PARAMETERS, audit=AUDIT
    )

    assert candidate.status == "training"
    assert candidate.artifact_checksum is not None
    assert candidate.validated_at is None
    assert not candidate.is_active
    assert candidate.feature_schema_version == "adis-rl-observation-v1"
    assert candidate.preprocessing_version == "dqn-identity-v1"
    dataset: dict[str, Any] = candidate.training_dataset
    recorded: dict[str, Any] = candidate.metadata
    metrics: dict[str, Any] = candidate.metrics
    assert dataset["source"]["kind"] == "simulated"
    assert recorded["artifact_metadata"]["execution"] == "recommendation_only"
    assert metrics["execution"] == "recommendation_only"
    assert set(metrics["test"]) == {"dqn", "baseline", "random"}
    assert metrics["summary"]["episodes"] == PARAMETERS.episodes
    assert {"false_positive_penalty", "unsafe_action_penalty"} <= set(metrics["learning_curve"][-1])
    history = [event.action for event in await registry.history(key)]
    assert history == ["model_registered", "model_artifact_registered"]
    with pytest.raises(NoActiveModelError):
        await registry.get_active_version("dqn")

    resolved = await registry.resolve_artifact(key)
    loaded = deserialize_policy(resolved.data, expected_version="v1")
    assert loaded.policy_version == result.policy.policy_version
    assert storage.objects[key.artifact_path] == resolved.data
    advice = loaded.recommend(np.zeros(16, dtype=np.float32))
    assert advice.execution == "recommendation_only"
    assert advice.policy_version == result.policy.policy_version


async def test_a_sealed_version_cannot_be_activated(registry: ModelRegistry) -> None:
    key = ModelKey(model_type="dqn", model_name="dqn", version="v1")
    await train_registered(environment(), registry, key=key, parameters=PARAMETERS, audit=AUDIT)

    with pytest.raises(InvalidTransitionError):
        await registry.activate_version(key, audit=AUDIT)
    with pytest.raises(NoActiveModelError):
        await registry.get_active_version("dqn")


async def test_a_version_is_trained_once(registry: ModelRegistry) -> None:
    key = ModelKey(model_type="dqn", model_name="dqn", version="v1")
    await train_registered(environment(), registry, key=key, parameters=PARAMETERS, audit=AUDIT)

    with pytest.raises(RegistryConflictError):
        await train_registered(environment(), registry, key=key, parameters=PARAMETERS, audit=AUDIT)


async def test_training_errors_mark_the_version_failed(
    registry: ModelRegistry, monkeypatch: pytest.MonkeyPatch
) -> None:
    key = ModelKey(model_type="dqn", model_name="dqn", version="v1")

    def diverge(self: DQNTrainer, **options: Any) -> None:  # noqa: ANN401
        raise DQNTrainingError("the DQN loss diverged")

    monkeypatch.setattr(trainer_module.DQNTrainer, "train", diverge)

    with pytest.raises(DQNTrainingError):
        await train_registered(environment(), registry, key=key, parameters=PARAMETERS, audit=AUDIT)
    assert (await registry.get_version(key)).status == "failed"


async def test_an_interrupted_run_resumes_to_the_same_artifact(
    registry: ModelRegistry, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    key = ModelKey(model_type="dqn", model_name="dqn", version="v1")
    original = trainer_module.DQNTrainer.train

    def interrupted(self: DQNTrainer, **options: Any) -> None:  # noqa: ANN401
        original(self, stop_after=4)
        raise Interrupted

    monkeypatch.setattr(trainer_module.DQNTrainer, "train", interrupted)
    with pytest.raises(Interrupted):
        await train_registered(
            environment(),
            registry,
            key=key,
            parameters=PARAMETERS,
            audit=AUDIT,
            checkpoint_directory=tmp_path,
            checkpoint_every=2,
        )
    assert (await registry.get_version(key)).status == "training"
    monkeypatch.setattr(trainer_module.DQNTrainer, "train", original)

    result, sealed = await train_registered(
        environment(),
        registry,
        key=key,
        parameters=PARAMETERS,
        audit=AUDIT,
        checkpoint_directory=tmp_path,
        resume=True,
    )
    uninterrupted = DQNTrainer(
        environment(), PARAMETERS, model_name="dqn", model_version="v1"
    ).train()

    assert sealed.status == "training"
    assert sealed.artifact_checksum is not None
    assert uninterrupted is not None
    assert result.policy.weights_sha256 == uninterrupted.policy.weights_sha256
    assert result.history == uninterrupted.history


async def test_resume_requires_the_same_configuration(
    registry: ModelRegistry, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    key = ModelKey(model_type="dqn", model_name="dqn", version="v1")
    original = trainer_module.DQNTrainer.train

    def interrupted(self: DQNTrainer, **options: Any) -> None:  # noqa: ANN401
        original(self, stop_after=2)
        raise Interrupted

    monkeypatch.setattr(trainer_module.DQNTrainer, "train", interrupted)
    with pytest.raises(Interrupted):
        await train_registered(
            environment(),
            registry,
            key=key,
            parameters=PARAMETERS,
            audit=AUDIT,
            checkpoint_directory=tmp_path,
            checkpoint_every=1,
        )

    other = PARAMETERS.model_copy(update={"gamma": 0.5})
    with pytest.raises(RegistryConflictError):
        await train_registered(
            environment(), registry, key=key, parameters=other, audit=AUDIT, resume=True
        )
    elsewhere = ResponseEnvironment(
        SimulatedScenarioSource(
            SimulatedScenarioSource().config.model_copy(update={"attack_probability": 0.9})
        )
    )
    with pytest.raises(RegistryConflictError):
        await train_registered(
            elsewhere, registry, key=key, parameters=PARAMETERS, audit=AUDIT, resume=True
        )


async def test_resuming_a_sealed_run_reproduces_its_artifact(
    registry: ModelRegistry, tmp_path: Path
) -> None:
    """The recovery path: the final checkpoint regenerates identical bytes and metrics."""
    key = ModelKey(model_type="dqn", model_name="dqn", version="v1")
    _, sealed = await train_registered(
        environment(),
        registry,
        key=key,
        parameters=PARAMETERS,
        audit=AUDIT,
        checkpoint_directory=tmp_path,
    )

    _, again = await train_registered(
        environment(),
        registry,
        key=key,
        parameters=PARAMETERS,
        audit=AUDIT,
        checkpoint_directory=tmp_path,
        resume=True,
    )

    assert again == sealed


async def test_only_training_versions_resume(registry: ModelRegistry) -> None:
    key = ModelKey(model_type="dqn", model_name="dqn", version="v1")
    await train_registered(environment(), registry, key=key, parameters=PARAMETERS, audit=AUDIT)
    await registry.mark_failed(key, audit=AUDIT)

    with pytest.raises(InvalidTransitionError):
        await train_registered(
            environment(), registry, key=key, parameters=PARAMETERS, audit=AUDIT, resume=True
        )


async def test_the_trainer_requires_the_dqn_family(registry: ModelRegistry) -> None:
    key = ModelKey(model_type="autoencoder", model_name="dqn", version="v1")

    with pytest.raises(ValueError, match="model_type=dqn"):
        await train_registered(environment(), registry, key=key, parameters=PARAMETERS, audit=AUDIT)
