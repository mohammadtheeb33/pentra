"""Train a DQN and seal its artifact in the registry; candidacy needs the acceptance gates.

Training ends with a validated, sealed artifact in ``training`` status. Only the policy
evaluation (``ml.evaluation.policies.registered.gate_version``) can make it a candidate,
after its acceptance gates pass. Nothing here activates a model.
"""

import asyncio
import logging
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from ml.rl import ResponseEnvironment
from ml.training.dqn.checkpoint import TrainingCheckpoint
from ml.training.dqn.trainer import (
    DQNTrainer,
    DQNTrainingResult,
    describe_environment,
    learning_curve,
)
from packages.dqn.artifacts import serialize_policy
from packages.dqn.contract import OBSERVATION_VERSION, PREPROCESSING_VERSION
from packages.dqn.metadata import DQNParameters
from packages.model_registry.domain import (
    AuditContext,
    JsonObject,
    ModelKey,
    ModelVersion,
    TrainingRun,
)
from packages.model_registry.errors import InvalidTransitionError, RegistryConflictError
from packages.model_registry.records import describes
from packages.model_registry.service import ModelRegistry

logger = logging.getLogger("adis.dqn.training")
MAX_REGISTRY_EVALUATIONS = 100


def registry_metrics(result: DQNTrainingResult) -> JsonObject:
    """The candidate's evidence for review, bounded for the registry.

    The full per-episode history stays in the training report; the registry keeps the
    summary, a learning curve of at most 200 points, the last
    :data:`MAX_REGISTRY_EVALUATIONS` validations and the held-out test comparison.
    """
    metrics: dict[str, Any] = {
        "summary": result.summary.model_dump(mode="json"),
        "training": result.training.model_dump(mode="json"),
        "learning_curve": learning_curve(result.history),
        "validation": [
            point.model_dump(mode="json")
            for point in result.evaluations[-MAX_REGISTRY_EVALUATIONS:]
        ],
        "test": {name: summary.model_dump(mode="json") for name, summary in result.test.items()},
        "baseline_policy_version": result.baseline_policy_version,
        "execution": "recommendation_only",
    }
    return metrics


async def train_registered(
    env: ResponseEnvironment,
    registry: ModelRegistry,
    *,
    key: ModelKey,
    parameters: DQNParameters,
    audit: AuditContext,
    checkpoint_directory: Path | None = None,
    checkpoint_every: int = 0,
    resume: bool = False,
) -> tuple[DQNTrainingResult, ModelVersion]:
    """Reserve the version, train, and seal the validated artifact (status ``training``).

    The version does not become a candidate here: it must first pass the acceptance
    gates of ``ml.evaluation.policies.registered.gate_version``.

    With ``resume``, the existing training reservation is continued from its checkpoint
    instead of reserving the version again; the reservation must record the same
    hyperparameters and environment. Training errors mark the version failed.
    Interruptions and upload or database failures after training leave it in training,
    to be resumed or failed explicitly.

    Raises:
        ValueError: ``key`` is not a ``dqn`` identity.
        RegistryError: A registry operation failed.
        DQNError: Training or a checkpoint failed.
    """
    if key.model_type != "dqn":
        raise ValueError("the DQN trainer requires model_type=dqn")
    dataset = describe_environment(env)
    run = TrainingRun(
        key=key,
        feature_schema_version=OBSERVATION_VERSION,
        preprocessing_version=PREPROCESSING_VERSION,
        training_dataset=dataset,
        hyperparameters=parameters.model_dump(mode="json"),
        training_started_at=datetime.now(UTC),
    )
    if resume:
        existing = await registry.get_version(key)
        if existing.status != "training":
            raise InvalidTransitionError("only a version still in training can be resumed")
        if existing.training_dataset != run.training_dataset or not describes(
            existing.hyperparameters, parameters
        ):
            raise RegistryConflictError("the reservation records another training configuration")
    else:
        await registry.register_training_run(run, audit=audit)
    try:
        checkpoint = (
            None
            if checkpoint_directory is None
            else TrainingCheckpoint(checkpoint_directory, resume=resume)
        )
        trainer = DQNTrainer(
            env,
            parameters,
            model_name=key.model_name,
            model_version=key.version,
            checkpoint=checkpoint,
            checkpoint_every=checkpoint_every,
        )
        result = await asyncio.to_thread(trainer.train)
        if result is None:
            raise RuntimeError("training stopped before completion")
        data = await asyncio.to_thread(serialize_policy, result.policy)
    except Exception as error:
        try:
            await registry.mark_failed(
                key,
                audit=AuditContext(
                    actor=audit.actor, reason=f"DQN training failed: {type(error).__name__}"
                ),
            )
        except Exception as mark_error:
            logger.error(
                "DQN training failure could not be recorded",
                extra={
                    "action": "dqn_failure_record_unavailable",
                    "model_version": key.version,
                    "error_type": type(mark_error).__name__,
                },
            )
        raise
    sealed = await registry.register_model_version(
        key,
        data,
        metadata={"artifact_metadata": result.policy.metadata.model_dump(mode="json")},
        metrics=registry_metrics(result),
        audit=audit,
    )
    return result, sealed
