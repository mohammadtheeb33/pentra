"""Register AE training and publish inactive candidates using the shared Model Registry."""

import asyncio
import logging
from collections.abc import Mapping
from datetime import UTC, datetime
from pathlib import Path
from uuid import UUID

from ml.datasets.features import FeatureSource
from ml.datasets.windows import WindowSource
from ml.training.autoencoder import AETrainingResult, train_from_source
from ml.training.split import SplitPlan
from packages.autoencoder.artifacts import serialize_model
from packages.autoencoder.metadata import AEParameters, NormalDataPolicy
from packages.autoencoder.preprocessing import PREPROCESSING_VERSION
from packages.features import FEATURE_SET_VERSION
from packages.model_registry.domain import (
    AuditContext,
    JsonObject,
    ModelKey,
    ModelVersion,
    TrainingRun,
)
from packages.model_registry.service import ModelRegistry

logger = logging.getLogger(__name__)


async def train_registered(
    source: FeatureSource | WindowSource,
    registry: ModelRegistry,
    *,
    key: ModelKey,
    plan: SplitPlan,
    parameters: AEParameters,
    normal_policy: NormalDataPolicy,
    audit: AuditContext,
    labels: Mapping[UUID, int] | None = None,
    checkpoint_path: Path | None = None,
    feature_schema_version: str = FEATURE_SET_VERSION,
    network_id: UUID | None = None,
    provenance: JsonObject | None = None,
    scope_role: str | None = None,
) -> tuple[AETrainingResult, ModelVersion]:
    """Reserve before training, mark fitting failures, and seal/candidate without activation.

    ``scope_role`` registers a network's role model (Step 2.21-a).
    """
    if key.model_type != "autoencoder":
        raise ValueError("Autoencoder trainer requires model_type=autoencoder")
    await registry.register_training_run(
        TrainingRun(
            key=key,
            feature_schema_version=feature_schema_version,
            preprocessing_version=PREPROCESSING_VERSION,
            training_dataset={
                "source": "adis.feature_vectors",
                "split_plan": plan.model_dump(mode="json"),
                "normal_policy": normal_policy.model_dump(mode="json"),
                **(provenance or {}),
            },
            hyperparameters=parameters.model_dump(mode="json"),
            training_started_at=datetime.now(UTC),
            network_id=network_id,
            scope_role=scope_role,
        ),
        audit=audit,
    )
    try:
        result = await train_from_source(
            source,
            plan=plan,
            model_version=key.version,
            model_name=key.model_name,
            parameters=parameters,
            normal_policy=normal_policy,
            labels=labels,
            checkpoint_path=checkpoint_path,
            feature_schema_version=feature_schema_version,
        )
        data = await asyncio.to_thread(serialize_model, result.model)
    except Exception as error:
        try:
            await registry.mark_failed(
                key,
                audit=AuditContext(
                    actor=audit.actor, reason=f"AE training failed: {type(error).__name__}"
                ),
            )
        except Exception as mark_error:
            logger.error(
                "AE training failure could not be recorded",
                extra={
                    "action": "autoencoder_failure_record_unavailable",
                    "model_version": key.version,
                    "error_type": type(mark_error).__name__,
                },
            )
        raise
    # Upload/DB failures after fitting leave recoverable training state, like IF.
    await registry.register_model_version(
        key,
        data,
        metadata={"artifact_metadata": result.model.metadata.model_dump(mode="json")},
        metrics={
            "training": result.training.model_dump(mode="json"),
            "normal_validation": result.normal_validation.model_dump(mode="json"),
            "validation": result.validation.model_dump(mode="json"),
            "test": result.test.model_dump(mode="json"),
        },
        audit=audit,
    )
    return result, await registry.mark_candidate(key, audit=audit)
