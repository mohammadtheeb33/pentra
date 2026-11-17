"""Offline training lifecycle integration; fitting remains in the Step 2.3 module."""

import asyncio
import logging
from datetime import UTC, datetime
from uuid import UUID

from ml.datasets.features import FeatureSource
from ml.datasets.windows import WindowSource
from ml.training.isolation_forest import TrainingResult, train_from_source
from ml.training.split import SplitPlan
from packages.detection.artifacts import serialize_model
from packages.detection.model import ForestParameters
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
    parameters: ForestParameters,
    audit: AuditContext,
    anomaly_threshold: float | None = None,
    feature_schema_version: str = FEATURE_SET_VERSION,
    network_id: UUID | None = None,
    provenance: JsonObject | None = None,
    scope_role: str | None = None,
) -> tuple[TrainingResult, ModelVersion]:
    """Register training before fitting; publish a candidate and never auto-activate.

    ``scope_role`` registers a network's role model (Step 2.21-a).

    Training errors are marked failed. Upload/DB/cancellation after fitting leave a
    recoverable training row: the artifact upload may have succeeded, so retrying or
    explicitly failing it is an operator decision rather than destructive cleanup.
    """
    if key.model_type != "isolation_forest":
        raise ValueError("this trainer supports only Isolation Forest")
    await registry.register_training_run(
        TrainingRun(
            key=key,
            feature_schema_version=feature_schema_version,
            preprocessing_version="iforest-1.0",
            training_dataset={
                "source": "adis.feature_vectors",
                "split_plan": plan.model_dump(mode="json"),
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
            parameters=parameters,
            anomaly_threshold=anomaly_threshold,
            feature_schema_version=feature_schema_version,
        )
    except Exception as error:
        try:
            await registry.mark_failed(
                key,
                audit=AuditContext(
                    actor=audit.actor, reason=f"training failed: {type(error).__name__}"
                ),
            )
        except Exception as mark_error:
            logger.error(
                "training failure could not be recorded",
                extra={
                    "action": "model_failure_record_unavailable",
                    "model_version": key.version,
                    "error_type": type(mark_error).__name__,
                },
            )
        raise
    data = await asyncio.to_thread(serialize_model, result.model)
    await registry.register_model_version(
        key,
        data,
        metadata={"artifact_metadata": result.model.metadata.model_dump(mode="json")},
        metrics={
            "validation": result.validation.model_dump(mode="json"),
            "test": result.test.model_dump(mode="json"),
        },
        audit=audit,
    )
    entry = await registry.mark_candidate(key, audit=audit)
    return result, entry
