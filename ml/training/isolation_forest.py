"""Reproducible Isolation Forest training on persisted canonical feature vectors."""

import hashlib
import json
import logging
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import UTC, datetime

from sklearn.ensemble import IsolationForest

from ml.datasets.features import FeatureSource
from ml.datasets.windows import WindowSource
from ml.evaluation.isolation_forest import EvaluationReport, evaluate
from ml.training.split import SplitPlan, calendar_coverage, split_vectors
from packages.detection.artifacts import runtime_versions, validate_model_version
from packages.detection.model import (
    ForestParameters,
    IsolationForestModel,
    ModelMetadata,
    TrainingProvenance,
)
from packages.detection.normalization import ScoreNormalization
from packages.detection.preprocessing import (
    FeaturePreprocessor,
    PreprocessingMetadata,
    model_input,
)
from packages.features import FEATURE_SET_VERSION
from packages.features.window_record import AnyFeatureVector


def feature_set_of(records: Sequence[AnyFeatureVector]) -> str:
    """The one feature set of ``records`` (1.0 when empty).

    Raises:
        ValueError: The records mix feature sets.
    """
    versions = {record.feature_schema_version for record in records}
    if len(versions) > 1:
        raise ValueError("training records must share one feature set")
    return versions.pop() if versions else FEATURE_SET_VERSION


logger = logging.getLogger(__name__)


@dataclass(frozen=True, slots=True)
class TrainingResult:
    """A fitted model with separately measured validation and test reports."""

    model: IsolationForestModel
    validation: EvaluationReport
    test: EvaluationReport


def train(
    records: Sequence[AnyFeatureVector],
    *,
    plan: SplitPlan,
    model_version: str,
    parameters: ForestParameters | None = None,
    anomaly_threshold: float | None = None,
    calibration_quantile: float | None = 0.99,
) -> TrainingResult:
    """Fit only the training partition; evaluate a fixed model on later partitions.

    No labels are accepted here. Parameters and threshold are chosen before looking at
    test results. Repeated experimentation on test results invalidates a held-out test.
    ``calibration_quantile`` fits the ``validation-quantile-v1`` score mapping on the
    validation partition (``None``: the uncalibrated ``negative-score-samples-v1``).
    """
    validate_model_version(model_version)
    parameters = parameters or ForestParameters()
    splits = split_vectors(records, plan)
    coverage = calendar_coverage(splits.training)
    preprocessing = PreprocessingMetadata.for_version(feature_set_of(splits.training))
    matrix = FeaturePreprocessor(preprocessing).transform([model_input(r) for r in splits.training])
    if isinstance(parameters.max_samples, int) and parameters.max_samples > len(matrix):
        raise ValueError("max_samples exceeds the training set")
    if isinstance(parameters.max_samples, float) and int(parameters.max_samples * len(matrix)) < 2:
        raise ValueError("max_samples must select at least two training vectors")
    if isinstance(parameters.max_features, int) and parameters.max_features > matrix.shape[1]:
        raise ValueError("max_features exceeds the preprocessed feature count")
    estimator = IsolationForest(**parameters.model_dump())
    estimator.fit(matrix)
    normalization = (
        ScoreNormalization.calibrated(
            estimator.score_samples(
                FeaturePreprocessor(preprocessing).transform(
                    [model_input(r) for r in splits.validation]
                )
            ).tolist(),
            quantile=calibration_quantile,
        )
        if calibration_quantile is not None
        else ScoreNormalization()
    )
    fingerprint = hashlib.sha256()
    for row in splits.training:
        fingerprint.update(
            json.dumps(
                row.model_dump(mode="json"), sort_keys=True, separators=(",", ":"), allow_nan=False
            ).encode()
        )
        fingerprint.update(b"\n")
    metadata = ModelMetadata(
        model_version=model_version,
        trained_at=datetime.now(UTC),
        preprocessing=preprocessing,
        normalization=normalization,
        parameters=parameters,
        # Calibrated: 0.5 is the validation quantile by construction (like the Autoencoder).
        anomaly_threshold=anomaly_threshold
        if anomaly_threshold is not None
        else 0.5
        if normalization.reference is not None
        else normalization.normalize(float(estimator.offset_)),
        provenance=TrainingProvenance(
            **plan.model_dump(),
            training_weekdays=coverage.weekdays,
            training_hours=coverage.hours,
            training_count=len(splits.training),
            validation_count=len(splits.validation),
            test_count=len(splits.test),
            purged_count=splits.purged_count,
            training_sha256=fingerprint.hexdigest(),
        ),
        **runtime_versions(),
    )
    model = IsolationForestModel(estimator, metadata)
    result = TrainingResult(model, evaluate(model, splits.validation), evaluate(model, splits.test))
    logger.info(
        "isolation forest trained",
        extra={
            "action": "isolation_forest_trained",
            "model_name": metadata.model_name,
            "model_version": model_version,
            "training_count": len(splits.training),
            "validation_count": len(splits.validation),
            "test_count": len(splits.test),
            "purged_count": splits.purged_count,
        },
    )
    return result


async def train_from_source(
    source: FeatureSource | WindowSource,
    *,
    plan: SplitPlan,
    model_version: str,
    parameters: ForestParameters | None = None,
    anomaly_threshold: float | None = None,
    feature_schema_version: str = FEATURE_SET_VERSION,
) -> TrainingResult:
    """Read the repository abstraction, then move CPU-bound training off the event loop."""
    import asyncio

    records = await source.load(
        since=plan.since, until=plan.test_until, feature_schema_version=feature_schema_version
    )
    return await asyncio.to_thread(
        train,
        records,
        plan=plan,
        model_version=model_version,
        parameters=parameters,
        anomaly_threshold=anomaly_threshold,
    )
