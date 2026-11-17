"""Measured reconstruction distributions and optional externally labeled AE evaluation."""

from collections.abc import Mapping, Sequence
from uuid import UUID

import numpy as np
from pydantic import BaseModel, ConfigDict
from sklearn.metrics import f1_score, precision_score, recall_score, roc_auc_score

from ml.evaluation.isolation_forest import LabeledMetrics
from packages.autoencoder.metadata import Nonnegative
from packages.autoencoder.model import AutoencoderModel
from packages.detection.preprocessing import model_input, validate_any
from packages.features.window_record import AnyFeatureVector


class ErrorDistribution(BaseModel):
    """Finite measured raw MSE distribution, without per-event arrays."""

    model_config = ConfigDict(frozen=True, extra="forbid")
    minimum: Nonnegative
    maximum: Nonnegative
    mean: Nonnegative
    stddev: Nonnegative
    p50: Nonnegative
    p95: Nonnegative
    p99: Nonnegative

    @classmethod
    def from_errors(cls, values: Sequence[float]) -> "ErrorDistribution":
        """Summarize actual errors; invalid or empty measurements fail explicitly."""
        errors = np.asarray(values, dtype=np.float64)
        if not len(errors) or not np.isfinite(errors).all() or (errors < 0).any():
            raise ValueError("error distribution requires finite nonnegative measurements")
        return cls(
            minimum=float(errors.min()),
            maximum=float(errors.max()),
            mean=float(errors.mean()),
            stddev=float(errors.std()),
            p50=float(np.quantile(errors, 0.5)),
            p95=float(np.quantile(errors, 0.95)),
            p99=float(np.quantile(errors, 0.99)),
        )


class AEEvaluation(BaseModel):
    """Fixed-checkpoint evaluation; this function never fits, calibrates or tunes a model."""

    model_config = ConfigDict(frozen=True, extra="forbid")
    count: int
    reconstruction: ErrorDistribution
    reconstruction_threshold: Nonnegative
    score_mean: Nonnegative
    predicted_anomaly_ratio: Nonnegative
    labeled: LabeledMetrics | None
    labels_note: str


def evaluate(
    model: AutoencoderModel,
    records: Sequence[AnyFeatureVector],
    *,
    labels: Mapping[UUID, int] | None = None,
) -> AEEvaluation:
    """Measure one nonempty partition; labels must be complete ground truth for that partition."""
    checked = [validate_any(row) for row in records]
    if not checked or len({row.id for row in checked}) != len(checked):
        raise ValueError("evaluation requires nonempty unique feature vectors")
    results = model.score_many([model_input(row) for row in checked])
    raw = [result.reconstruction_error for result in results]
    scores = np.asarray([result.anomaly_score for result in results], dtype=np.float64)
    predicted = np.asarray(raw) > model.metadata.calibration.threshold
    measured = None
    if labels is not None:
        if set(labels) != {row.id for row in checked} or any(
            type(value) is not int or value not in (0, 1) for value in labels.values()
        ):
            raise ValueError("evaluation labels must exactly cover vector IDs with integer 0/1")
        truth = np.asarray([labels[row.id] for row in checked])
        negatives = int((truth == 0).sum())
        measured = LabeledMetrics(
            precision=float(precision_score(truth, predicted, zero_division=0)),
            recall=float(recall_score(truth, predicted, zero_division=0)),
            f1=float(f1_score(truth, predicted, zero_division=0)),
            false_positive_rate=float((predicted & (truth == 0)).sum() / negatives)
            if negatives
            else None,
            # Raw errors retain ordering when extreme bounded scores round to 1.0.
            roc_auc=float(roc_auc_score(truth, raw)) if len(set(labels.values())) == 2 else None,
        )
    return AEEvaluation(
        count=len(checked),
        reconstruction=ErrorDistribution.from_errors(raw),
        reconstruction_threshold=model.metadata.calibration.threshold,
        score_mean=float(scores.mean()),
        predicted_anomaly_ratio=float(predicted.mean()),
        labeled=measured,
        labels_note="external ground-truth labels supplied"
        if labels is not None
        else "no ground-truth labels; reviewed-normal assumptions are not evaluation labels",
    )
