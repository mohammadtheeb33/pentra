"""Executed anomaly-score statistics and optional labeled metrics, separate from training."""

import math
from collections.abc import Mapping, Sequence
from uuid import UUID

import numpy as np
from pydantic import BaseModel, ConfigDict
from sklearn.metrics import f1_score, precision_score, recall_score, roc_auc_score

from packages.detection.model import IsolationForestModel
from packages.detection.preprocessing import model_input, validate_any
from packages.features.window_record import AnyFeatureVector


class LabeledMetrics(BaseModel):
    """Binary anomaly=1 metrics; undefined denominators/AUC are explicitly null."""

    model_config = ConfigDict(frozen=True, extra="forbid")
    precision: float
    recall: float
    f1: float
    false_positive_rate: float | None
    roc_auc: float | None


class EvaluationReport(BaseModel):
    """Measured score distribution and decisions for one held-out partition."""

    model_config = ConfigDict(frozen=True, extra="forbid")
    count: int
    threshold: float
    score_min: float
    score_max: float
    score_mean: float
    score_std: float
    score_p50: float
    score_p95: float
    predicted_anomaly_ratio: float
    threshold_ratios: dict[str, float]
    labeled: LabeledMetrics | None
    labels_note: str


def evaluate(
    model: IsolationForestModel,
    records: Sequence[AnyFeatureVector],
    *,
    labels: Mapping[UUID, int] | None = None,
    thresholds: Sequence[float] = (0.25, 0.5, 0.75),
) -> EvaluationReport:
    """Measure a fixed model; never fit, tune, infer labels or change its threshold.

    Labels, if supplied, are a separate complete map from feature vector id to 0/1.
    Severity hints and model decisions are not ground truth. Undefined precision/recall
    use zero; FPR is null without negatives, ROC-AUC null without both classes.
    """
    checked = [validate_any(record) for record in records]
    if len({r.id for r in checked}) != len(checked):
        raise ValueError("duplicate evaluation ids")
    threshold = model.metadata.anomaly_threshold
    sweep = sorted({threshold, *thresholds})
    if any(not math.isfinite(t) or not 0 <= t <= 1 for t in sweep):
        raise ValueError("evaluation thresholds must be finite and in [0, 1]")
    scores = np.asarray(
        [s.anomaly_score for s in model.score_many([model_input(r) for r in checked])]
    )
    # Strict > matches sklearn's decision_function < 0 at the default (-offset_) threshold.
    predicted = scores > threshold
    labeled: LabeledMetrics | None = None
    if labels is not None:
        if set(labels) != {r.id for r in checked} or any(
            type(v) is not int or v not in (0, 1) for v in labels.values()
        ):
            raise ValueError("labels must exactly cover evaluation vector ids with integer 0/1")
        truth = np.asarray([labels[r.id] for r in checked])
        negatives = int(np.sum(truth == 0))
        labeled = LabeledMetrics(
            precision=float(precision_score(truth, predicted, zero_division=0)),
            recall=float(recall_score(truth, predicted, zero_division=0)),
            f1=float(f1_score(truth, predicted, zero_division=0)),
            false_positive_rate=float(np.sum(predicted & (truth == 0)) / negatives)
            if negatives
            else None,
            roc_auc=float(roc_auc_score(truth, scores)) if len(set(labels.values())) == 2 else None,
        )
    return EvaluationReport(
        count=len(checked),
        threshold=threshold,
        score_min=float(scores.min()),
        score_max=float(scores.max()),
        score_mean=float(scores.mean()),
        score_std=float(scores.std()),
        score_p50=float(np.quantile(scores, 0.5)),
        score_p95=float(np.quantile(scores, 0.95)),
        predicted_anomaly_ratio=float(predicted.mean()),
        threshold_ratios={str(t): float((scores > t).mean()) for t in sweep},
        labeled=labeled,
        labels_note="external labels supplied"
        if labels is not None
        else "no ground-truth labels available; supervised metrics not computed",
    )
