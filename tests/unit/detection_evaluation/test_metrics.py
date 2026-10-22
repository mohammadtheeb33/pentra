"""Evaluation measures equal their reference definitions; abstentions never count as negatives."""

import numpy as np
import pytest
from sklearn.metrics import average_precision_score, f1_score, roc_auc_score

from ml.evaluation.detection.metrics import (
    bootstrap_weights,
    detector_report,
    max_f1_threshold,
    point_metrics,
    pr_auc,
    ranked,
    roc_auc,
    wilson,
)


def sample(seed: int, n: int = 500) -> tuple[np.ndarray, np.ndarray]:
    rng = np.random.default_rng(seed)
    truth = (rng.random(n) < 0.2).astype(np.int8)
    scores = np.round(rng.random(n) * 0.5 + truth * rng.random(n) * 0.5, 2)  # many ties
    return scores, truth


@pytest.mark.parametrize("seed", [1, 2, 3])
def test_weighted_aucs_equal_scikit_learn(seed: int) -> None:
    scores, truth = sample(seed)
    r = ranked(scores, truth)
    assert roc_auc(r) == pytest.approx(roc_auc_score(truth, scores), abs=1e-12)
    assert pr_auc(r) == pytest.approx(average_precision_score(truth, scores), abs=1e-12)
    weights = np.random.default_rng(seed + 10).integers(0, 3, len(scores)).astype(float)
    assert roc_auc(r, weights) == pytest.approx(
        roc_auc_score(truth, scores, sample_weight=weights), abs=1e-12
    )
    assert pr_auc(r, weights) == pytest.approx(
        average_precision_score(truth, scores, sample_weight=weights), abs=1e-12
    )


def test_aucs_are_undefined_without_both_classes() -> None:
    r = ranked(np.asarray([0.1, 0.2]), np.asarray([0, 0], dtype=np.int8))
    assert roc_auc(r) is None
    assert pr_auc(r) is None


@pytest.mark.parametrize("seed", [4, 5])
def test_max_f1_threshold_maximizes_f1_and_prefers_the_higher_tie(seed: int) -> None:
    scores, truth = sample(seed)
    chosen = max_f1_threshold(scores, truth)
    assert chosen is not None
    best = max(f1_score(truth, scores >= t) for t in np.unique(scores))
    assert f1_score(truth, scores >= chosen) == pytest.approx(best)
    ties = [float(t) for t in np.unique(scores) if abs(f1_score(truth, scores >= t) - best) < 1e-12]
    assert chosen == max(ties)
    assert max_f1_threshold(scores, np.zeros(len(scores), dtype=np.int8)) is None


def test_wilson_interval_matches_the_formula() -> None:
    interval = wilson(8, 10)
    assert interval is not None
    assert interval.low == pytest.approx(0.4902, abs=1e-4)
    assert interval.high == pytest.approx(0.9433, abs=1e-4)
    assert wilson(0, 0) is None


def test_point_metrics_count_strict_and_inclusive_thresholds() -> None:
    scores = np.asarray([0.1, 0.5, 0.5, 0.9])
    truth = np.asarray([0, 0, 1, 1], dtype=np.int8)
    family = np.asarray(["benign", "benign", "dos", "probe"])
    inclusive = point_metrics("p", 0.5, scores, truth, family)
    strict = point_metrics("p", 0.5, scores, truth, family, strict=True)
    assert inclusive.confusion.model_dump() == {"tp": 2, "fp": 1, "tn": 1, "fn": 0}
    assert strict.confusion.model_dump() == {"tp": 1, "fp": 0, "tn": 2, "fn": 1}
    assert strict.family_recall == {"dos": 0.0, "probe": 1.0}
    assert point_metrics("none", None, scores, truth, family).confusion.tp == 0


def test_abstentions_are_excluded_and_reported_conservatively() -> None:
    scores = np.asarray([np.nan, np.nan, 0.9, 0.1, 0.8])
    truth = np.asarray([1, 0, 1, 0, 1], dtype=np.int8)
    family = np.asarray(["x", "benign", "x", "benign", "x"])
    report = detector_report("stat", scores, truth, family, {"t": (0.5, False)})
    assert (report.scored, report.abstained_malicious, report.abstained_benign) == (3, 1, 1)
    point = report.points[0]
    assert point.confusion.model_dump() == {"tp": 2, "fp": 0, "tn": 1, "fn": 0}
    assert point.recall == 1.0
    assert report.conservative_recall == {"t": pytest.approx(2 / 3)}


def test_bootstrap_is_seeded_and_resamples_whole_blocks() -> None:
    truth = np.asarray([0, 1, 0, 1, 0, 1], dtype=np.int8)
    blocks = np.asarray([0, 0, 1, 1, 2, 2], dtype=np.int64)
    first = list(bootstrap_weights(truth, blocks, 5, seed=9))
    again = list(bootstrap_weights(truth, blocks, 5, 9))
    assert all(np.array_equal(a, b) for a, b in zip(first, again, strict=True))
    for weights in first:
        assert weights[0] == weights[1]
        assert weights[2] == weights[3]
        assert weights[4] == weights[5]
        assert weights.sum() == 6
    for weights in bootstrap_weights(truth, None, 5, seed=9):
        assert weights[truth == 1].sum() == 3
        assert weights[truth == 0].sum() == 3


def test_intervals_bracket_the_point_estimate() -> None:
    scores, truth = sample(7, 2000)
    family = np.where(truth == 1, "attack", "benign")
    report = detector_report("d", scores, truth, family, {"t": (0.5, False)}, intervals=True)
    assert report.roc_auc_ci is not None
    assert report.roc_auc is not None
    assert report.roc_auc_ci.low <= report.roc_auc <= report.roc_auc_ci.high
    point = report.points[0]
    assert point.f1_ci is not None
    assert point.recall_ci is not None
    assert point.f1_ci.low <= point.f1 <= point.f1_ci.high


def test_bootstrap_streams_one_resample_at_a_time() -> None:
    # Regression (found before any locked-test read): a list of 200 weight vectors of a
    # 1.16 M-row test partition needed about 1.9 GB.
    weights = bootstrap_weights(np.zeros(10, dtype=np.int8), None, 3, seed=1)
    assert iter(weights) is weights
    assert len(list(weights)) == 3
