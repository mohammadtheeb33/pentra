"""The ADIS-P7-001 holdout: fresh data, and row versus unit false positives."""

from datetime import timedelta

import numpy as np

from ml.datasets.benchmarks import lab
from ml.evaluation.detection.holdout import HOLDOUT_CONFIG, WARMUP, measure_at


def test_the_holdout_is_a_new_run_after_the_evaluated_period() -> None:
    source_end = lab.LAB_CONFIG.start + timedelta(minutes=lab.LAB_CONFIG.duration_minutes)
    assert HOLDOUT_CONFIG.start >= source_end
    assert HOLDOUT_CONFIG.seed != lab.LAB_CONFIG.seed
    assert HOLDOUT_CONFIG.run_id != lab.LAB_CONFIG.run_id
    assert (HOLDOUT_CONFIG.hosts, HOLDOUT_CONFIG.benign_interval_seconds) == (
        lab.LAB_CONFIG.hosts,
        lab.LAB_CONFIG.benign_interval_seconds,
    )
    assert timedelta(minutes=HOLDOUT_CONFIG.duration_minutes) > WARMUP


def test_a_unit_is_a_false_positive_once_however_many_of_its_rows_are() -> None:
    scores = np.asarray([0.9, 0.95, 0.1, 0.2, 0.97, np.nan])
    truth = np.asarray([0, 0, 0, 0, 1, 1], dtype=np.int8)
    units = np.asarray(["a/1", "a/1", "a/2", "b/1", "b/1", "b/2"])

    measured = measure_at(0.5, scores, truth, units, 0.95)

    assert (measured["false_positive_rows"], measured["benign_rows"]) == (2, 4)
    assert (measured["false_positive_units"], measured["benign_units"]) == (1, 3)
    assert measured["row_false_positive_rate"] == 0.5
    assert measured["unit_false_positive_rate"] == 1 / 3
    assert (measured["true_positive_rows"], measured["malicious_rows"]) == (1, 2)


def test_a_tier_without_a_threshold_flags_nothing() -> None:
    scores = np.asarray([1.0, 1.0])
    truth = np.asarray([0, 1], dtype=np.int8)
    measured = measure_at(None, scores, truth, np.asarray(["a/1", "a/1"]), 0.95)
    assert measured["false_positive_units"] == 0
    assert measured["row_recall"] == 0.0
