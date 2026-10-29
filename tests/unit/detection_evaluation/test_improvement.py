"""Leakage boundaries, constrained calibration, imputation and immutable output."""

from pathlib import Path

import numpy as np
import pytest

from ml.datasets.benchmarks.common import TabularDataset
from ml.evaluation.detection.improvement import (
    development,
    development_split,
    fit_preprocessing,
    metrics,
    select_threshold,
    transform,
    write_once,
)
from ml.evaluation.detection.improvement_lab import combine


def table(x: list[list[float]], y: list[int]) -> TabularDataset:
    count = len(y)
    return TabularDataset(
        "nsl_kdd",
        ("development",),
        ("value", "Destination Port"),
        np.asarray(x),
        ("service",),
        np.full((count, 1), "http"),
        np.asarray(y, dtype=str),
        np.asarray(y, dtype=np.int8),
        np.asarray(y, dtype=str),
        np.zeros(count, dtype=np.int16),
        np.arange(count, dtype=np.int64),
    )


def test_duplicate_groups_and_conflicting_labels_stay_together() -> None:
    data = table([[float(i), 80.0] for i in range(1000)] * 2, [0] * 1000 + [1] * 1000)
    assignment = development_split(data)
    np.testing.assert_array_equal(assignment[:1000], assignment[1000:])
    assert set(assignment.tolist()) == {0, 1, 2}
    changed = table(data.numeric.tolist(), [1] * 2000)
    np.testing.assert_array_equal(assignment, development_split(changed))


def test_imputation_preserves_test_rows_without_fitting_on_them() -> None:
    fit = table([[2, 80], [4, 443]], [0, 1])
    prep = fit_preprocessing(fit, portable=True)
    assert prep["selected"] == ["value"]
    test = table([[np.inf, 9999], [np.nan, 0], [100000, 1]], [1, 0, 1])
    result = transform(test, prep)
    assert len(result) == 3
    assert np.isfinite(result).all()
    np.testing.assert_allclose(result[:2, 0], np.log1p(3))
    assert prep["medians"] == [3.0]
    np.testing.assert_array_equal(result[:, 1], [1, 1, 0])


def test_threshold_satisfies_joint_objective_when_possible() -> None:
    scores = np.asarray([0.0] * 100 + [0.8] * 100)
    truth = np.asarray([0] * 100 + [1] * 100, dtype=np.int8)
    point = select_threshold(scores, truth)
    assert point["feasible"]
    assert point["threshold"] == 0.8
    assert metrics(scores, truth, truth.astype(str), point["threshold"])["targets_met"]


def test_strict_fpr_boundary_and_ties_are_never_hidden() -> None:
    # Detecting the last positive requires flagging exactly 5% of negatives: forbidden.
    scores = np.asarray([0.9] * 5 + [0.0] * 95 + [0.8] * 95 + [0.9] * 5)
    truth = np.asarray([0] * 100 + [1] * 100, dtype=np.int8)
    point = select_threshold(scores, truth)
    assert not point["feasible"]
    assert point["threshold"] > scores.max()
    assert point["fpr"] == 0.0


def test_infeasible_recall_is_reported_instead_of_raising_false_success() -> None:
    scores = np.asarray([0.8] * 100 + [0.9] * 50 + [0.2] * 50)
    truth = np.asarray([0] * 100 + [1] * 100, dtype=np.int8)
    point = select_threshold(scores, truth)
    assert not point["feasible"]
    assert point["recall"] == 0.5
    assert point["fpr"] == 0


def test_reports_cannot_replace_prior_evidence(tmp_path: Path) -> None:
    path = tmp_path / "freeze.json"
    write_once(path, {"threshold": 0.5})
    with pytest.raises(FileExistsError):
        write_once(path, {"threshold": 0.1})
    assert "0.5" in path.read_text()


def test_development_loader_never_opens_final_test_files(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    seen = []

    def read_development(root: Path, index: int) -> TabularDataset:
        assert root == tmp_path
        seen.append(index)
        return table([[float(index), 80.0]], [0])

    monkeypatch.setattr("ml.evaluation.detection.improvement.cic_file", read_development)
    assert len(development("cicids2017", tmp_path)) == 3
    assert seen == [0, 1, 2]


def test_warmup_renormalizes_only_available_positive_weights() -> None:
    columns = {
        "isolation_forest": np.asarray([0.2, 0.2]),
        "autoencoder": np.asarray([0.8, 0.8]),
        "statistical": np.asarray([np.nan, 0.0]),
    }
    np.testing.assert_allclose(combine(columns, [0.1, 0.8, 0.1]), [0.66 / 0.9, 0.66])
    np.testing.assert_allclose(combine(columns, [0.1, 0.9, 0.0]), [0.74, 0.74])
