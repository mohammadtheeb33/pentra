"""Remediation runner pieces: the weight search, K-Means scores and the external parser."""

from pathlib import Path

import numpy as np
import pytest

from ml.datasets.benchmarks import cicids2017, cse_cic_ids2018
from ml.datasets.benchmarks.common import DatasetError
from ml.evaluation.detection.remediation import (
    DEFAULT_WEIGHTS,
    NativeKMeans,
    combine,
    policy_of,
    select_weights,
    weight_grid,
)
from packages.fusion.policy import FusionPolicy


def test_the_grid_holds_every_weighting_in_tenths_summing_to_one() -> None:
    grid = weight_grid(("a", "b", "c"))
    assert len(grid) == 36  # compositions of 10 into 3 positive parts
    assert all(abs(sum(w.values()) - 1) < 1e-9 for w in grid)
    assert all(min(w.values()) >= 0.1 for w in grid)
    assert {"a": 0.4, "b": 0.4, "c": 0.2} in grid


def test_the_selection_maximizes_pr_auc_and_breaks_ties_toward_the_default() -> None:
    rng = np.random.default_rng(1)
    truth = np.asarray([0] * 300 + [1] * 30, dtype=np.int8)
    good = np.where(truth == 1, rng.uniform(0.6, 1.0, len(truth)), rng.uniform(0, 0.7, len(truth)))
    noise = rng.uniform(0, 1, len(truth))
    columns = {"a": good, "b": noise, "c": noise}
    weights, value, table = select_weights(
        ("a", "b", "c"), truth, lambda w: combine(columns, w), {"a": 0.4, "b": 0.4, "c": 0.2}
    )
    assert weights["a"] == max(w["weights"]["a"] for w in table)  # the informative detector
    assert value == max(row["pr_auc"] for row in table)
    flat = {"a": noise, "b": noise, "c": noise}  # every weighting ties: the default wins
    chosen, _, _ = select_weights(
        ("a", "b", "c"), truth, lambda w: combine(flat, w), {"a": 0.4, "b": 0.4, "c": 0.2}
    )
    assert chosen == {"a": 0.4, "b": 0.4, "c": 0.2}


def test_a_policy_carries_its_weights_into_its_version() -> None:
    default = policy_of(DEFAULT_WEIGHTS)
    other = policy_of({"isolation_forest": 0.2, "autoencoder": 0.7, "statistical": 0.1})
    assert isinstance(default, FusionPolicy)
    assert default.version != other.version
    assert other.weights["autoencoder"] == pytest.approx(0.7)


def test_kmeans_scores_are_bounded_and_half_at_the_fit_99th_percentile() -> None:
    rng = np.random.default_rng(3)
    fit = rng.normal(size=(2_000, 4)).astype(np.float32)
    model = NativeKMeans.fit(fit, 8)
    scores = model.scores(fit)
    assert np.all((scores >= 0) & (scores < 1))
    assert np.quantile(scores, 0.99) == pytest.approx(0.5, abs=0.01)
    far = np.full((1, 4), 50.0, dtype=np.float32)
    assert model.scores(far)[0] > 0.9
    again = NativeKMeans.from_bytes(model.to_bytes())
    assert np.array_equal(again.scores(fit), scores)


def _row(label: str, value: str = "1") -> str:
    values = [value] * len(cse_cic_ids2018.HEADER)
    values[cse_cic_ids2018.HEADER.index("Protocol")] = "6"
    values[cse_cic_ids2018.HEADER.index("Timestamp")] = "14/02/2018 08:31:01"
    values[-1] = label
    return ",".join(values)


def test_the_external_parser_maps_columns_and_drops_what_it_must(tmp_path: Path) -> None:
    header = ",".join(cse_cic_ids2018.HEADER)
    path = tmp_path / "day.csv"
    path.write_text(
        "\n".join(
            [
                header,
                _row("Benign"),
                header,
                _row("FTP-BruteForce", "2"),
                _row("Benign", "Infinity"),
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    parsed = cse_cic_ids2018.parse_file(path, source_index=0)
    data = parsed.dataset
    assert data.feature_names == cicids2017.FEATURES
    assert (parsed.repeated_headers, parsed.excluded_nonfinite) == (1, 1)
    assert parsed.excluded_by_label == {"Benign": 1}
    assert data.binary.tolist() == [0, 1]
    assert data.family.tolist() == ["Benign", "FTP-BruteForce"]
    assert data.numeric[1].tolist() == [2.0] * len(cicids2017.FEATURES)
    assert data.row.tolist() == [1, 2]

    retained = cse_cic_ids2018.parse_file(path, source_index=0, keep_nonfinite=True)
    assert retained.repeated_headers == 1
    assert retained.excluded_nonfinite == 0
    assert retained.excluded_by_label == {}
    assert retained.dataset.binary.tolist() == [0, 1, 0]
    assert np.isinf(retained.dataset.numeric[-1]).all()


def test_the_external_parser_refuses_another_header(tmp_path: Path) -> None:
    path = tmp_path / "day.csv"
    path.write_text("Dst Port,Label\n80,Benign\n", encoding="utf-8")
    with pytest.raises(DatasetError):
        cse_cic_ids2018.parse_file(path, source_index=0)
