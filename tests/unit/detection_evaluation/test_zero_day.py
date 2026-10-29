"""Zero-day protocol: benign-only calibration, held-out isolation, frozen stacking rule."""

from typing import NoReturn

import numpy as np

from ml.evaluation.detection.supervised import SCHEMAS, Source
from ml.evaluation.detection.zero_day import (
    CORRECTED_SOURCE,
    Evidence,
    Part,
    Signature,
    _correct,
    calibration_half,
    stacked,
    summarize,
    threshold,
)


def _unused_loader() -> NoReturn:
    raise AssertionError("never loaded")


def part(numeric: np.ndarray, categorical: np.ndarray, category: list[str]) -> Part:
    labels = np.asarray(category, dtype=np.str_)
    return Part(numeric.astype(np.float32), categorical.astype(np.str_), labels, labels)


def nsl_rows(
    count: int, rng: np.random.Generator, flag: str = "SF"
) -> tuple[np.ndarray, np.ndarray]:
    numeric_names, _ = SCHEMAS["nsl_kdd"]
    numeric = rng.integers(0, 3, size=(count, len(numeric_names))).astype(np.float32)
    categorical = np.tile(np.asarray([["tcp", "http", flag]]), (count, 1))
    return numeric, categorical


def test_evidence_is_monotone_and_bounded_by_the_reference_size() -> None:
    mapper = Evidence(np.arange(1000, dtype=np.float64))
    values = mapper(np.asarray([-5.0, 10.0, 500.0, 999.0, 1e9]))
    assert np.all(np.diff(values) >= 0)
    assert abs(values[0]) < 1e-3  # below every benign value: no evidence
    assert values[-1] <= np.log10(1001) + 1e-9


def test_threshold_respects_the_false_positive_budget() -> None:
    benign = np.random.default_rng(1).normal(size=100_000)
    for budget in (0.01, 0.02, 0.04):
        assert np.mean(benign > threshold(benign, budget)) <= budget


def test_signature_scores_unseen_combinations_above_benign() -> None:
    rng = np.random.default_rng(2)
    numeric, categorical = nsl_rows(5000, rng)
    benign = part(numeric, categorical, ["normal"] * 5000)
    signature = Signature("nsl_kdd", benign)
    probe_numeric, probe_categorical = nsl_rows(200, rng, flag="REJ")
    unseen = signature.score(part(probe_numeric, probe_categorical, ["probe"] * 200))
    seen = signature.score(benign)
    assert np.min(unseen) > np.quantile(seen, 0.99)


def test_correction_relabels_only_the_documented_scan_shape() -> None:
    names = list(SCHEMAS["cicids2017"][0])
    numeric = np.zeros((3, len(names)), dtype=np.float32)
    window_fwd, window_bwd = (
        names.index("Init_Win_bytes_forward"),
        names.index("Init_Win_bytes_backward"),
    )
    fwd, bwd = names.index("Total Fwd Packets"), names.index("Total Backward Packets")
    numeric[:, window_fwd], numeric[:, bwd], numeric[:, fwd] = 1024, 1, 1
    numeric[2, window_fwd] = 8192
    numeric[:, window_bwd] = 0
    category = np.asarray(["benign", "dos", "benign"], dtype=np.str_)
    target = Source("cicids2017", CORRECTED_SOURCE, _unused_loader)
    other = Source("cicids2017", "Monday-WorkingHours.pcap_ISCX.csv", _unused_loader)
    assert _correct(target, numeric, category).tolist() == ["portscan", "dos", "benign"]
    assert _correct(other, numeric, category).tolist() == category.tolist()


def test_stacked_rule_never_reads_the_held_out_category() -> None:
    rng = np.random.default_rng(3)
    n = 4000
    category = np.asarray(["benign"] * n + ["seen"] * 400 + ["held"] * 400, dtype=np.str_)
    val = Part(
        np.zeros((len(category), 1), np.float32),
        np.zeros((len(category), 0), np.str_),
        category,
        category,
    )
    base = {"a": rng.random(len(category)), "b": rng.random(len(category))}
    base["a"][category == "seen"] += 5
    flipped = {k: v.copy() for k, v in base.items()}
    flipped["b"][category == "held"] = 100.0  # only held-out VAL rows change
    test = {"a": rng.random(50), "b": rng.random(50)}
    no_supervised_val, no_supervised_test = np.zeros(len(category)), np.zeros(50)
    before = stacked(base, test, no_supervised_val, no_supervised_test, val, ["seen"])[1]
    after = stacked(flipped, test, no_supervised_val, no_supervised_test, val, ["seen"])[1]
    assert np.allclose(before, after)


def test_stacked_rule_is_monotone_in_every_evidence() -> None:
    rng = np.random.default_rng(4)
    category = np.asarray(["benign"] * 4000 + ["seen"] * 400, dtype=np.str_)
    val = Part(
        np.zeros((len(category), 1), np.float32),
        np.zeros((len(category), 0), np.str_),
        category,
        category,
    )
    ev = {"a": rng.random(len(category)), "b": rng.random(len(category))}
    ev["a"][category == "seen"] += 3
    low = {"a": np.full(20, 0.1), "b": np.full(20, 0.1)}
    high = {"a": np.full(20, 2.0), "b": np.full(20, 2.0)}
    zeros_val = np.zeros(len(category))
    score_low = stacked(ev, low, zeros_val, np.zeros(20), val, ["seen"])[1]
    score_high = stacked(ev, high, zeros_val, np.zeros(20), val, ["seen"])[1]
    assert np.all(score_high >= score_low)


def test_calibration_half_is_deterministic_and_roughly_half() -> None:
    category = np.asarray(["benign"] * 10_000, dtype=np.str_)
    val = Part(
        np.zeros((10_000, 1), np.float32), np.zeros((10_000, 0), np.str_), category, category
    )
    first, second = calibration_half(val), calibration_half(val)
    assert np.array_equal(first, second)
    assert 0.45 < first.mean() < 0.55


def test_summarize_weights_rows_and_categories() -> None:
    per = {"a": {"rows": 90, "detected": 90}, "b": {"rows": 10, "detected": 0}}
    out = summarize(per, 0.0, 1000)
    assert out["recall_row_weighted"] == 0.9
    assert out["recall_macro"] == 0.5
