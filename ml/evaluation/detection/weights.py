"""Are the specification's fusion weights justified? (Step 2.16-f, gap G9).

pentra.pdf fixes ``S = 0.4 IF + 0.4 AE + 0.2 Stat``. On the saved **validation** scores of
the Phase 7 evaluations (never a locked test), split by vector id into SELECT-A and
SELECT-B:

1. on A, every weight vector of a 0.1 grid on the simplex is scored by the recall at the
   medium vector budget (FPR at most 1%), and the best one is chosen;
2. on B, the chosen weights and the specification's are compared: recall at FPR ≤ 1% for
   each, and a bootstrap 95% interval of the difference (B rows resampled within class).

A dataset without the statistical detector compares IF/AE shares only (the specification
then reduces to equal weights). The default stays the specification's weights; a change is
an operator setting (``FUSION_*_WEIGHT``), justified only when the interval excludes 0.

``python -m ml.evaluation.detection.weights`` writes ``ml/experiments/weights_20261114``.
"""

import hashlib
import json
import sys
from collections.abc import Sequence
from itertools import product
from pathlib import Path
from typing import Any, Final

import numpy as np
from numpy.typing import NDArray

CACHE: Final = Path("ml/experiments/phase7/cache")
OUT: Final = Path("ml/experiments/weights_20261114")
DATASETS: Final = ("adis_lab_v1", "nsl_kdd", "cicids2017")
SPEC: Final = {"isolation_forest": 0.4, "autoencoder": 0.4, "statistical": 0.2}
FPR_BUDGET: Final = 0.01
RESAMPLES: Final = 1_000


def recall_at_fpr(scores: NDArray[np.float64], truth: NDArray[np.int8], budget: float) -> float:
    """Recall at the strictest threshold whose false-positive rate is at most ``budget``."""
    benign = np.sort(scores[truth == 0])[::-1]
    allowed = int(np.floor(budget * len(benign)))
    threshold = benign[allowed] if allowed < len(benign) else -np.inf
    attacks = scores[truth == 1]
    return float((attacks > threshold).mean()) if len(attacks) else 0.0


def _fused(
    columns: dict[str, NDArray[np.float64]], weights: dict[str, float]
) -> NDArray[np.float64]:
    total = sum(weights[name] for name in columns)
    return sum(columns[name] * (weights[name] / total) for name in columns)  # type: ignore[return-value]


def _grid(names: Sequence[str]) -> list[dict[str, float]]:
    steps = [step / 10 for step in range(11)]
    return [
        dict(zip(names, values, strict=True))
        for values in product(steps, repeat=len(names))
        if abs(sum(values) - 1) < 1e-9 and all(value > 0 for value in values)
    ]


def _half(vector_ids: NDArray[Any]) -> NDArray[np.bool_]:
    return np.asarray(
        [
            int(hashlib.sha256(str(value).encode()).hexdigest()[:8], 16) % 2 == 0
            for value in vector_ids
        ],
        dtype=np.bool_,
    )


def evaluate(dataset: str) -> dict[str, Any]:
    """The comparison for one dataset (see the module documentation)."""
    with np.load(CACHE / dataset / "validation_scores.npz", allow_pickle=False) as data:
        truth = data["truth"].astype(np.int8)
        names = [name for name in SPEC if name in data.files]
        columns = {name: data[name].astype(np.float64) for name in names}
        ids = data["vector_ids"] if "vector_ids" in data.files else data["row_ids"]
    side = _half(ids)
    a = {name: values[side] for name, values in columns.items()}
    b = {name: values[~side] for name, values in columns.items()}
    truth_a, truth_b = truth[side], truth[~side]
    spec = {name: SPEC[name] for name in names}
    scored = [
        (recall_at_fpr(_fused(a, weights), truth_a, FPR_BUDGET), weights)
        for weights in _grid(names)
    ]
    best_recall_a, best = max(scored, key=lambda item: item[0])
    spec_b = recall_at_fpr(_fused(b, spec), truth_b, FPR_BUDGET)
    best_b = recall_at_fpr(_fused(b, best), truth_b, FPR_BUDGET)
    rng = np.random.default_rng(20261114)
    benign, attack = np.flatnonzero(truth_b == 0), np.flatnonzero(truth_b == 1)
    differences = []
    fused_spec, fused_best = _fused(b, spec), _fused(b, best)
    for _ in range(RESAMPLES):
        rows = np.concatenate([rng.choice(benign, len(benign)), rng.choice(attack, len(attack))])
        differences.append(
            recall_at_fpr(fused_best[rows], truth_b[rows], FPR_BUDGET)
            - recall_at_fpr(fused_spec[rows], truth_b[rows], FPR_BUDGET)
        )
    low, high = (float(value) for value in np.quantile(differences, [0.025, 0.975]))
    return {
        "dataset": dataset,
        "detectors": names,
        "select_a_rows": int(side.sum()),
        "select_b_rows": int((~side).sum()),
        "fpr_budget": FPR_BUDGET,
        "specification": {"weights": spec, "recall_b": spec_b},
        "chosen_on_a": {"weights": best, "recall_a": best_recall_a, "recall_b": best_b},
        "difference_b": {"point": best_b - spec_b, "interval": [low, high]},
        "justified_change": low > 0,
    }


def main(argv: Sequence[str] | None = None) -> int:
    """Evaluate every dataset with saved validation scores."""
    OUT.mkdir(parents=True, exist_ok=True)
    summary = {}
    for dataset in DATASETS:
        if not (CACHE / dataset / "validation_scores.npz").exists():
            continue
        report = evaluate(dataset)
        summary[dataset] = report
        (OUT / f"{dataset}.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
        sys.stdout.write(
            json.dumps(
                {
                    key: report[key]
                    for key in (
                        "dataset",
                        "specification",
                        "chosen_on_a",
                        "difference_b",
                        "justified_change",
                    )
                }
            )
            + "\n"
        )
    (OUT / "summary.json").write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main())
