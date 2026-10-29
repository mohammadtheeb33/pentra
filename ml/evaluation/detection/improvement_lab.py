"""Validation-only fusion ablations, reused lab regression and a new synthetic holdout."""

import argparse
import hashlib
import itertools
import json
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, Protocol

import numpy as np
from numpy.typing import NDArray

from ml.datasets.benchmarks import lab as lab_data
from ml.datasets.benchmarks.common import sha256_file
from ml.datasets.lab_scenarios import LabScenarioConfig
from ml.evaluation.detection import lab as lab_eval
from ml.evaluation.detection.improvement import ROOT, metrics, select_threshold, write_once
from packages.autoencoder.artifacts import deserialize_model as load_ae
from packages.config import FusionSettings
from packages.detection.artifacts import deserialize_model as load_if
from packages.fusion.policy import FusionPolicy

SOURCE = Path("ml/experiments/phase7r")
NAMES = ("isolation_forest", "autoencoder", "statistical")
FRESH = LabScenarioConfig(
    run_id="improvement-independent-20261022",
    start=datetime(2026, 8, 10, tzinfo=UTC),
    duration_minutes=4320,
    hosts=6,
    benign_interval_seconds=120.0,
    attacks=24,
    attack_free_minutes=0,
    seed=20261023,
    profile="operations",
)


class Columns(Protocol):
    """Named score arrays, provided by a dictionary or a pickle-free NPZ file."""

    def __getitem__(self, key: str) -> NDArray[np.float64]:
        """Return a detector's score column."""
        ...


def combine(columns: Columns, weights: list[float]) -> NDArray[np.float64]:
    """Weighted mean with explicit expected statistical warm-up abstention."""
    matrix = np.stack([columns[n] for n in NAMES], axis=1)
    available = np.isfinite(matrix)
    denominator = available @ np.asarray(weights)
    if (denominator <= 0).any():
        raise ValueError("candidate has no positively weighted available component")
    return np.asarray(np.nan_to_num(matrix) @ np.asarray(weights) / denominator)


def legacy_policy() -> FusionPolicy:
    """Reconstruct the historical candidate explicitly, independent of current defaults."""
    return FusionPolicy.from_settings(
        FusionSettings.model_validate(
            {
                "fusion_algorithm": "weighted-mean-v2",
                "fusion_if_weight": 0.1,
                "fusion_ae_weight": 0.8,
                "fusion_stat_weight": 0.1,
            }
        )
    )


def validate(out: Path) -> None:
    """Use distinct host-hour groups for candidate selection and threshold calibration."""
    where = out / "adis_lab_v2"
    data = np.load(SOURCE / "cache/adis_lab_v2/validation_scores.npz", allow_pickle=False)
    units = data["units"]
    cal = np.asarray(
        [hashlib.sha256(str(u).encode()).digest()[0] % 2 == 0 for u in units], dtype=np.bool_
    )
    table: list[dict[str, Any]] = []
    for tenths in itertools.product(range(11), repeat=3):
        if sum(tenths) != 10 or tenths[0] + tenths[1] == 0:
            continue
        weights = [v / 10 for v in tenths]
        scores = combine(data, weights)
        point = select_threshold(scores[~cal], data["truth"][~cal])
        table.append({"weights": weights, "point": point})
    chosen = max(
        table,
        key=lambda r: (
            r["point"]["feasible"],
            r["point"]["f1"],
            -sum(abs(v - d) for v, d in zip(r["weights"], [0.1, 0.8, 0.1], strict=True)),
        ),
    )
    scores = combine(data, chosen["weights"])
    point = select_threshold(scores[cal], data["truth"][cal])
    write_once(
        where / "validation.json",
        {
            "selection": table,
            "chosen": chosen,
            "calibration": point,
            "selection_rows": int((~cal).sum()),
            "calibration_rows": int(cal.sum()),
            "calibration_metrics": metrics(
                scores[cal], data["truth"][cal], data["family"][cal], point["threshold"]
            ),
        },
    )
    artifacts = {
        name: sha256_file(SOURCE / "cache/adis_lab_v2" / name)
        for name in ("forest.adis", "autoencoder.adis")
    }
    write_once(
        where / "freeze.json",
        {
            "at": datetime.now(UTC).isoformat(),
            "weights": chosen["weights"],
            "threshold": point["threshold"],
            "calibration_feasible": point["feasible"],
            "artifacts": artifacts,
            "validation_cache_sha256": sha256_file(
                SOURCE / "cache/adis_lab_v2/validation_scores.npz"
            ),
            "fresh_config": FRESH.model_dump(mode="json"),
            "feature_set": "2.0",
            "history": "new run only; first 24h reported as warm-up and in all-rows metrics",
            "scope": "offline fusion challenger only; runtime defaults and safety gates unchanged",
        },
    )
    print(f"LAB frozen: weights={chosen['weights']}; CAL={point}", flush=True)  # noqa: T201


def evaluate(out: Path, *, resume: bool = False) -> None:
    """Freeze first, then read existing regression scores and generate new synthetic data."""
    where = out / "adis_lab_v2"
    frozen = json.loads((where / "freeze.json").read_text())
    if frozen["fresh_config"] != FRESH.model_dump(mode="json"):
        raise ValueError("fresh holdout configuration changed")
    for name, digest in frozen["artifacts"].items():
        if sha256_file(SOURCE / "cache/adis_lab_v2" / name) != digest:
            raise ValueError("lab source model changed")
    if (where / "test_fresh.json").exists():
        raise FileExistsError("fresh holdout already measured")
    write_once(
        where / ("read_resumed.json" if resume else "read_started.json"),
        {"at": datetime.now(UTC).isoformat(), "freeze_sha256": sha256_file(where / "freeze.json")},
    )
    original = json.loads((SOURCE / "detection/adis_lab_v2/freeze.json").read_text())
    old_threshold = original["detectors"]["fusion"]["thresholds"]["OP-B validation-max-F1"][
        "threshold"
    ]
    reused = np.load(SOURCE / "cache/adis_lab_v2/test_scores.npz", allow_pickle=False)
    before = combine(reused, [0.1, 0.8, 0.1])
    after = combine(reused, frozen["weights"])
    reused_report = {
        "independent": False,
        "data": "synthetic LAB-v2 previously used test scores",
        "before": metrics(before, reused["truth"], reused["family"], old_threshold),
        "after": metrics(after, reused["truth"], reused["family"], frozen["threshold"]),
    }
    if resume:
        if json.loads((where / "test_reused.json").read_text()) != reused_report:
            raise ValueError("resumed candidate differs from original regression")
    else:
        write_once(where / "test_reused.json", reused_report)
    print("LAB reused scores measured; generating fresh operations run", flush=True)  # noqa: T201
    forest = load_if(
        (SOURCE / "cache/adis_lab_v2/forest.adis").read_bytes(),
        expected_version="p7r-lab-if-v2",
    )
    ae = load_ae(
        (SOURCE / "cache/adis_lab_v2/autoencoder.adis").read_bytes(),
        expected_version="p7r-lab-ae-v2",
    )
    dataset = lab_data.build(FRESH, feature_set_version="2.0")
    scored = lab_eval.score_partition(
        dataset.vectors,
        forest,
        ae,
        lab_eval.HostHistory(dataset.vectors),
        policy=legacy_policy(),
        statistics=lab_eval.default_statistics(),
    )
    columns = {name: getattr(scored, name) for name in NAMES}
    before, after = combine(columns, [0.1, 0.8, 0.1]), combine(columns, frozen["weights"])
    y, family = lab_eval.truth(dataset, dataset.vectors)
    warmup = np.asarray(
        [v.window_end < FRESH.start + timedelta(days=1) for v in dataset.vectors], dtype=np.bool_
    )
    cache = where / "cache"
    cache.mkdir(exist_ok=True)
    np.savez_compressed(
        cache / "fresh_scores.npz",
        before=before,
        after=after,
        truth=y,
        family=family,
        warmup=warmup,
        **columns,
    )
    summaries = {}
    for label, mask in (
        ("all_rows", np.ones(len(y), dtype=np.bool_)),
        ("after_24h_history", ~warmup),
        ("warmup", warmup),
    ):
        summaries[label] = {
            "before": metrics(before[mask], y[mask], family[mask], old_threshold),
            "after": metrics(after[mask], y[mask], family[mask], frozen["threshold"]),
        }
    write_once(
        where / "test_fresh.json",
        {
            "independent_new_seed_and_time": True,
            "synthetic": True,
            "same_generator": True,
            "same_host_ids_plus_one_new_host": True,
            "real_network_generalization": False,
            "config": FRESH.model_dump(mode="json"),
            "events_sha256": lab_data.events_sha256(dataset.events),
            "vectors_sha256": lab_data.vectors_sha256(dataset.vectors),
            "metrics": summaries,
            "incidents_before": lab_eval.incidents(
                dataset, dataset.vectors, before, old_threshold, strict=False
            ),
            "incidents_after": lab_eval.incidents(
                dataset, dataset.vectors, after, frozen["threshold"], strict=False
            ),
            "actions_executed": 0,
            "scope": "detectors and fusion offline; live chain tested separately",
        },
    )


def main() -> None:
    """Keep development selection and final evaluation as separate commands."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("stage", choices=("validate", "test"))
    parser.add_argument("--out", type=Path, default=ROOT)
    parser.add_argument("--resume", action="store_true")
    args = parser.parse_args()
    if args.stage == "validate":
        validate(args.out)
    else:
        evaluate(args.out, resume=args.resume)


if __name__ == "__main__":
    main()
