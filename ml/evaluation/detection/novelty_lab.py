"""Offline check that fusion ``weighted-mean-v5`` novelty flags attack-shaped vectors.

The data-level counterpart of the isolated lab: instead of running attacks against hosts,
it takes the benign feature vectors ADIS already holds (from the lab or any clean period),
learns a :class:`~packages.fusion.novelty.NoveltyBaseline`, and measures how its novelty
score separates that benign traffic from vectors carrying the deviation-from-normal shape
of each attack class (docs/ZERO_DAY_EVALUATION_AR.md §9):

* ``signature_flood``: one connection signature repeated across the minute
  (``dominant_signature_connections_1m`` and ``connection_count_1m`` high);
* ``port_scan``: many distinct destination ports in the minute;
* ``host_sweep``: many distinct destination addresses in the minute;
* ``byte_spike``: far more bytes sent in five minutes than the baseline ever saw.

Each attack vector is a benign vector of the clean set with only the named features raised
to a multiple of their benign maximum, so the measurement is "is this one lifted feature
enough for novelty to fire", not a comparison of two unrelated populations. The report
gives, per class and per budget, the detected share and the benign false-positive rate.
It never runs an attack and changes nothing in the live pipeline.
"""

import argparse
import json
import sys
from collections.abc import Mapping, Sequence
from dataclasses import asdict, dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import numpy as np

from packages.features import FEATURE_SET_V3, feature_catalog
from packages.features.spec import FeatureType
from packages.fusion.novelty import (
    NoveltyBaseline,
    NoveltyPolicy,
    assess_novelty,
    fit_baseline,
    load_baseline,
)

Vector = dict[str, int | float]

ATTACK_FEATURES: dict[str, tuple[str, ...]] = {
    "signature_flood": ("dominant_signature_connections_1m", "connection_count_1m"),
    "port_scan": ("unique_destination_ports_1m", "unique_destination_ports_5m"),
    "host_sweep": ("unique_destination_ips_1m", "unique_destination_ips_5m"),
    "byte_spike": ("bytes_sent_5m", "external_bytes_sent_5m"),
}
"""The windowed features each attack class raises above the benign baseline."""


@dataclass(frozen=True, slots=True)
class LabResult:
    """One class at one budget: detected share of attack vectors and benign FPR."""

    detected: float
    benign_fpr: float
    attack_rows: int


def _baseline_values(feature_set_version: str, row: Mapping[str, float]) -> Vector:
    """A full windowed-feature vector from ``row``; missing features default to 0."""
    return {
        spec.name: row.get(spec.name, 0)
        for spec in feature_catalog(feature_set_version)
        if spec.type is not FeatureType.CYCLIC
    }


def attack_vector(
    benign: Vector, features: Sequence[str], maxima: Mapping[str, float], multiple: float
) -> Vector:
    """``benign`` with each named feature raised to ``multiple`` times its benign maximum."""
    lifted = dict(benign)
    for name in features:
        lifted[name] = max(float(benign[name]), round(multiple * (maxima[name] + 1)))
    return lifted


def evaluate(
    baseline: NoveltyBaseline,
    benign: Sequence[Vector],
    *,
    multiple: float = 3.0,
) -> dict[str, Any]:
    """Detection of each attack class and the benign FPR, at the baseline's budgets."""
    policy = NoveltyPolicy.of(baseline, medium=0.5, high=0.7, critical=0.9)
    maxima = {name: max(float(row[name]) for row in benign) for name in baseline.features}
    benign_ev = np.asarray(
        [assess_novelty(policy, baseline, row).combined_evidence for row in benign]
    )
    budgets = {"medium": baseline.thresholds[0], "high": baseline.thresholds[1]}
    report: dict[str, Any] = {
        "baseline_sha256": baseline.sha256,
        "feature_set_version": baseline.feature_set_version,
        "benign_rows": len(benign),
        "attack_multiple_of_benign_max": multiple,
        "classes": {},
    }
    for name, features in ATTACK_FEATURES.items():
        if any(f not in baseline.features for f in features):
            continue
        attacks = [attack_vector(row, features, maxima, multiple) for row in benign]
        attack_ev = np.asarray(
            [assess_novelty(policy, baseline, row).combined_evidence for row in attacks]
        )
        report["classes"][name] = {
            "raised_features": list(features),
            "budgets": {
                label: asdict(
                    LabResult(
                        detected=float(np.mean(attack_ev > cut)),
                        benign_fpr=float(np.mean(benign_ev > cut)),
                        attack_rows=len(attacks),
                    )
                )
                for label, cut in budgets.items()
            },
        }
    return report


def _synthetic_clean(rows: int, seed: int, feature_set_version: str) -> list[Vector]:
    """A small clean set for a self-contained run when no vectors are provided."""
    rng = np.random.default_rng(seed)
    out: list[Vector] = []
    for _ in range(rows):
        connections = int(rng.integers(0, 40))
        out.append(
            _baseline_values(
                feature_set_version,
                {
                    "connection_count_1m": connections,
                    "connection_count_5m": connections * int(rng.integers(3, 6)),
                    "unique_destination_ports_1m": int(rng.integers(0, 8)),
                    "unique_destination_ports_5m": int(rng.integers(0, 15)),
                    "unique_destination_ips_1m": int(rng.integers(0, 10)),
                    "unique_destination_ips_5m": int(rng.integers(0, 20)),
                    "dominant_signature_connections_1m": min(connections, int(rng.integers(0, 6))),
                    "bytes_sent_5m": float(rng.integers(0, 3_000_000)),
                    "external_bytes_sent_5m": float(rng.integers(0, 1_000_000)),
                    "event_rate": float(rng.uniform(0, 12)),
                },
            )
        )
    return out


def main(argv: Sequence[str] | None = None) -> int:
    """Command line entry point (self-contained synthetic run, or a provided baseline)."""
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--baseline", type=Path, help="baseline JSON; synthetic when omitted")
    parser.add_argument("--report", type=Path, required=True, help="new JSON path")
    parser.add_argument("--multiple", type=float, default=3.0)
    parser.add_argument("--rows", type=int, default=4_000, help="synthetic clean rows")
    args = parser.parse_args(argv)
    if args.baseline is not None:
        baseline = load_baseline(args.baseline, json.loads(args.baseline.read_text())["sha256"])
        benign = _synthetic_clean(args.rows, 101, baseline.feature_set_version)
    else:
        clean = _synthetic_clean(args.rows, 101, FEATURE_SET_V3)
        at = datetime.now(UTC)
        baseline = fit_baseline(
            FEATURE_SET_V3,
            clean[: args.rows // 2],
            clean[args.rows // 2 :],
            budgets=(0.01, 0.001, 0.0001),
            period_start=at - timedelta(days=7),
            period_end=at,
            created_at=at,
        )
        benign = _synthetic_clean(args.rows, 202, FEATURE_SET_V3)
    report = evaluate(baseline, benign, multiple=args.multiple)
    args.report.parent.mkdir(parents=True, exist_ok=True)
    with args.report.open("x", encoding="utf-8") as output:
        json.dump(report, output, indent=2, allow_nan=False)
        output.write("\n")
    for name, result in report["classes"].items():
        print(name, json.dumps(result["budgets"]), flush=True)  # noqa: T201
    return 0


if __name__ == "__main__":
    sys.exit(main())
