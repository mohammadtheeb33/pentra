"""ADIS-P7-001 revalidation: response-tier calibrations on a fresh, untouched lab holdout.

Phase 7.2 froze ``cp-fpr-v1`` tier thresholds (OP-C) on the lab's VAL scores, and the
locked TEST exceeded every target. The fix, ``cp-fpr-v2``, bounds the share of benign
independence units (one host within one UTC hour) that reach a threshold instead of the
share of correlated rows. TEST has been read, so it cannot judge the fix independently.
This module therefore freezes both calibrations, measured on the same saved VAL scores,
and reads a new lab run exactly once:

- ``freeze``: rebuild ADIS-LAB-v1 (checked against its Step 7.1 manifest), attach each
  saved VAL score to its unit, measure ``cp-fpr-v1`` (which must equal the frozen OP-C)
  and ``cp-fpr-v2``, and write ``freeze.json`` once, with the holdout's configuration.
- ``test``: record the read in the ledger, generate the holdout run (the same simulator
  and hosts, a new seed, the eight days after ADIS-LAB-v1), score it with the frozen
  Phase 7.2 artifacts (checksums verified), leave out the first day (statistical
  history), and measure each calibration's row and unit false-positive rates and its
  recall. It also re-measures the already-read TEST by unit, marked not independent.

Nothing is trained or tuned here: the models, the fusion policy and the VAL scores are
those frozen by Phase 7.2. Run ``python -m ml.evaluation.detection.holdout freeze|test``.
"""

import argparse
import json
import sys
from collections.abc import Mapping, Sequence
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, Final
from uuid import NAMESPACE_URL, uuid5

import numpy as np
from numpy.typing import NDArray

from ml.datasets.benchmarks import lab as lab_data
from ml.datasets.lab_scenarios import LabScenarioConfig
from ml.evaluation.calibration import independence_unit
from ml.evaluation.detection import lab as lab_eval
from ml.evaluation.detection import runner
from ml.evaluation.detection.freeze import (
    LockedTestError,
    begin_read,
    complete_read,
    git_state,
    runtime,
    sha256_bytes,
)
from packages.autoencoder.artifacts import deserialize_model as load_autoencoder
from packages.calibration import (
    CalibrationResult,
    CalibrationTargets,
    LabelledScore,
    calibrate,
    false_positive_rate_upper,
)
from packages.detection.artifacts import deserialize_model as load_forest
from packages.fusion.policy import FusionPolicy

DATASET_ID: Final = "adis_lab_holdout_v1"
SOURCE: Final = "adis_lab_v1"
HOLDOUT_CONFIG: Final = LabScenarioConfig(
    run_id="p7-lab-holdout-v1",
    start=datetime(2026, 6, 22, tzinfo=UTC),  # ADIS-LAB-v1 ends on 2026-06-22
    duration_minutes=8 * 24 * 60,
    hosts=5,
    benign_interval_seconds=60.0,
    attacks=61,  # ADIS-LAB-v1's rate: 160 attacks in 21 days
    attack_free_minutes=0,
    seed=8,
)
"""Chosen before any holdout data existed; recorded in the freeze."""
WARMUP: Final = timedelta(days=1)
"""The holdout's first day only provides statistical history (24 hours by default)."""
CALIBRATIONS: Final = ("cp-fpr-v1", "cp-fpr-v2")


def _json(document: object) -> bytes:
    return (json.dumps(document, indent=2, sort_keys=True, default=str) + "\n").encode()


def _require(condition: bool, message: str) -> None:
    if not condition:
        raise ValueError(message)


def calibrations(
    scores: NDArray[np.float64],
    truth: NDArray[np.int8],
    ids: Sequence[str],
    units: Sequence[str],
    policy: FusionPolicy,
) -> dict[str, CalibrationResult]:
    """``cp-fpr-v1`` and ``cp-fpr-v2`` measured on the same validation fused scores.

    The samples are those of ``runner.tier_calibration`` (the frozen OP-C); v2 adds each
    sample's unit.
    """

    def samples(with_units: bool) -> list[LabelledScore]:
        return [
            LabelledScore(
                event_id=uuid5(NAMESPACE_URL, identifier),
                score=float(min(1.0, max(0.0, score))),
                label="malicious" if label == 1 else "benign",
                unit=unit if with_units else None,
            )
            for identifier, score, label, unit in zip(ids, scores, truth, units, strict=True)
        ]

    def measure(with_units: bool) -> CalibrationResult:
        return calibrate(
            samples(with_units),
            CalibrationTargets(),
            fusion_version=policy.version,
            model_versions={},
            environment="lab",
            label_sources=[("dataset", "phase7-validation")],
        )

    return {"cp-fpr-v1": measure(False), "cp-fpr-v2": measure(True)}


def measure_at(
    threshold: float | None,
    scores: NDArray[np.float64],
    truth: NDArray[np.int8],
    units: NDArray[np.str_],
    confidence: float,
) -> dict[str, Any]:
    """Row and unit false positives and row recall when flagging ``score >= threshold``.

    A benign unit is a false positive when any of its benign rows reaches the threshold.
    Without a threshold the tier never executes: nothing is flagged.
    """
    benign = truth == 0
    flagged = (
        np.zeros(len(scores), dtype=bool)
        if threshold is None
        else np.nan_to_num(scores, nan=-np.inf) >= threshold
    )
    benign_units = np.unique(units[benign])
    false_units = np.unique(units[benign & flagged])
    malicious = int(np.count_nonzero(~benign))
    true_positives = int(np.count_nonzero(~benign & flagged))
    false_rows = int(np.count_nonzero(benign & flagged))
    return {
        "threshold": threshold,
        "benign_rows": int(np.count_nonzero(benign)),
        "false_positive_rows": false_rows,
        "row_false_positive_rate": false_rows / max(1, int(np.count_nonzero(benign))),
        "benign_units": len(benign_units),
        "false_positive_units": len(false_units),
        "unit_false_positive_rate": len(false_units) / max(1, len(benign_units)),
        "unit_false_positive_rate_upper": false_positive_rate_upper(
            len(false_units), len(benign_units), confidence
        ),
        "malicious_rows": malicious,
        "true_positive_rows": true_positives,
        "row_recall": true_positives / malicious if malicious else None,
    }


def _tiers(
    result: CalibrationResult,
    scores: NDArray[np.float64],
    truth: NDArray[np.int8],
    units: NDArray[np.str_],
) -> dict[str, Any]:
    tiers: dict[str, Any] = {}
    for tier, calibrated in result.tiers.items():
        measured = measure_at(calibrated.threshold, scores, truth, units, result.targets.confidence)
        target = calibrated.target_false_positive_rate
        tiers[tier] = {
            **measured,
            "reason": calibrated.reason,
            "target_false_positive_rate": target,
            "unit_target_met": measured["unit_false_positive_rate"] <= target,
            "row_target_met": measured["row_false_positive_rate"] <= target,
        }
    return tiers


def _source(paths: runner.Paths) -> tuple[Any, str, dict[str, Any]]:
    """The Phase 7.2 lab freeze, its hash and its validation report (checked chain)."""
    manifest, digest = runner._frozen(paths, SOURCE)
    validation_bytes = paths.report(SOURCE, "validation.json").read_bytes()
    _require(
        sha256_bytes(validation_bytes) == manifest.validation_report_sha256,
        "validation.json does not match the lab freeze",
    )
    return manifest, digest, json.loads(validation_bytes)


def _scores(path: Path, expected_sha256: str) -> dict[str, NDArray[Any]]:
    data = path.read_bytes()
    _require(sha256_bytes(data) == expected_sha256, f"{path.name} does not match its report")
    with np.load(path, allow_pickle=False) as arrays:
        return {name: arrays[name] for name in arrays.files}


def freeze(paths: runner.Paths, policy: FusionPolicy) -> str:
    """Measure both calibrations on VAL and write the holdout freeze once; returns its hash."""
    manifest, source_digest, validation = _source(paths)
    _require(manifest.fusion["version"] == policy.version, "fusion policy changed")
    saved = _scores(paths.artifact(SOURCE, "validation_scores.npz"), validation["scores_sha256"])
    _, parts, _, split_sha = runner._lab_prepared(paths)
    _require(split_sha == manifest.split_sha256, "split changed since freeze")
    by_id = {str(row.id): row for row in parts.parts["VAL"]}
    ids = [str(value) for value in saved["vector_ids"]]
    _require(set(ids) == set(by_id) and len(ids) == len(by_id), "VAL rows changed")
    units = [independence_unit(by_id[i].host_id, by_id[i].window_end) for i in ids]
    measured = calibrations(saved["fusion"], saved["truth"].astype(np.int8), ids, units, policy)
    frozen_op_c = {
        name.removeprefix("OP-C "): point.threshold
        for name, point in manifest.detectors["fusion"].thresholds.items()
        if name.startswith("OP-C ")
    }
    _require(
        measured["cp-fpr-v1"].thresholds() == frozen_op_c,
        "cp-fpr-v1 on VAL differs from the frozen OP-C",
    )
    commit, dirty = git_state(runner.REPOSITORY)
    document = {
        "purpose": "ADIS-P7-001 revalidation on a fresh lab holdout",
        "dataset_id": DATASET_ID,
        "source_freeze_sha256": source_digest,
        "source_validation_scores_sha256": validation["scores_sha256"],
        "source_split_sha256": split_sha,
        "artifacts": {
            **manifest.detectors["isolation_forest"].artifacts,
            **manifest.detectors["autoencoder"].artifacts,
        },
        "fusion_version": policy.version,
        "unit": "host and UTC hour of the observation (ml.evaluation.calibration)",
        "holdout_config": HOLDOUT_CONFIG.model_dump(mode="json"),
        "warmup_seconds": WARMUP.total_seconds(),
        "calibrations": {name: result.model_dump(mode="json") for name, result in measured.items()},
        "git_commit": commit,
        "git_dirty": dirty,
        "runtime": runtime(),
        "created_at": datetime.now(UTC).isoformat(),
    }
    data = _json(document)
    target = paths.report(DATASET_ID, "freeze.json")
    target.parent.mkdir(parents=True, exist_ok=True)
    try:
        with target.open("xb") as handle:
            handle.write(data)
    except FileExistsError:
        raise LockedTestError("the holdout freeze already exists") from None
    return sha256_bytes(data)


def test(paths: runner.Paths, policy: FusionPolicy) -> dict[str, Any]:
    """Read the holdout once with the frozen calibrations and models; write ``test.json``."""
    freeze_path = paths.report(DATASET_ID, "freeze.json")
    _require(freeze_path.is_file(), "no holdout freeze: run freeze first")
    frozen_bytes = freeze_path.read_bytes()
    digest = sha256_bytes(frozen_bytes)
    frozen = json.loads(frozen_bytes)
    _require(frozen["fusion_version"] == policy.version, "fusion policy changed")
    _require(
        LabScenarioConfig.model_validate(frozen["holdout_config"]) == HOLDOUT_CONFIG,
        "the holdout configuration changed since the freeze",
    )
    results = {
        name: CalibrationResult.model_validate(frozen["calibrations"][name])
        for name in CALIBRATIONS
    }
    artifacts = runner._load(paths, SOURCE, frozen["artifacts"])
    forest = load_forest(artifacts["forest.adis"], expected_version=lab_eval.IF_VERSION)
    autoencoder = load_autoencoder(
        artifacts["autoencoder.adis"], expected_version=lab_eval.AE_VERSION
    )
    status = begin_read(paths.ledger, DATASET_ID, digest)
    holdout = lab_data.build(HOLDOUT_CONFIG)
    begin = HOLDOUT_CONFIG.start + WARMUP
    rows = [row for row in holdout.vectors if row.window_end >= begin]
    scored = lab_eval.score_partition(
        rows,
        forest,
        autoencoder,
        lab_eval.HostHistory(holdout.vectors),
        policy=policy,
        statistics=lab_eval.default_statistics(),
    )
    truth, _ = lab_eval.truth(holdout, rows)
    units = np.asarray([independence_unit(row.host_id, row.window_end) for row in rows])
    scores_sha = runner._save_scores(
        paths.artifact(DATASET_ID, "holdout_scores.npz"),
        truth=truth,
        units=units,
        vector_ids=np.asarray([str(value) for value in scored.vector_ids]),
        fusion=scored.fusion,
    )
    holdout_result = {
        name: {
            tier: {
                **values,
                "incidents": None
                if values["threshold"] is None
                else lab_eval.incidents(
                    holdout, rows, scored.fusion, values["threshold"], strict=False
                ),
            }
            for tier, values in _tiers(result, scored.fusion, truth, units).items()
        }
        for name, result in results.items()
    }
    report = {
        "stage": "holdout-test",
        "dataset_id": DATASET_ID,
        "freeze_sha256": digest,
        "ledger_status": status,
        "independent": status == "first",
        "events_sha256": lab_data.events_sha256(holdout.events),
        "vectors_sha256": lab_data.vectors_sha256(holdout.vectors),
        "evaluated_from": begin.isoformat(),
        "rows": len(rows),
        "attacks": len({holdout.group[row.id] for row in rows if row.id in holdout.group}),
        "scores_sha256": scores_sha,
        "holdout": holdout_result,
        "already_read_test_not_independent": _retest(paths, results),
    }
    paths.report(DATASET_ID, "test.json").write_bytes(_json(report))
    complete_read(paths.ledger, DATASET_ID, digest, note=f"scores {scores_sha[:16]}")
    return report


def _retest(paths: runner.Paths, results: Mapping[str, CalibrationResult]) -> dict[str, Any]:
    """Both calibrations on the lab TEST scores saved by Phase 7.2 (already read)."""
    report = json.loads(paths.report(SOURCE, "test.json").read_bytes())
    saved = _scores(paths.artifact(SOURCE, "test_scores.npz"), report["scores_sha256"])
    units = np.asarray([str(block) for block in saved["blocks"]])  # (host, UTC hour)
    truth = saved["truth"].astype(np.int8)
    return {
        "note": "TEST was read in Phase 7.2; this re-measurement is not independent",
        **{name: _tiers(result, saved["fusion"], truth, units) for name, result in results.items()},
    }


def main(argv: Sequence[str] | None = None) -> int:
    """Run ``freeze`` or ``test``; see the module docstring."""
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("stage", choices=("freeze", "test"))
    parser.add_argument("--out", type=Path, default=Path("ml/experiments/phase7/detection"))
    parser.add_argument("--cache", type=Path, default=Path("ml/experiments/phase7/cache"))
    parser.add_argument("--datasets", type=Path, default=Path("ml/experiments/phase7/datasets"))
    args = parser.parse_args(argv)
    paths = runner.Paths(out=args.out, cache=args.cache, datasets=args.datasets)
    policy = lab_eval.default_policy()
    try:
        if args.stage == "freeze":
            print(f"holdout freeze {freeze(paths, policy)}")  # noqa: T201
        else:
            print(json.dumps(test(paths, policy)["holdout"], indent=2))  # noqa: T201
    except LockedTestError as error:
        print(f"refused: {error}", file=sys.stderr)  # noqa: T201
        return 3
    except (ValueError, OSError) as error:
        print(f"error: {error}", file=sys.stderr)  # noqa: T201
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
