"""Offline labelled challengers with development-only selection and immutable freezes.

Public benchmarks are dataset-native, not deployable ADIS feature-vector models. The
official NSL test, CIC Thursday/Friday and ALL available 2018 files remain evaluation
only. Previously examined tests are explicitly marked reused. No response API is used.
"""

import argparse
import hashlib
import json
import time
from collections.abc import Mapping
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import numpy as np
import skops.io as sio
from numpy.typing import NDArray
from sklearn.ensemble import ExtraTreesClassifier, HistGradientBoostingClassifier
from sklearn.metrics import average_precision_score, confusion_matrix, roc_auc_score

from ml.datasets.benchmarks import cicids2017, cse_cic_ids2018, nsl_kdd
from ml.datasets.benchmarks.common import TabularDataset, concatenate, row_digests, sha256_file
from ml.datasets.benchmarks.prepare import public_root
from ml.datasets.benchmarks.splits import ids_sha256
from ml.evaluation.detection.freeze import git_state, runtime

SEED = 20261022
ROOT = Path("ml/experiments/improvement_20261022")
SPECS = {
    "boosted": {"kind": "boosted", "portable": False},
    "portable_boosted": {"kind": "boosted", "portable": True},
    "extra_trees": {"kind": "extra_trees", "portable": False},
}
NONPORTABLE = {
    "Destination Port",
    "Init_Win_bytes_forward",
    "Init_Win_bytes_backward",
    "min_seg_size_forward",
    "Fwd Header Length",
    "Bwd Header Length",
}


def write_once(path: Path, document: object) -> None:
    """Write reviewable JSON without replacing an earlier run or freeze."""
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("x", encoding="utf-8") as handle:
        json.dump(document, handle, indent=2, sort_keys=True, default=str, allow_nan=False)
        handle.write("\n")


def development_split(data: TabularDataset) -> NDArray[np.int8]:
    """Assign whole exact-input groups to fit/select/calibrate by a seeded hash.

    No labels, file names, row ordering or test contents affect assignment. Even groups
    with contradictory labels stay together. 60/20/20 proportions are approximate.
    """
    digests = row_digests(data)
    buckets = np.fromiter(
        (
            int.from_bytes(hashlib.sha256(bytes(v) + str(SEED).encode()).digest()[:8], "little")
            % 100
            for v in digests
        ),
        dtype=np.int64,
        count=len(data),
    )
    return np.where(buckets < 60, 0, np.where(buckets < 80, 1, 2)).astype(np.int8)


def fit_preprocessing(data: TabularDataset, *, portable: bool) -> dict[str, Any]:
    """Fit imputations and category vocabularies on fitting data alone."""
    names = [n for n in data.feature_names if not portable or n not in NONPORTABLE]
    numeric = data.numeric[:, [data.feature_names.index(n) for n in names]].astype(np.float64)
    numeric[~np.isfinite(numeric)] = np.nan
    medians = [float(np.nanmedian(c)) if np.isfinite(c).any() else 0.0 for c in numeric.T]
    return {
        "numeric_schema": list(data.feature_names),
        "selected": names,
        "categorical_schema": list(data.categorical_names),
        "medians": medians,
        "vocabulary": {
            name: sorted(set(data.categorical[:, i].tolist()))
            for i, name in enumerate(data.categorical_names)
        },
        "transform": "signed-log1p+fit-median+missing-indicators+one-hot-with-unknown",
    }


def transform(data: TabularDataset, prep: Mapping[str, Any]) -> NDArray[np.float32]:
    """Apply a frozen schema; keep nonfinite rows and encode unknown categories."""
    if (
        list(data.feature_names) != prep["numeric_schema"]
        or list(data.categorical_names) != prep["categorical_schema"]
    ):
        raise ValueError("challenger input schema mismatch")
    x = data.numeric[:, [data.feature_names.index(n) for n in prep["selected"]]].copy()
    missing = ~np.isfinite(x)
    x = np.where(missing, np.asarray(prep["medians"]), x)
    columns = [np.sign(x) * np.log1p(np.abs(x)), missing.astype(np.float64)]
    for i, name in enumerate(data.categorical_names):
        vocabulary = prep["vocabulary"][name]
        values = data.categorical[:, i]
        columns.extend((values == value)[:, None] for value in vocabulary)
        columns.append((~np.isin(values, vocabulary))[:, None])
    return np.concatenate(columns, axis=1).astype(np.float32)


def metrics(
    scores: NDArray[np.float64], truth: NDArray[np.int8], family: NDArray[np.str_], threshold: float
) -> dict[str, Any]:
    """Confusion and family recall with every row included; no test-time selection."""
    if not np.isfinite(scores).all() or not np.isin(truth, [0, 1]).all():
        raise ValueError("metrics require finite scores and unchanged binary truth")
    predicted = scores >= threshold
    tn, fp, fn, tp = (int(v) for v in confusion_matrix(truth, predicted, labels=[0, 1]).ravel())
    recall = tp / max(tp + fn, 1)
    fpr = fp / max(fp + tn, 1)
    f1 = 2 * tp / max(2 * tp + fp + fn, 1)
    return {
        "rows": len(truth),
        "threshold": threshold,
        "confusion": {"tp": tp, "fp": fp, "tn": tn, "fn": fn},
        "recall": recall,
        "fpr": fpr,
        "f1": f1,
        "precision": tp / max(tp + fp, 1),
        "accuracy": (tp + tn) / len(truth),
        "roc_auc": float(roc_auc_score(truth, scores)) if len(np.unique(truth)) == 2 else None,
        "pr_auc": float(average_precision_score(truth, scores)),
        "targets_met": recall >= 0.95 and fpr < 0.05 and f1 >= 0.94,
        "families": {
            str(name): {
                "rows": int(np.sum(family == name)),
                "share_flagged": float(predicted[family == name].mean()),
            }
            for name in np.unique(family)
        },
    }


def select_threshold(scores: NDArray[np.float64], truth: NDArray[np.int8]) -> dict[str, Any]:
    """Maximize F1 subject to all three targets; otherwise F1 under FPR <5%.

    Prefer a feasible target over a flattering unconstrained F1. The fallback explicitly
    reports infeasibility. Tied scores are never split across a threshold.
    """
    if (
        len(scores) != len(truth)
        or not np.isfinite(scores).all()
        or set(np.unique(truth).tolist()) != {0, 1}
    ):
        raise ValueError("calibration requires finite scores and both classes")
    order = np.argsort(-scores, kind="stable")
    s, y = scores[order], truth[order]
    ends = np.r_[np.flatnonzero(np.diff(s) != 0), len(s) - 1]
    tp = np.cumsum(y, dtype=np.int64)[ends]
    fp = ends + 1 - tp
    recall = tp / int(truth.sum())
    fpr = fp / int((truth == 0).sum())
    f1 = 2 * tp / (ends + 1 + int(truth.sum()))
    allowed = fpr < 0.05
    feasible = allowed & (recall >= 0.95) & (f1 >= 0.94)
    mask = feasible if feasible.any() else allowed
    if not mask.any():
        return {
            "threshold": float(np.nextafter(s[0], np.inf)),
            "feasible": False,
            "recall": 0.0,
            "fpr": 0.0,
            "f1": 0.0,
        }
    indices = np.flatnonzero(mask)
    best = int(indices[np.argmax(f1[indices])])
    return {
        "threshold": float(s[ends[best]]),
        "feasible": bool(feasible.any()),
        "recall": float(recall[best]),
        "fpr": float(fpr[best]),
        "f1": float(f1[best]),
    }


def cic_file(root: Path, index: int) -> TabularDataset:
    """Retain nonfinite flows; remove only the documented duplicate feature column."""
    raw = cicids2017.parse_file(
        root / cicids2017.SUBDIRECTORY / cicids2017.SOURCES[index], source_index=index
    )
    keep = [i for i in range(raw.numeric.shape[1]) if i != cicids2017.DUPLICATE_COLUMN]
    return TabularDataset(
        raw.dataset_id,
        raw.sources,
        cicids2017.FEATURES,
        raw.numeric[:, keep],
        raw.categorical_names,
        raw.categorical,
        raw.labels,
        raw.binary,
        raw.family,
        raw.source,
        raw.row,
        raw.metadata,
    )


def development(name: str, root: Path) -> TabularDataset:
    """Load development files only; this function cannot open any final test."""
    if name == "nsl_kdd":
        return nsl_kdd.parse(root / nsl_kdd.TRAIN_FILE, source_index=0)
    return concatenate([cic_file(root, i) for i in range(3)])


def training_sample(data: TabularDataset) -> NDArray[np.int64]:
    """Bound training cost only, preserving every rare family; never sample an evaluation."""
    rng = np.random.default_rng(SEED)
    parts = []
    for name in np.unique(data.family):
        indices = np.flatnonzero(data.family == name)
        cap = 120_000 if np.all(data.binary[indices] == 0) else 60_000
        parts.append(rng.choice(indices, min(cap, len(indices)), replace=False))
    return np.sort(np.concatenate(parts)).astype(np.int64)


def train_public(name: str, out: Path, *, resume: bool = False) -> None:
    """Fit candidates, select on SELECT, calibrate the winner on separate CAL, freeze."""
    folder = out / name
    if folder.exists() and (not resume or (folder / "freeze.json").exists()):
        raise FileExistsError("use a new output directory; previous candidates are immutable")
    data = development(name, public_root())
    assignments = development_split(data)
    fit, select, cal = (data.take(assignments == p) for p in range(3))
    sampled = fit.take(training_sample(fit))
    folder.mkdir(parents=True, exist_ok=True)
    table: dict[str, Any] = {}
    for candidate, spec in SPECS.items():
        started = time.perf_counter()
        prep = fit_preprocessing(fit, portable=bool(spec["portable"]))
        estimator: Any
        if spec["kind"] == "boosted":
            estimator = HistGradientBoostingClassifier(
                max_iter=160,
                max_leaf_nodes=31,
                min_samples_leaf=40,
                l2_regularization=10.0,
                learning_rate=0.1,
                early_stopping=False,
                class_weight="balanced",
                random_state=SEED,
            )
        else:
            estimator = ExtraTreesClassifier(
                n_estimators=160,
                min_samples_leaf=2,
                max_features=0.8,
                class_weight="balanced",
                random_state=SEED,
                n_jobs=2,
            )
        cache = folder / "cache"
        cache.mkdir(exist_ok=True)
        if resume and (cache / f"{candidate}.skops").exists():
            estimator, saved_prep = load_candidate(folder, candidate)
            if saved_prep != prep:
                raise ValueError("cannot resume with changed training preprocessing")
        else:
            estimator.fit(transform(sampled, prep), sampled.binary)
            sio.dump(estimator, cache / f"{candidate}.skops")
            write_once(cache / f"{candidate}.json", prep)
        scores = estimator.predict_proba(transform(select, prep))[:, 1]
        point = select_threshold(scores, select.binary)
        table[candidate] = {
            "point": point,
            "metrics": metrics(scores, select.binary, select.family, point["threshold"]),
            "seconds": time.perf_counter() - started,
        }
        print(f"{name} {candidate}: SELECT {point}", flush=True)  # noqa: T201
    winner = max(
        table,
        key=lambda n: (
            table[n]["point"]["feasible"],
            table[n]["point"]["f1"],
            -list(SPECS).index(n),
        ),
    )
    estimator, prep = load_candidate(folder, winner)
    scores = estimator.predict_proba(transform(cal, prep))[:, 1]
    point = select_threshold(scores, cal.binary)
    files = (
        [nsl_kdd.TRAIN_FILE]
        if name == "nsl_kdd"
        else [f"{cicids2017.SUBDIRECTORY}/{n}" for n in cicids2017.SOURCES[:3]]
    )
    write_once(
        folder / "validation.json",
        {
            "selection": table,
            "calibration": point,
            "calibration_metrics": metrics(scores, cal.binary, cal.family, point["threshold"]),
        },
    )
    commit, dirty = git_state(Path.cwd())
    write_once(
        folder / "freeze.json",
        {
            "created_at": datetime.now(UTC).isoformat(),
            "winner": winner,
            "threshold": point["threshold"],
            "calibration_feasible": point["feasible"],
            "runtime": runtime(),
            "git_commit": commit,
            "git_dirty": dirty,
            "development_sources": {n: sha256_file(public_root() / n) for n in files},
            "partitions": {
                n: {"rows": len(d), "ids_sha256": ids_sha256(d.row_ids())}
                for n, d in zip(("FIT", "SELECT", "CAL"), (fit, select, cal), strict=True)
            },
            "fitting_sample_rows": len(sampled),
            "fitting_sample_ids": ids_sha256(sampled.row_ids()),
            "model_sha256": sha256_file(folder / "cache" / f"{winner}.skops"),
            "preprocessing_sha256": sha256_file(folder / "cache" / f"{winner}.json"),
            "scope": "labelled dataset-native challenger; no ADIS runtime activation",
            "test_protocol": "NSL official test; CIC Thu/Fri; external 2018, no tuning; all reused",
            "nonfinite_policy": "keep all flows; fit-only median and missing indicators",
        },
    )


def load_candidate(folder: Path, name: str) -> tuple[Any, dict[str, Any]]:
    """Load only sklearn artifacts without trusting arbitrary executable types."""
    path = folder / "cache" / f"{name}.skops"
    trusted = {
        "sklearn.ensemble._hist_gradient_boosting.predictor.TreePredictor",
        "sklearn.tree._tree.Tree",
    }
    if set(sio.get_untrusted_types(file=path)) - trusted:
        raise ValueError("untrusted challenger artifact")
    estimator = sio.load(path, trusted=sorted(trusted))
    if type(estimator) not in (HistGradientBoostingClassifier, ExtraTreesClassifier):
        raise ValueError("unexpected challenger estimator")
    return estimator, json.loads((folder / "cache" / f"{name}.json").read_text())


def test_public(name: str, out: Path) -> None:
    """Read final datasets after checking the immutable model and threshold freeze."""
    folder = out / ("cicids2017" if name == "cse_cic_ids2018" else name)
    frozen = json.loads((folder / "freeze.json").read_text())
    winner = frozen["winner"]
    for suffix, key in (("skops", "model_sha256"), ("json", "preprocessing_sha256")):
        if sha256_file(folder / "cache" / f"{winner}.{suffix}") != frozen[key]:
            raise ValueError("frozen challenger changed")
    report_path = out / name / "test.json"
    if report_path.exists():
        raise FileExistsError("test already measured; preserve its evidence")
    write_once(
        out / name / "read_started.json",
        {
            "at": datetime.now(UTC).isoformat(),
            "freeze_sha256": sha256_file(folder / "freeze.json"),
            "independent": False,
            "reason": "public final tests were used in earlier project runs",
        },
    )
    estimator, prep = load_candidate(folder, winner)
    scores, truth, families, finite_masks, identities, sources = [], [], [], [], [], {}
    overlap_counts = {"FIT": 0, "SELECT": 0, "CAL": 0}
    dev = development("cicids2017" if name == "cse_cic_ids2018" else name, public_root())
    assignment = development_split(dev)
    digests = row_digests(dev)
    references = {n: digests[assignment == p] for p, n in enumerate(overlap_counts)}
    del dev, assignment, digests
    if name == "nsl_kdd":
        paths = [(public_root() / nsl_kdd.TEST_FILE, 1)]
    elif name == "cicids2017":
        paths = [
            (public_root() / cicids2017.SUBDIRECTORY / n, i)
            for i, n in enumerate(cicids2017.SOURCES)
            if i >= 3
        ]
    else:
        paths = [
            (public_root() / cse_cic_ids2018.SUBDIRECTORY / n, i)
            for i, n in enumerate(cse_cic_ids2018.FILES)
        ]
    started = time.perf_counter()
    inference_seconds = 0.0
    for path, i in paths:
        if name == "nsl_kdd":
            data = nsl_kdd.parse(path, source_index=i)
        elif name == "cicids2017":
            data = cic_file(public_root(), i)
        else:
            data = cse_cic_ids2018.parse_file(path, source_index=i, keep_nonfinite=True).dataset
        finite = np.isfinite(data.numeric).all(axis=1)
        inputs = transform(data, prep)
        before = time.perf_counter()
        predicted = estimator.predict_proba(inputs)[:, 1]
        inference_seconds += time.perf_counter() - before
        scores.append(predicted)
        truth.append(data.binary)
        families.append(data.family)
        finite_masks.append(finite)
        identities.append(data.row_ids())
        check = row_digests(data)
        for part, reference in references.items():
            overlap_counts[part] += int(np.isin(check, reference).sum())
        sources[path.name] = {
            "sha256": sha256_file(path),
            "rows": len(data),
            "nonfinite_retained": int((~finite).sum()),
        }
        print(f"{name}: scored {path.name}, {len(data):,} rows", flush=True)  # noqa: T201
        del data, inputs, check
    s, y, f, finite, ids = (
        np.concatenate(a) for a in (scores, truth, families, finite_masks, identities)
    )
    cache = out / name / "cache"
    cache.mkdir(parents=True, exist_ok=True)
    np.savez_compressed(
        cache / "test_scores.npz", scores=s, truth=y, family=f, finite=finite, ids=ids
    )
    write_once(
        report_path,
        {
            "dataset": name,
            "candidate": winner,
            "independent": False,
            "test_set_previously_used": True,
            "freeze_sha256": sha256_file(folder / "freeze.json"),
            "all_rows": metrics(s, y, f, frozen["threshold"]),
            "legacy_finite_cohort": metrics(s[finite], y[finite], f[finite], frozen["threshold"]),
            "nonfinite_rows_retained": int((~finite).sum()),
            "source_files": sources,
            "exact_feature_overlap_with_development": overlap_counts,
            "seconds_including_parsing_and_audit": time.perf_counter() - started,
            "inference_seconds": inference_seconds,
            "rows_per_inference_second": len(y) / inference_seconds,
            "scope": "dataset-native; external 2018 uses frozen 2017 model without adaptation",
        },
    )


def main() -> None:
    """Run training separately from evaluation, making the separation inspectable."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("stage", choices=("train", "test"))
    parser.add_argument("dataset", choices=("nsl_kdd", "cicids2017", "cse_cic_ids2018"))
    parser.add_argument("--out", type=Path, default=ROOT)
    parser.add_argument(
        "--resume", action="store_true", help="resume interrupted pre-freeze fitting"
    )
    args = parser.parse_args()
    if args.stage == "train":
        if args.dataset == "cse_cic_ids2018":
            parser.error("2018 is external evaluation only")
        train_public(args.dataset, args.out, resume=args.resume)
    else:
        test_public(args.dataset, args.out)


if __name__ == "__main__":
    main()
