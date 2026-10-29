"""Supervised XGBoost and XGBoost+anomaly hybrid against the pentra.pdf KPIs.

Two kinds of protocol are reported, never mixed:

* ``standard``: the protocol behind the literature numbers pentra.pdf cites (one dataset,
  attacks of the same families in training and test). Rows are assigned to FIT / SELECT /
  TEST by a seeded hash of their exact feature values, so identical rows never straddle
  the split (stricter than the usual random split, which leaks duplicates).
* ``strict``: generalization: NSL-KDD's official KDDTest+ (new attack types), CICIDS-2017
  Monday-Wednesday -> Thursday-Friday (other attack families) and CICIDS-2017 ->
  CSE-CIC-IDS2018 (another network and year).

The model, its early stopping and its threshold see only FIT and SELECT. Every TEST row
is scored once, with every flow kept (non-finite values become missing). The hybrid adds
an Isolation Forest trained on benign FIT rows; its score is its benign SELECT percentile,
and the final score is ``max(p_xgb, percentile)``, so the anomaly arm can only add alerts
inside the false-positive budget the threshold enforces on SELECT.

Usage: ``python -m ml.evaluation.detection.supervised [experiment ...]`` with
``ADIS_PUBLIC_DATASETS_DIR`` set. Results: ``ml/experiments/supervised_20261027``.
"""

import argparse
import hashlib
import json
import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Final, Literal

import numpy as np
from numpy.typing import NDArray
from sklearn.ensemble import IsolationForest

from ml.datasets.benchmarks import cicids2017, cse_cic_ids2018, nsl_kdd
from ml.datasets.benchmarks.prepare import public_root
from ml.evaluation.detection.improvement import cic_file, metrics
from ml.evaluation.detection.native import NativeAutoencoder
from packages.supervised import (
    SupervisedModel,
    SupervisedParameters,
    TabularSchema,
    select_operating_point,
)

OUT: Final = Path("ml/experiments/supervised_20261027")
CACHE: Final = OUT / "cache"
SEED: Final = 20261027
FIT_CAP: Final = {"benign": 400_000, "attack": 80_000}
"""Training rows per family (cost bound only; SELECT and TEST are never sampled)."""
STOP_CAP: Final = {"benign": 150_000, "attack": 30_000}
"""Early-stopping rows per family, drawn from SELECT."""


@dataclass(frozen=True, slots=True)
class Source:
    """One cached input file: encoded rows, labels, families and hash buckets."""

    dataset: str
    name: str
    load: Callable[
        [], tuple[NDArray[np.float64], NDArray[np.str_], NDArray[np.int8], NDArray[np.str_]]
    ]


def row_hashes(numeric: NDArray[np.float64], categorical: NDArray[np.str_]) -> NDArray[np.uint64]:
    """A seeded 64-bit hash of each row's exact feature values (labels unused)."""
    values = np.where(numeric == 0, 0.0, numeric)
    values = np.where(np.isnan(values), np.nan, values)
    bits = np.ascontiguousarray(values, dtype="<f8").view(np.uint64)
    rng = np.random.default_rng(SEED)
    width = bits.shape[1] + categorical.shape[1]
    multipliers = rng.integers(1, 2**63, size=width, dtype=np.uint64) | np.uint64(1)
    with np.errstate(over="ignore"):
        mixed = (bits * multipliers[: bits.shape[1]]).sum(axis=1, dtype=np.uint64)
        for index in range(categorical.shape[1]):
            uniques, inverse = np.unique(categorical[:, index], return_inverse=True)
            codes = np.asarray(
                [
                    int.from_bytes(hashlib.blake2b(v.encode(), digest_size=8).digest(), "little")
                    for v in uniques.tolist()
                ],
                dtype=np.uint64,
            )
            mixed += codes[inverse] * multipliers[bits.shape[1] + index]
        mixed ^= mixed >> np.uint64(29)
        mixed *= np.uint64(0xBF58476D1CE4E5B9)
        mixed ^= mixed >> np.uint64(32)
    return np.asarray(mixed, dtype=np.uint64)


def row_buckets(numeric: NDArray[np.float64], categorical: NDArray[np.str_]) -> NDArray[np.int8]:
    """Deterministic 0-99 bucket per row: identical rows always share a bucket."""
    return (row_hashes(numeric, categorical) % np.uint64(100)).astype(np.int8)


def _nsl(index: int) -> Callable[..., Any]:
    def load() -> tuple[Any, Any, Any, Any]:
        root = public_root()
        data = nsl_kdd.parse(root / nsl_kdd.SOURCES[index], source_index=index)
        return data.numeric, data.categorical, data.binary, data.family

    return load


def _cic(index: int) -> Callable[..., Any]:
    def load() -> tuple[Any, Any, Any, Any]:
        data = cic_file(public_root(), index)
        return data.numeric, data.categorical, data.binary, data.family

    return load


def _cse(index: int) -> Callable[..., Any]:
    def load() -> tuple[Any, Any, Any, Any]:
        path = public_root() / cse_cic_ids2018.SUBDIRECTORY / cse_cic_ids2018.FILES[index]
        data = cse_cic_ids2018.parse_file(path, source_index=index, keep_nonfinite=True).dataset
        return data.numeric, data.categorical, data.binary, data.family

    return load


NSL: Final = tuple(Source("nsl_kdd", n, _nsl(i)) for i, n in enumerate(nsl_kdd.SOURCES))
CIC: Final = tuple(Source("cicids2017", n, _cic(i)) for i, n in enumerate(cicids2017.SOURCES))
CSE: Final = tuple(
    Source("cse_cic_ids2018", n, _cse(i)) for i, n in enumerate(cse_cic_ids2018.FILES)
)
SCHEMAS: Final = {
    "nsl_kdd": (nsl_kdd.NUMERIC, nsl_kdd.CATEGORICAL),
    "cicids2017": (cicids2017.FEATURES, ()),
    "cse_cic_ids2018": (cicids2017.FEATURES, ()),
}


def cached(source: Source) -> Path:
    """Parse once; keep float32 features, labels, families and buckets on disk."""
    path = CACHE / "sources" / source.dataset / f"{source.name}.npz"
    if not path.exists():
        numeric, categorical, binary, family = source.load()
        bucket = row_buckets(numeric, categorical)
        path.parent.mkdir(parents=True, exist_ok=True)
        np.savez(
            path,
            numeric=numeric.astype(np.float32),
            categorical=categorical.astype(np.str_),
            binary=binary,
            family=family.astype(np.str_),
            bucket=bucket,
        )
        del numeric, categorical
    return path


def _sample(
    families: NDArray[np.str_], binary: NDArray[np.int8], caps: dict[str, int], salt: int
) -> NDArray[np.int64]:
    rng = np.random.default_rng(SEED + salt)
    chosen = []
    for name in np.unique(families):
        rows = np.flatnonzero(families == name)
        cap = caps["benign"] if binary[rows[0]] == 0 else caps["attack"]
        chosen.append(rng.choice(rows, min(cap, len(rows)), replace=False))
    return np.sort(np.concatenate(chosen))


@dataclass(frozen=True, slots=True)
class Split:
    """Which rows of which sources are FIT, SELECT and TEST."""

    train_sources: tuple[Source, ...]
    test_sources: tuple[Source, ...]
    fit_buckets: range
    select_buckets: range
    test_buckets: range | None
    """None: every row of ``test_sources`` is TEST (they are disjoint from training)."""


def _rows(source: Source, buckets: range | None) -> NDArray[np.int64]:
    with np.load(cached(source)) as data:
        bucket = data["bucket"]
    if buckets is None:
        return np.arange(len(bucket))
    return np.flatnonzero((bucket >= buckets.start) & (bucket < buckets.stop))


def _gather(
    sources: Sequence[Source], buckets: range, caps: dict[str, int], salt: int
) -> tuple[NDArray[np.float32], NDArray[np.str_], NDArray[np.int8], NDArray[np.str_]]:
    """Capped per-family sample of the ``buckets`` rows across ``sources``."""
    owners, positions, families, labels = [], [], [], []
    for number, source in enumerate(sources):
        rows = _rows(source, buckets)
        with np.load(cached(source)) as data:
            families.append(data["family"][rows])
            labels.append(data["binary"][rows])
        owners.append(np.full(len(rows), number))
        positions.append(rows)
    owner, position = np.concatenate(owners), np.concatenate(positions)
    family, binary = np.concatenate(families), np.concatenate(labels)
    picked = _sample(family, binary, caps, salt)
    xs, cats = [], []
    for number, source in enumerate(sources):
        mine = position[picked[owner[picked] == number]]
        with np.load(cached(source)) as data:
            xs.append(data["numeric"][mine])
            cats.append(data["categorical"][mine])
    order = np.argsort(owner[picked], kind="stable")
    picked = picked[order]
    return np.concatenate(xs), np.concatenate(cats), binary[picked], family[picked]


def _scores(
    sources: Sequence[Source],
    buckets: range | None,
    score: Callable[[NDArray[np.float32], NDArray[np.str_]], NDArray[np.float64]],
) -> tuple[NDArray[np.float64], NDArray[np.int8], NDArray[np.str_]]:
    """Score every ``buckets`` row of ``sources`` in chunks (no sampling)."""
    out, labels, families = [], [], []
    for source in sources:
        rows = _rows(source, buckets)
        with np.load(cached(source)) as data:
            numeric, categorical = data["numeric"], data["categorical"]
            labels.append(data["binary"][rows])
            families.append(data["family"][rows])
            for start in range(0, len(rows), 500_000):
                chunk = rows[start : start + 500_000]
                out.append(score(numeric[chunk], categorical[chunk]))
    return np.concatenate(out), np.concatenate(labels), np.concatenate(families)


class Percentile:
    """An anomaly detector on benign FIT rows; score = its benign-SELECT percentile.

    ``iforest``: scikit-learn Isolation Forest. ``autoencoder``: the ADIS dataset-native
    Autoencoder (``ml.evaluation.detection.native``), fitted on benign rows only, with a
    fitted standardization. Only numeric columns are used (categories are not inputs).
    """

    def __init__(self, x: NDArray[np.float32], kind: str) -> None:
        self.kind = kind
        self._median = np.nanmedian(np.where(np.isfinite(x), x, np.nan), axis=0)
        self._median = np.where(np.isfinite(self._median), self._median, 0.0)
        prepared = self._log(x)
        self._mean = prepared.mean(axis=0)
        self._scale = np.maximum(prepared.std(axis=0), 0.1)
        rng = np.random.default_rng(SEED + 7)
        if kind == "iforest":
            self._forest = IsolationForest(n_estimators=200, max_samples=256, random_state=SEED)
            self._forest.fit(prepared)
        else:
            rows = rng.permutation(len(prepared))[:120_000]
            scaled = self._standard(prepared[rows])
            cut1, cut2 = int(len(rows) * 0.8), int(len(rows) * 0.9)
            self._ae = NativeAutoencoder.fit(scaled[:cut1], scaled[cut1:cut2], scaled[cut2:])
        self._reference: NDArray[np.float64] = np.zeros(1)

    def _log(self, x: NDArray[np.float32]) -> NDArray[np.float32]:
        filled = np.where(np.isfinite(x), x, self._median)
        return (np.sign(filled) * np.log1p(np.abs(filled))).astype(np.float32)

    def _standard(self, prepared: NDArray[np.float32]) -> NDArray[np.float32]:
        scaled = np.clip((prepared - self._mean) / self._scale, -1e6, 1e6)
        return np.asarray(scaled, dtype=np.float32)

    def raw(self, x: NDArray[np.float32]) -> NDArray[np.float64]:
        """Anomaly measure (higher is more anomalous)."""
        prepared = self._log(x)
        if self.kind == "iforest":
            return np.asarray(-self._forest.score_samples(prepared), dtype=np.float64)
        return np.asarray(self._ae.scores(self._standard(prepared)), dtype=np.float64)

    def calibrate(self, benign_raw: NDArray[np.float64]) -> None:
        """Remember benign SELECT isolation values for the percentile mapping."""
        self._reference = np.sort(benign_raw)

    def percentile(self, raw: NDArray[np.float64]) -> NDArray[np.float64]:
        """Fraction of benign SELECT rows less anomalous than each value."""
        positions = np.searchsorted(self._reference, raw, side="right")
        return np.asarray(positions / len(self._reference), dtype=np.float64)


def evaluate(name: str, split: Split, *, hybrid: bool, reuse: str | None = None) -> dict[str, Any]:
    """Train (or reuse) on FIT/SELECT, choose thresholds on SELECT, measure TEST once."""
    dataset = split.train_sources[0].dataset
    numeric_names, categorical_names = SCHEMAS[dataset]
    started = time.perf_counter()
    model_path = CACHE / "models" / f"{reuse or name}.json"
    fit_x, fit_c, fit_y, fit_f = _gather(split.train_sources, split.fit_buckets, FIT_CAP, 1)
    if reuse is not None:
        model = SupervisedModel.from_bytes(model_path.read_bytes())
        schema = model.metadata.schema_
    else:
        schema = TabularSchema.fit(numeric_names, categorical_names, fit_c)
        stop_x, stop_c, stop_y, _ = _gather(split.train_sources, split.select_buckets, STOP_CAP, 2)
        model = SupervisedModel.fit(
            schema,
            schema.encode(fit_x, fit_c),
            fit_y,
            schema.encode(stop_x, stop_c),
            stop_y,
            model_version=name.replace(".", "_")[:64],
            parameters=SupervisedParameters(n_jobs=8),
            description=f"{name}: FIT buckets {split.fit_buckets}, early stopping on SELECT",
        )
        del stop_x, stop_c
    arms = (
        [Percentile(fit_x[fit_y == 0], "iforest"), Percentile(fit_x[fit_y == 0], "autoencoder")]
        if hybrid
        else []
    )
    del fit_x, fit_c

    def xgb_score(x: NDArray[np.float32], c: NDArray[np.str_]) -> NDArray[np.float64]:
        return model.predict_proba(schema.encode(x, c))

    width = 1 + len(arms)

    def all_scores(x: NDArray[np.float32], c: NDArray[np.str_]) -> NDArray[np.float64]:
        return np.stack([xgb_score(x, c), *(arm.raw(x) for arm in arms)], axis=1).ravel()

    scorer = all_scores if hybrid else xgb_score
    select, select_y, select_f = _scores(split.train_sources, split.select_buckets, scorer)
    test, test_y, test_f = _scores(split.test_sources, split.test_buckets, scorer)
    report: dict[str, Any] = {
        "experiment": name,
        "at": datetime.now(UTC).isoformat(),
        "dataset": dataset,
        "train_sources": [s.name for s in split.train_sources],
        "test_sources": [s.name for s in split.test_sources],
        "buckets": {
            "fit": [split.fit_buckets.start, split.fit_buckets.stop],
            "select": [split.select_buckets.start, split.select_buckets.stop],
            "test": None
            if split.test_buckets is None
            else [split.test_buckets.start, split.test_buckets.stop],
        },
        "fit_rows_sampled": len(fit_y),
        "fit_families": {
            str(k): int(v) for k, v in zip(*np.unique(fit_f, return_counts=True), strict=True)
        },
        "select_rows": len(select_y),
        "model": model.metadata.model_dump(mode="json", by_alias=True, exclude={"schema_"}),
        "top_features": model.importance(),
    }
    s_xgb, t_xgb = select[0::width], test[0::width]
    report["variants"] = {}

    def record(
        variant: str,
        s_scores: NDArray[np.float64],
        t_scores: NDArray[np.float64],
        objective: Literal["f1", "recall"] = "f1",
    ) -> float:
        point = select_operating_point(s_scores, select_y, objective=objective)
        report["variants"][variant] = {
            "select_operating_point": point.model_dump(),
            "test": metrics(t_scores, test_y, test_f, point.threshold),
        }
        return point.threshold

    # Operating points declared before any TEST result was read (see the module docstring):
    # OP-F1 maximizes SELECT F1 within the targets; OP-R spends the SELECT FPR budget on
    # recall. The OR hybrid keeps the OP-F1 classifier threshold and lets the anomaly arm
    # flag the top 1 % of benign SELECT isolation (its own fixed false-positive budget).
    t_f1 = record("xgboost", s_xgb, t_xgb)
    if reuse is None:
        model = model.with_operating_point(select_operating_point(s_xgb, select_y, objective="f1"))
    record("xgboost.max_recall", s_xgb, t_xgb, "recall")
    if dataset == "cse_cic_ids2018":
        # Secondary, labelled view: "Infilteration" rows largely repeat benign feature rows
        # exactly (see the label_conflicts report); the threshold is the same OP-F1.
        kept = test_f != "Infilteration"
        report["variants"]["xgboost.excluding_infilteration"] = {
            "note": "secondary view; the primary result above includes every row",
            "test": metrics(t_xgb[kept], test_y[kept], test_f[kept], t_f1),
        }
    for number, arm in enumerate(arms, start=1):
        s_raw, t_raw = select[number::width], test[number::width]
        arm.calibrate(s_raw[select_y == 0])
        s_pct, t_pct = arm.percentile(s_raw), arm.percentile(t_raw)
        budget = 0.99
        s_or = np.maximum(s_xgb / t_f1, s_pct / budget)
        t_or = np.maximum(t_xgb / t_f1, t_pct / budget)
        report["variants"][f"xgboost_or_{arm.kind}"] = {
            "rule": f"p_xgb >= {t_f1} or benign-percentile >= {budget}",
            "select": metrics(s_or, select_y, select_f, 1.0),
            "test": metrics(t_or, test_y, test_f, 1.0),
        }
        record(f"{arm.kind}_only", s_pct, t_pct)
    rows = schema.encode(*_first_rows(split.test_sources[0]))
    report["single_row_latency_ms"] = model.latency_ms(rows)
    report["seconds"] = round(time.perf_counter() - started, 1)
    if reuse is None:
        model_path.parent.mkdir(parents=True, exist_ok=True)
        model_path.write_bytes(model.to_bytes())
    return report


def _first_rows(source: Source) -> tuple[NDArray[np.float32], NDArray[np.str_]]:
    with np.load(cached(source)) as data:
        return data["numeric"][:2000], data["categorical"][:2000]


def label_conflicts(sources: Sequence[Source]) -> dict[str, Any]:
    """Per family: the share of rows whose exact features also occur labelled benign."""
    hashes, families, labels = [], [], []
    for source in sources:
        with np.load(cached(source)) as data:
            hashes.append(row_hashes(data["numeric"].astype(np.float64), data["categorical"]))
            families.append(data["family"])
            labels.append(data["binary"])
    h, f, y = np.concatenate(hashes), np.concatenate(families), np.concatenate(labels)
    benign = np.unique(h[y == 0])
    shared = np.isin(h, benign)
    return {
        "method": "seeded 64-bit hash of exact feature values; benign = binary label 0",
        "families": {
            str(name): {
                "rows": int(np.sum(f == name)),
                "share_identical_to_a_benign_row": float(shared[f == name].mean()),
            }
            for name in np.unique(f[y == 1])
        },
    }


EXPERIMENTS: Final[dict[str, tuple[Split, bool, str | None]]] = {
    "nsl_kdd.standard": (
        Split(NSL[:1], NSL[:1], range(0, 60), range(60, 80), range(80, 100)),
        True,
        None,
    ),
    "nsl_kdd.official_test": (
        Split(NSL[:1], NSL[1:], range(0, 80), range(80, 100), None),
        True,
        None,
    ),
    "cicids2017.standard": (
        Split(CIC, CIC, range(0, 60), range(60, 80), range(80, 100)),
        True,
        None,
    ),
    "cicids2017.temporal": (
        Split(CIC[:3], CIC[3:], range(0, 80), range(80, 100), None),
        True,
        None,
    ),
    "cse_cic_ids2018.standard": (
        Split(CSE, CSE, range(0, 60), range(60, 80), range(80, 100)),
        False,
        None,
    ),
    "cicids2017_to_cse_cic_ids2018": (
        Split(CIC, CSE, range(0, 60), range(60, 80), None),
        False,
        "cicids2017.standard",
    ),
}


CONFLICT_REPORTS: Final = ("cse_cic_ids2018.label_conflicts", "cicids2017.label_conflicts")


def main(argv: Sequence[str] | None = None) -> int:
    """Run the named experiments (default: all) and write one JSON report each."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("experiments", nargs="*", help=f"any of {', '.join(EXPERIMENTS)}")
    names = parser.parse_args(argv).experiments or list(EXPERIMENTS)
    unknown = sorted(set(names) - set(EXPERIMENTS) - set(CONFLICT_REPORTS))
    if unknown:
        parser.error(f"unknown experiments: {', '.join(unknown)}")
    for name in names:
        if name.endswith(".label_conflicts"):
            sources = {"cse_cic_ids2018": CSE, "cicids2017": CIC}[name.split(".")[0]]
            document = label_conflicts(sources)
            text = json.dumps(document, indent=2, sort_keys=True)
            (OUT / f"{name}.json").write_text(text + "\n")
            print(name, json.dumps(document), flush=True)  # noqa: T201
            continue
        split, hybrid, reuse = EXPERIMENTS[name]
        print(f"{name}: running", flush=True)  # noqa: T201
        report = evaluate(name, split, hybrid=hybrid, reuse=reuse)
        path = OUT / f"{name}.json"
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(report, indent=2, sort_keys=True, allow_nan=False) + "\n")
        summary = {
            v: {k: r["test"][k] for k in ("recall", "fpr", "f1", "accuracy", "targets_met")}
            for v, r in report["variants"].items()
        }
        print(name, json.dumps(summary), flush=True)  # noqa: T201
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
