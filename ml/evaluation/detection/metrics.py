"""Measures on frozen scores: confusion, rates, AUCs, intervals and operating points.

ROC-AUC and PR-AUC accept per-row weights so a bootstrap resample is a weight vector over
one fixed sort order (O(n) per resample instead of a sort). Both equal scikit-learn's
``roc_auc_score`` and ``average_precision_score`` (with ``sample_weight``), which a test
checks.
"""

import math
from collections.abc import Iterator, Mapping, Sequence
from dataclasses import dataclass
from typing import Final

import numpy as np
from numpy.typing import NDArray
from pydantic import BaseModel, ConfigDict
from scipy.stats import norm

BOOTSTRAP_SEED: Final = 20261005
BOOTSTRAP_RESAMPLES: Final = 200
Z95: Final = float(norm.ppf(0.975))

FloatArray = NDArray[np.float64]
IntArray = NDArray[np.int64]


class Interval(BaseModel):
    """A 95 % interval."""

    model_config = ConfigDict(frozen=True, extra="forbid")
    low: float
    high: float
    method: str


class Confusion(BaseModel):
    """Counts at one threshold (positive = malicious, flagged = score ≥ threshold)."""

    model_config = ConfigDict(frozen=True, extra="forbid")
    tp: int
    fp: int
    tn: int
    fn: int


class PointMetrics(BaseModel):
    """Every measure of one detector at one operating point on one partition."""

    model_config = ConfigDict(frozen=True, extra="forbid")
    operating_point: str
    threshold: float | None
    confusion: Confusion
    precision: float
    recall: float
    f1: float
    false_positive_rate: float | None
    flagged_ratio: float
    precision_ci: Interval | None = None
    recall_ci: Interval | None = None
    fpr_ci: Interval | None = None
    f1_ci: Interval | None = None
    family_recall: dict[str, float] = {}
    family_counts: dict[str, int] = {}


class ScoreSummary(BaseModel):
    """Distribution of scores of one class."""

    model_config = ConfigDict(frozen=True, extra="forbid")
    count: int
    minimum: float | None
    p50: float | None
    p95: float | None
    p99: float | None
    maximum: float | None


class DetectorReport(BaseModel):
    """One detector on one partition: threshold-free and per-operating-point measures."""

    model_config = ConfigDict(frozen=True, extra="forbid")
    detector: str
    rows: int
    scored: int
    abstained_benign: int
    abstained_malicious: int
    prevalence: float
    roc_auc: float | None
    pr_auc: float | None
    roc_auc_ci: Interval | None = None
    pr_auc_ci: Interval | None = None
    benign_scores: ScoreSummary
    malicious_scores: ScoreSummary
    points: tuple[PointMetrics, ...]
    conservative_recall: dict[str, float] = {}
    """Recall per operating point counting abstained malicious rows as misses."""


def confusion(truth: NDArray[np.int8], flagged: NDArray[np.bool_]) -> Confusion:
    """Confusion counts of 0/1 ``truth`` against boolean ``flagged``."""
    positive = truth == 1
    return Confusion(
        tp=int(np.count_nonzero(flagged & positive)),
        fp=int(np.count_nonzero(flagged & ~positive)),
        tn=int(np.count_nonzero(~flagged & ~positive)),
        fn=int(np.count_nonzero(~flagged & positive)),
    )


def rates(counts: Confusion) -> tuple[float, float, float, float | None]:
    """Precision, recall, F1 (0 when undefined) and FPR (None without negatives)."""
    precision = counts.tp / (counts.tp + counts.fp) if counts.tp + counts.fp else 0.0
    recall = counts.tp / (counts.tp + counts.fn) if counts.tp + counts.fn else 0.0
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
    negatives = counts.fp + counts.tn
    return precision, recall, f1, (counts.fp / negatives if negatives else None)


def wilson(successes: int, trials: int) -> Interval | None:
    """Wilson score 95 % interval of a proportion (None without trials)."""
    if trials <= 0:
        return None
    p = successes / trials
    denominator = 1 + Z95**2 / trials
    centre = (p + Z95**2 / (2 * trials)) / denominator
    half = Z95 * math.sqrt(p * (1 - p) / trials + Z95**2 / (4 * trials**2)) / denominator
    return Interval(low=max(0.0, centre - half), high=min(1.0, centre + half), method="wilson")


@dataclass(frozen=True, slots=True)
class Ranked:
    """Scores grouped into distinct values (ascending) for weighted rank measures."""

    bins: IntArray
    """Bin of each row (0 = lowest distinct score)."""
    count: int
    truth: NDArray[np.int8]


def ranked(scores: FloatArray, truth: NDArray[np.int8]) -> Ranked:
    """Group ``scores`` once; every weighted AUC below reuses it."""
    _, bins = np.unique(scores, return_inverse=True)
    return Ranked(bins.astype(np.int64), int(bins.max()) + 1 if len(bins) else 0, truth)


def _class_weights(r: Ranked, weights: FloatArray) -> tuple[FloatArray, FloatArray]:
    positive = np.bincount(r.bins, weights=weights * (r.truth == 1), minlength=r.count)
    negative = np.bincount(r.bins, weights=weights * (r.truth == 0), minlength=r.count)
    return positive.astype(np.float64), negative.astype(np.float64)


def roc_auc(r: Ranked, weights: FloatArray | None = None) -> float | None:
    """Weighted Mann-Whitney ROC-AUC with half credit for ties (None without both classes)."""
    w = np.ones(len(r.bins)) if weights is None else weights
    positive, negative = _class_weights(r, w)
    total_positive, total_negative = positive.sum(), negative.sum()
    if total_positive <= 0 or total_negative <= 0:
        return None
    below = np.cumsum(negative) - negative
    return float(np.sum(positive * (below + 0.5 * negative)) / (total_positive * total_negative))


def pr_auc(r: Ranked, weights: FloatArray | None = None) -> float | None:
    """Weighted average precision (scikit-learn's step definition; None without positives)."""
    w = np.ones(len(r.bins)) if weights is None else weights
    positive, negative = _class_weights(r, w)
    total_positive = positive.sum()
    if total_positive <= 0:
        return None
    tp = np.cumsum(positive[::-1])
    fp = np.cumsum(negative[::-1])
    keep = (tp + fp) > 0
    precision = np.where(keep, tp / np.where(keep, tp + fp, 1), 0.0)
    recall = tp / total_positive
    steps = np.diff(np.concatenate([[0.0], recall]))
    return float(np.sum(steps * precision))


def bootstrap_weights(
    truth: NDArray[np.int8],
    blocks: IntArray | None,
    resamples: int,
    seed: int,
) -> Iterator[FloatArray]:
    """Resampling weights, one array at a time.

    Whole blocks are drawn with replacement, or rows stratified by class. Only one weight
    vector exists at a time, so memory stays proportional to the rows.
    """
    rng = np.random.default_rng(seed)
    if blocks is not None:
        labels, inverse = np.unique(blocks, return_inverse=True)
    for _ in range(resamples):
        if blocks is not None:
            drawn = np.bincount(rng.integers(0, len(labels), len(labels)), minlength=len(labels))
            yield drawn[inverse].astype(np.float64)
        else:
            weights = np.zeros(len(truth), dtype=np.float64)
            for value in (0, 1):
                members = np.flatnonzero(truth == value)
                if len(members):
                    weights[members] = rng.multinomial(
                        len(members), np.full(len(members), 1 / len(members))
                    )
            yield weights


def weighted_f1(weights: FloatArray, flagged: NDArray[np.bool_], truth: NDArray[np.int8]) -> float:
    """F1 of ``flagged`` with per-row ``weights`` (a bootstrap resample)."""
    positive = truth == 1
    tp = float(np.sum(weights[flagged & positive]))
    fp = float(np.sum(weights[flagged & ~positive]))
    fn = float(np.sum(weights[~flagged & positive]))
    return 2 * tp / (2 * tp + fp + fn) if tp else 0.0


def flags(scores: FloatArray, threshold: float | None, *, strict: bool) -> NDArray[np.bool_]:
    """Rows flagged at ``threshold`` (``strict``: score > t, otherwise score ≥ t)."""
    if threshold is None:
        return np.zeros(len(scores), dtype=np.bool_)
    return np.asarray(scores > threshold if strict else scores >= threshold, dtype=np.bool_)


def _percentile(values: Sequence[float | None], method: str) -> Interval | None:
    finite = [value for value in values if value is not None and math.isfinite(value)]
    if not finite:
        return None
    low, high = np.percentile(finite, [2.5, 97.5])
    return Interval(low=float(low), high=float(high), method=method)


def max_f1_threshold(scores: FloatArray, truth: NDArray[np.int8]) -> float | None:
    """The OP-B rule: the threshold t (flag score ≥ t) maximizing F1; ties → higher t.

    Candidates are the distinct scores. Returns None without positives.
    """
    if not np.any(truth == 1):
        return None
    order = np.argsort(-scores, kind="stable")
    sorted_scores, sorted_truth = scores[order], truth[order]
    distinct = np.flatnonzero(np.diff(sorted_scores, append=-np.inf) != 0)
    tp = np.cumsum(sorted_truth == 1)[distinct]
    flagged = distinct + 1
    positives = int(np.count_nonzero(truth == 1))
    f1 = 2 * tp / (flagged + positives)
    best = float(f1.max())
    # Highest threshold among the best: the first best index in descending order.
    index = int(np.flatnonzero(f1 == best)[0])
    return float(sorted_scores[distinct[index]])


def summarize_scores(values: FloatArray) -> ScoreSummary:
    """Distribution summary (None values when empty)."""
    if not len(values):
        return ScoreSummary(count=0, minimum=None, p50=None, p95=None, p99=None, maximum=None)
    p50, p95, p99 = np.quantile(values, [0.5, 0.95, 0.99])
    return ScoreSummary(
        count=len(values),
        minimum=float(values.min()),
        p50=float(p50),
        p95=float(p95),
        p99=float(p99),
        maximum=float(values.max()),
    )


def point_metrics(
    name: str,
    threshold: float | None,
    scores: FloatArray,
    truth: NDArray[np.int8],
    family: NDArray[np.str_],
    *,
    strict: bool = False,
    f1_samples: Sequence[float] | None = None,
) -> PointMetrics:
    """Measures at one threshold (``strict``: flag score > t, otherwise score ≥ t).

    ``f1_samples`` are the bootstrap F1 values of this point; when given, every interval
    is reported.
    """
    flagged = flags(scores, threshold, strict=strict)
    counts = confusion(truth, flagged)
    precision, recall, f1, fpr = rates(counts)
    family_recall: dict[str, float] = {}
    family_counts: dict[str, int] = {}
    for value in sorted(set(family[truth == 1].tolist())):
        members = (family == value) & (truth == 1)
        family_counts[value] = int(members.sum())
        family_recall[value] = float(flagged[members].mean())
    intervals = f1_samples is not None
    return PointMetrics(
        operating_point=name,
        threshold=threshold,
        confusion=counts,
        precision=precision,
        recall=recall,
        f1=f1,
        false_positive_rate=fpr,
        flagged_ratio=float(flagged.mean()) if len(flagged) else 0.0,
        precision_ci=wilson(counts.tp, counts.tp + counts.fp) if intervals else None,
        recall_ci=wilson(counts.tp, counts.tp + counts.fn) if intervals else None,
        fpr_ci=wilson(counts.fp, counts.fp + counts.tn) if intervals else None,
        f1_ci=_percentile(list(f1_samples or ()), "bootstrap-percentile") if intervals else None,
        family_recall=family_recall,
        family_counts=family_counts,
    )


def detector_report(
    detector: str,
    scores: NDArray[np.float64],
    truth: NDArray[np.int8],
    family: NDArray[np.str_],
    thresholds: Mapping[str, tuple[float | None, bool]],
    *,
    intervals: bool = False,
    blocks: IntArray | None = None,
    resamples: int = BOOTSTRAP_RESAMPLES,
    seed: int = BOOTSTRAP_SEED,
) -> DetectorReport:
    """Measure one detector; NaN scores are abstentions, kept out of every rate.

    ``thresholds`` maps an operating-point name to ``(threshold, strict)``.
    """
    scored = ~np.isnan(scores)
    s, t, f = scores[scored], truth[scored], family[scored]
    b = blocks[scored] if blocks is not None else None
    r = ranked(s, t)
    names = list(thresholds)
    masks = [flags(s, thresholds[name][0], strict=thresholds[name][1]) for name in names]
    auc_samples: list[float | None] = []
    ap_samples: list[float | None] = []
    f1_samples: dict[str, list[float]] = {name: [] for name in names}
    if intervals and len(s):
        for weights in bootstrap_weights(t, b, resamples, seed):
            auc_samples.append(roc_auc(r, weights))
            ap_samples.append(pr_auc(r, weights))
            for name, mask in zip(names, masks, strict=True):
                f1_samples[name].append(weighted_f1(weights, mask, t))
    points = tuple(
        point_metrics(
            name,
            thresholds[name][0],
            s,
            t,
            f,
            strict=thresholds[name][1],
            f1_samples=f1_samples[name] if intervals and len(s) else None,
        )
        for name in names
    )
    abstained = ~scored
    conservative: dict[str, float] = {}
    malicious_total = int(np.count_nonzero(truth == 1))
    if np.any(abstained & (truth == 1)):
        for point in points:
            conservative[point.operating_point] = (
                point.confusion.tp / malicious_total if malicious_total else 0.0
            )
    return DetectorReport(
        detector=detector,
        rows=len(scores),
        scored=int(scored.sum()),
        abstained_benign=int(np.count_nonzero(abstained & (truth == 0))),
        abstained_malicious=int(np.count_nonzero(abstained & (truth == 1))),
        prevalence=float(np.mean(truth == 1)) if len(truth) else 0.0,
        roc_auc=roc_auc(r),
        pr_auc=pr_auc(r),
        roc_auc_ci=_percentile(auc_samples, "bootstrap-percentile") if auc_samples else None,
        pr_auc_ci=_percentile(ap_samples, "bootstrap-percentile") if ap_samples else None,
        benign_scores=summarize_scores(s[t == 0]),
        malicious_scores=summarize_scores(s[t == 1]),
        points=points,
        conservative_recall=conservative,
    )
