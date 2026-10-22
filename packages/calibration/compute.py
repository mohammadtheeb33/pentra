"""Calibrate response tiers against labelled final anomaly scores (pure, deterministic).

For each tier the threshold is the lowest score ``t`` such that the one-sided
Clopper-Pearson upper bound on the false-positive rate, ``P(score >= t | benign)``, is at
most the tier's target. False positives only fall as ``t`` rises, and the bound only
rises with them, so the feasible thresholds form an interval and the search is binary.

Nothing here decides; it measures. Too few benign observations make a strict target
unreachable instead of passing it by luck, and a more disruptive tier is never given a
lower threshold than a less disruptive one.

When every sample names its independence unit (``cp-fpr-v2``), the bound is computed over
units instead of observations: a benign unit is a false positive at ``t`` when any of its
observations reaches ``t``, which is exactly when the unit's highest benign score does.
The search above then runs on the units' highest scores, and the bound counts units.
Correlated observations of one unit can no longer pass a strict target by sheer number.
"""

import hashlib
import math
from collections.abc import Mapping, Sequence
from typing import Literal

import numpy as np
from pydantic import JsonValue
from scipy.stats import beta

from packages.calibration.contracts import (
    CALIBRATION_VERSION,
    UNIT_CALIBRATION_VERSION,
    CalibrationEnvironment,
    CalibrationResult,
    CalibrationTargets,
    LabelledScore,
    LabelSource,
    TierCalibration,
    canonical_json,
)
from packages.response.contracts import RESPONSE_TIERS, ResponseTier


def false_positive_rate_upper(false_positives: int, benign: int, confidence: float) -> float:
    """One-sided Clopper-Pearson upper bound of a rate from ``false_positives`` of ``benign``."""
    if benign <= 0:
        return 1.0
    if not 0 <= false_positives <= benign:
        raise ValueError("false positives must be between 0 and the benign count")
    if false_positives == benign:
        return 1.0
    return float(beta.ppf(confidence, false_positives + 1, benign - false_positives))


def dataset_sha256(samples: Sequence[LabelledScore]) -> str:
    """Fingerprint of the labelled scores (order-independent; units count when present)."""
    rows = sorted(
        (str(s.event_id), s.label, repr(float(s.score)))
        if s.unit is None
        else (str(s.event_id), s.label, repr(float(s.score)), s.unit)
        for s in samples
    )
    return hashlib.sha256(canonical_json(rows).encode()).hexdigest()


def unit_maxima(samples: Sequence[LabelledScore]) -> np.ndarray:
    """The highest benign score of every benign unit, sorted ascending."""
    highest: dict[str, float] = {}
    for sample in samples:
        if sample.label == "benign" and sample.unit is not None:
            highest[sample.unit] = max(highest.get(sample.unit, 0.0), float(sample.score))
    return np.sort(np.asarray(list(highest.values()), dtype=float))


def calibrate(
    samples: Sequence[LabelledScore],
    targets: CalibrationTargets,
    *,
    fusion_version: str,
    model_versions: Mapping[str, JsonValue],
    environment: CalibrationEnvironment,
    label_sources: Sequence[tuple[LabelSource, str]],
) -> CalibrationResult:
    """Measure every tier's threshold on ``samples``.

    Raises:
        ValueError: If an event appears twice.
    """
    if len({sample.event_id for sample in samples}) != len(samples):
        raise ValueError("each labelled event may appear once")
    with_unit = sum(sample.unit is not None for sample in samples)
    if with_unit not in (0, len(samples)):
        raise ValueError("either every sample names its unit or none does")
    by_unit = bool(samples) and with_unit == len(samples)
    benign = np.sort(np.asarray([s.score for s in samples if s.label == "benign"], dtype=float))
    malicious = np.asarray([s.score for s in samples if s.label == "malicious"], dtype=float)
    # The population the bound is computed over: observations (v1) or units (v2).
    population = unit_maxima(samples) if by_unit else benign
    enough = len(population) >= targets.min_benign and len(malicious) >= targets.min_malicious
    tiers: dict[ResponseTier, TierCalibration] = {}
    floor = 0.0
    for tier in RESPONSE_TIERS:
        target = targets.max_false_positive_rate[tier]
        blocked_below = math.isinf(floor)
        threshold = (
            _threshold(population, target, targets.confidence)
            if enough and not blocked_below
            else None
        )
        if threshold is not None:
            threshold = max(threshold, floor)
            floor = threshold
        else:
            floor = math.inf  # a tier without a threshold leaves the stricter tiers without one
        tiers[tier] = _measure(
            tier,
            target,
            threshold,
            benign,
            malicious,
            targets.confidence,
            units=population if by_unit else None,
            reason=(
                "calibrated"
                if threshold is not None
                else "insufficient_samples"
                if not enough
                else "lower_tier_uncalibrated"
                if blocked_below
                else "target_unreachable"
            ),
        )
    return CalibrationResult(
        calibration_version=UNIT_CALIBRATION_VERSION if by_unit else CALIBRATION_VERSION,
        fusion_version=fusion_version,
        model_versions=dict(model_versions),
        environment=environment,
        label_sources=tuple(sorted(set(label_sources))),
        dataset_sha256=dataset_sha256(samples),
        benign_count=len(benign),
        malicious_count=len(malicious),
        targets=targets,
        tiers=tiers,
    )


def _false_positives(benign_sorted: np.ndarray, threshold: float) -> int:
    return int(len(benign_sorted) - np.searchsorted(benign_sorted, threshold, side="left"))


def _threshold(benign_sorted: np.ndarray, target: float, confidence: float) -> float | None:
    """The lowest score whose false-positive bound meets ``target``, or ``None``."""
    n = len(benign_sorted)
    if false_positive_rate_upper(0, n, confidence) > target:
        return None  # not even zero false positives would be convincing
    # Candidates: each benign score (``score >= candidate`` counts it) and just above the
    # highest one (no benign reaches it). The feasible set is an interval at the top.
    top = float(np.nextafter(benign_sorted[-1], np.inf)) if n else 0.0
    candidates = [*np.unique(benign_sorted).tolist(), top]
    low, high = 0, len(candidates) - 1
    while low < high:
        middle = (low + high) // 2
        bound = false_positive_rate_upper(
            _false_positives(benign_sorted, candidates[middle]), n, confidence
        )
        if bound <= target:
            high = middle
        else:
            low = middle + 1
    chosen = float(candidates[low])
    return chosen if chosen <= 1.0 else None


def _measure(
    tier: ResponseTier,
    target: float,
    threshold: float | None,
    benign: np.ndarray,
    malicious: np.ndarray,
    confidence: float,
    *,
    units: np.ndarray | None = None,
    reason: Literal[
        "calibrated", "insufficient_samples", "target_unreachable", "lower_tier_uncalibrated"
    ],
) -> TierCalibration:
    cut = threshold if threshold is not None else math.inf
    false_positives = _false_positives(benign, cut)
    true_positives = int(np.count_nonzero(malicious >= cut))
    if units is not None:
        false_units = _false_positives(units, cut)
        upper = false_positive_rate_upper(false_units, len(units), confidence)
    else:
        upper = false_positive_rate_upper(false_positives, len(benign), confidence)
    return TierCalibration(
        tier=tier,
        target_false_positive_rate=target,
        threshold=threshold,
        reason=reason,
        benign=len(benign),
        false_positives=false_positives,
        false_positive_rate=false_positives / len(benign) if len(benign) else 0.0,
        false_positive_rate_upper=upper,
        malicious=len(malicious),
        true_positives=true_positives,
        recall=true_positives / len(malicious) if len(malicious) else 0.0,
        benign_units=None if units is None else len(units),
        false_positive_units=None if units is None else false_units,
    )
