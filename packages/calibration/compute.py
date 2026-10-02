"""Calibrate response tiers against labelled final anomaly scores (pure, deterministic).

For each tier the threshold is the lowest score ``t`` such that the one-sided
Clopper-Pearson upper bound on the false-positive rate, ``P(score >= t | benign)``, is at
most the tier's target. False positives only fall as ``t`` rises, and the bound only
rises with them, so the feasible thresholds form an interval and the search is binary.

Nothing here decides; it measures. Too few benign observations make a strict target
unreachable instead of passing it by luck, and a more disruptive tier is never given a
lower threshold than a less disruptive one.
"""

import hashlib
import math
from collections.abc import Mapping, Sequence
from typing import Literal

import numpy as np
from pydantic import JsonValue
from scipy.stats import beta

from packages.calibration.contracts import (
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
    """Fingerprint of the labelled scores (order-independent)."""
    rows = sorted((str(s.event_id), s.label, repr(float(s.score))) for s in samples)
    return hashlib.sha256(canonical_json(rows).encode()).hexdigest()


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
    benign = np.sort(np.asarray([s.score for s in samples if s.label == "benign"], dtype=float))
    malicious = np.asarray([s.score for s in samples if s.label == "malicious"], dtype=float)
    enough = len(benign) >= targets.min_benign and len(malicious) >= targets.min_malicious
    tiers: dict[ResponseTier, TierCalibration] = {}
    floor = 0.0
    for tier in RESPONSE_TIERS:
        target = targets.max_false_positive_rate[tier]
        blocked_below = math.isinf(floor)
        threshold = (
            _threshold(benign, target, targets.confidence) if enough and not blocked_below else None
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
    reason: Literal[
        "calibrated", "insufficient_samples", "target_unreachable", "lower_tier_uncalibrated"
    ],
) -> TierCalibration:
    cut = threshold if threshold is not None else math.inf
    false_positives = _false_positives(benign, cut)
    true_positives = int(np.count_nonzero(malicious >= cut))
    return TierCalibration(
        tier=tier,
        target_false_positive_rate=target,
        threshold=threshold,
        reason=reason,
        benign=len(benign),
        false_positives=false_positives,
        false_positive_rate=false_positives / len(benign) if len(benign) else 0.0,
        false_positive_rate_upper=false_positive_rate_upper(
            false_positives, len(benign), confidence
        ),
        malicious=len(malicious),
        true_positives=true_positives,
        recall=true_positives / len(malicious) if len(malicious) else 0.0,
    )
