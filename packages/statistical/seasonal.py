"""Seasonal statistics of entity windows: the same hour of the week (Step 2.21-b).

``entity-seasonal-v1`` is the statistical detector of feature set 5.0. A university's
traffic has a weekly rhythm (lectures, nights, weekends), so an entity's window at ``t``
is compared with its own complete windows around the same time in earlier weeks, not with
the last hour: a lecture hall's busy Monday morning is ordinary next to earlier Monday
mornings, and a busy Sunday night is not.

For each selected volume feature::

    z = max(0, x - median) / max(1.4826 * MAD, floor, relative * median)

over the reference, capped at ``z_saturation``; the feature's score rises linearly from
``z_threshold`` to saturation, and the detector's score is the highest feature score.
Only rises count: a quiet hour is not evidence of an attack (the per-event detector
counts both directions). Fewer than ``min_history`` reference windows is warm-up
(``insufficient_history``), never a score of zero that means normal.

Pure and deterministic: the same window and reference give the same result whatever the
order the reference was read in.
"""

import hashlib
import json
import math
import statistics
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Final

from packages.config import SeasonalSettings
from packages.features.windows import FEATURES_BY_NAME_V5
from packages.statistical.result import (
    SEASONAL_VERSION,
    FeatureDeviation,
    SeasonalPolicy,
    StatisticalEvaluation,
)

SEASONAL_FEATURES: Final = (
    "out_flows_5m",
    "out_peers_5m",
    "out_bytes_5m",
    "out_failed_5m",
    "out_flows_1h",
    "out_external_bytes_1h",
    "in_flows_5m",
    "in_sources_5m",
    "in_bytes_5m",
    "dns_flows_5m",
)
"""The volume features compared (counts, distinct counts and byte sums of set 5.0)."""
MAD_SCALE: Final = 1.4826
"""MAD of a normal distribution times this is its standard deviation."""
WEEK: Final = timedelta(days=7)


def _window_seconds(name: str) -> int:
    window = FEATURES_BY_NAME_V5[name].aggregation_window
    if window is None:  # pragma: no cover - every seasonal feature is windowed
        raise ValueError(f"{name} has no aggregation window")
    return int(window.total_seconds())


def policy_of(settings: SeasonalSettings) -> SeasonalPolicy:
    """The policy of validated ``STATISTICAL_SEASON_*`` settings."""
    return SeasonalPolicy(
        weeks=settings.statistical_season_weeks,
        margin_minutes=settings.statistical_season_margin_minutes,
        min_history=settings.statistical_season_min_history,
        max_samples=settings.statistical_season_max_samples,
        z_threshold=settings.statistical_season_z_threshold,
        z_saturation=settings.statistical_season_z_saturation,
        min_scale=settings.statistical_season_min_scale,
        min_byte_scale=settings.statistical_season_min_byte_scale,
        relative_scale=settings.statistical_season_relative_scale,
        top_features=settings.statistical_season_top_features,
    )


def reference_slots(at: datetime, policy: SeasonalPolicy) -> tuple[tuple[datetime, datetime], ...]:
    """The ``(start, end]`` ranges of the reference of a window at ``at``, newest first."""
    margin = timedelta(minutes=policy.margin_minutes)
    return tuple(
        (at - week * WEEK - margin, at - week * WEEK + margin)
        for week in range(1, policy.weeks + 1)
    )


@dataclass(frozen=True, slots=True)
class SeasonalSample:
    """One earlier complete window of the entity: when, and its feature values."""

    as_of: datetime
    features: Mapping[str, int | float]


def select_reference(
    at: datetime, samples: Sequence[SeasonalSample], policy: SeasonalPolicy
) -> tuple[SeasonalSample, ...]:
    """The samples inside the reference slots, one per time, at most ``max_samples``.

    Independent of input order: a time seen twice keeps one sample (two different values
    at the same time are an integrity error). Each slot keeps its newest
    ``max_samples // weeks`` (at least one), so a slot can never crowd the others out.
    """
    slots = reference_slots(at, policy)
    by_time: dict[datetime, SeasonalSample] = {}
    for sample in samples:
        if not any(start < sample.as_of <= end for start, end in slots):
            continue
        previous = by_time.get(sample.as_of)
        if previous is not None and dict(previous.features) != dict(sample.features):
            raise ValueError("two different reference windows at one time")
        by_time[sample.as_of] = sample
    per_slot = max(1, policy.max_samples // policy.weeks)
    chosen: list[SeasonalSample] = []
    for start, end in slots:
        inside = sorted(
            (sample for moment, sample in by_time.items() if start < moment <= end),
            key=lambda item: item.as_of,
        )
        chosen.extend(inside[-per_slot:])
    chosen.sort(key=lambda item: item.as_of)
    return tuple(chosen[-policy.max_samples :])


def _median(values: Sequence[float]) -> float:
    return float(statistics.median(values))


def deviation(
    name: str, current: float, values: Sequence[float], policy: SeasonalPolicy
) -> FeatureDeviation:
    """One feature's upward deviation from its seasonal reference."""
    centre = _median(values)
    spread = MAD_SCALE * _median([abs(value - centre) for value in values])
    floor = policy.min_byte_scale if FEATURES_BY_NAME_V5[name].unit == "bytes" else policy.min_scale
    scale = max(spread, floor, centre * policy.relative_scale)
    z = min(max(0.0, current - centre) / scale, policy.z_saturation)
    span = policy.z_saturation - policy.z_threshold
    score = min(1.0, max(0.0, (z - policy.z_threshold) / span))
    return FeatureDeviation(
        feature=name,
        window_seconds=_window_seconds(name),
        baseline_mean=centre,
        baseline_stddev=spread,
        effective_scale=scale,
        z_score=z,
        score=score,
        reason="saturated_deviation"
        if z >= policy.z_saturation
        else "deviation"
        if score
        else "within_baseline",
        scale_floored=scale > spread,
    )


def _fingerprint(reference: Sequence[SeasonalSample]) -> str:
    rows = [
        [sample.as_of.isoformat(), [float(sample.features[name]) for name in SEASONAL_FEATURES]]
        for sample in reference
    ]
    return hashlib.sha256(
        json.dumps(rows, separators=(",", ":"), allow_nan=False).encode()
    ).hexdigest()


def score(
    at: datetime,
    features: Mapping[str, int | float],
    samples: Sequence[SeasonalSample],
    policy: SeasonalPolicy,
) -> StatisticalEvaluation:
    """Score a window's ``features`` at ``at`` against the entity's earlier ``samples``.

    Raises:
        ValueError: A value is missing or not finite, or the reference is inconsistent.
    """
    for name in SEASONAL_FEATURES:
        if name not in features or not math.isfinite(float(features[name])):
            raise ValueError("seasonal features missing or not finite")
    reference = select_reference(at, samples, policy)
    for sample in reference:
        if any(
            name not in sample.features or not math.isfinite(float(sample.features[name]))
            for name in SEASONAL_FEATURES
        ):
            raise ValueError("a reference window lacks a seasonal feature")
    common = {
        "algorithm_version": SEASONAL_VERSION,
        "policy_fingerprint": policy.fingerprint(),
        "policy": policy,
        "baseline_fingerprint": _fingerprint(reference),
        "history_size": len(reference),
        "baseline_start": reference[0].as_of if reference else None,
        "baseline_end": reference[-1].as_of if reference else None,
    }
    if len(reference) < policy.min_history:
        return StatisticalEvaluation.model_validate(
            {
                **common,
                "statistical_anomaly_score": 0,
                "insufficient_history": True,
                "reason": "insufficient_history",
                "top_features": (),
                "deviations": (),
            }
        )
    deviations = tuple(
        deviation(
            name,
            float(features[name]),
            [float(sample.features[name]) for sample in reference],
            policy,
        )
        for name in SEASONAL_FEATURES
    )
    best = max(item.score for item in deviations)
    top = tuple(
        item.feature
        for item in sorted(deviations, key=lambda item: (-item.score, -item.z_score, item.feature))
        if item.score > 0
    )[: policy.top_features]
    return StatisticalEvaluation.model_validate(
        {
            **common,
            "statistical_anomaly_score": best,
            "insufficient_history": False,
            "reason": "deviation" if best else "within_baseline",
            "top_features": top,
            "deviations": deviations,
        }
    )
