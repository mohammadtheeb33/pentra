"""Pure, bounded host baselines with explicit event-time and knowledge-time cutoffs."""

import hashlib
import json
import math
from collections.abc import Sequence
from datetime import UTC, datetime, timedelta
from typing import Final, TypedDict

from pydantic import ValidationError

from packages.config import StatisticalSettings
from packages.detection.errors import InvalidFeatureError
from packages.features import FEATURE_SET_VERSION, MAX_AGGREGATION_WINDOW, FeatureVector
from packages.features.catalog import FEATURE_CATALOG
from packages.statistical.errors import BaselineIntegrityError
from packages.statistical.result import STATISTICAL_VERSION, FeatureDeviation, StatisticalEvaluation

NUMERIC_FEATURES: Final = tuple(
    spec for spec in FEATURE_CATALOG if spec.aggregation_window is not None
)
EPOCH: Final = datetime(1970, 1, 1, tzinfo=UTC)
POLICY_FIELDS: Final = (
    "statistical_history_seconds",
    "statistical_min_history",
    "statistical_max_samples",
    "statistical_z_threshold",
    "statistical_z_saturation",
    "statistical_min_scale",
    "statistical_min_byte_scale",
    "statistical_relative_scale",
    "statistical_top_features",
)


class _BaselineSummary(TypedDict):
    policy_fingerprint: str
    baseline_fingerprint: str
    history_size: int
    baseline_start: datetime | None
    baseline_end: datetime | None


def checked_vector(vector: FeatureVector) -> FeatureVector:
    """Revalidate canonical input, including unchecked copies and float64 conversion."""
    if not isinstance(vector, FeatureVector):
        raise InvalidFeatureError("statistical scoring requires a canonical FeatureVector")
    try:
        checked = FeatureVector.model_validate(vector.model_dump(warnings=False))
        if not all(math.isfinite(value) for value in checked.as_array()):
            raise ValueError("non-finite value")
    except (ValidationError, ValueError, TypeError, OverflowError):
        raise InvalidFeatureError("invalid or non-finite statistical feature vector") from None
    return checked


def _fingerprint(value: object) -> str:
    return hashlib.sha256(
        json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()
    ).hexdigest()


class StatisticalDetector:
    """Compare 12 count/rate features to earlier non-overlapping samples of the same host.

    A population mean/stddev describes the selected rolling history. The scale has an
    absolute and mean-relative floor. Absolute z-scores map linearly from a configured
    deadband to saturation; the largest feature score is the statistical detector score.
    This is neither a probability nor fusion with another detector.
    """

    def __init__(self, settings: StatisticalSettings) -> None:
        self.settings = StatisticalSettings.model_validate(settings.model_dump())
        if settings.statistical_history_seconds < (
            settings.statistical_min_history * MAX_AGGREGATION_WINDOW.total_seconds()
        ):
            raise ValueError("statistical history window cannot contain the minimum spaced samples")
        self.policy_fingerprint = _fingerprint(
            {
                "algorithm": STATISTICAL_VERSION,
                "schema": FEATURE_SET_VERSION,
                **{name: getattr(settings, name) for name in POLICY_FIELDS},
            }
        )

    def select_history(
        self, current: FeatureVector, history: Sequence[FeatureVector]
    ) -> tuple[FeatureVector, ...]:
        """Select recent samples independently of input ordering, arrival or replay order.

        One latest eligible point per UTC five-minute bucket bounds density. A backwards
        greedy pass also enforces five minutes between actual observations, so adjacent
        buckets cannot admit overlapping windows. The current window is never sampled.
        """
        current = checked_vector(current)
        since = current.as_of - timedelta(seconds=self.settings.statistical_history_seconds)
        cutoff = current.as_of - MAX_AGGREGATION_WINDOW
        buckets: dict[int, FeatureVector] = {}
        for candidate in history:
            if not isinstance(candidate, FeatureVector):
                raise BaselineIntegrityError("baseline history contains a non-vector")
            if (
                candidate.host_id != current.host_id
                or candidate.feature_set_version != current.feature_set_version
            ):
                continue
            try:
                point = candidate.observation
                if not (since <= point.as_of <= cutoff and point.known_at < current.known_at):
                    continue
                candidate = checked_vector(candidate)
            except (InvalidFeatureError, ValidationError, TypeError, ValueError):
                raise BaselineIntegrityError(
                    "baseline contains invalid historical features"
                ) from None
            bucket = (candidate.as_of - EPOCH) // MAX_AGGREGATION_WINDOW
            previous = buckets.get(bucket)
            position = (candidate.as_of, candidate.known_at)
            if previous is None or position > (previous.as_of, previous.known_at):
                buckets[bucket] = candidate
            elif position == (previous.as_of, previous.known_at) and candidate != previous:
                raise BaselineIntegrityError("conflicting historical observation")
        selected: list[FeatureVector] = []
        for bucket in sorted(buckets, reverse=True)[: 2 * self.settings.statistical_max_samples]:
            observation = buckets[bucket]
            if observation.as_of <= cutoff:
                selected.append(observation)
                cutoff = observation.as_of - MAX_AGGREGATION_WINDOW
                if len(selected) == self.settings.statistical_max_samples:
                    break
        return tuple(reversed(selected))

    def score(
        self, current: FeatureVector, history: Sequence[FeatureVector]
    ) -> StatisticalEvaluation:
        """Score validated current features using only causally earlier selected history."""
        current = checked_vector(current)
        selected = self.select_history(current, history)
        fingerprint = _fingerprint([point.model_dump(mode="json") for point in selected])
        common: _BaselineSummary = {
            "policy_fingerprint": self.policy_fingerprint,
            "baseline_fingerprint": fingerprint,
            "history_size": len(selected),
            "baseline_start": selected[0].as_of if selected else None,
            "baseline_end": selected[-1].as_of if selected else None,
        }
        if len(selected) < self.settings.statistical_min_history:
            return StatisticalEvaluation(
                **common,
                statistical_anomaly_score=0,
                insufficient_history=True,
                reason="insufficient_history",
                top_features=(),
                deviations=(),
            )
        deviations = tuple(
            self._deviation(
                spec.name,
                spec.unit == "bytes",
                int(spec.aggregation_window.total_seconds()),
                float(getattr(current, spec.name)),
                [float(getattr(point, spec.name)) for point in selected],
            )
            for spec in NUMERIC_FEATURES
            if spec.aggregation_window is not None
        )
        score = max(item.score for item in deviations)
        top = tuple(
            item.feature
            for item in sorted(
                deviations, key=lambda item: (-item.score, -item.z_score, item.feature)
            )
            if item.score > 0
        )[: self.settings.statistical_top_features]
        return StatisticalEvaluation(
            **common,
            statistical_anomaly_score=score,
            insufficient_history=False,
            reason="deviation" if score else "within_baseline",
            top_features=top,
            deviations=deviations,
        )

    def _deviation(
        self, name: str, is_bytes: bool, window: int, current: float, values: list[float]
    ) -> FeatureDeviation:
        # Normalize before summing/squaring to avoid overflow on large finite counters.
        magnitude = max(max(values), 1.0)
        scaled = [value / magnitude for value in values]
        mean_scaled = math.fsum(value / len(scaled) for value in scaled)
        variance_scaled = math.fsum((value - mean_scaled) ** 2 / len(scaled) for value in scaled)
        mean = min(mean_scaled, 1.0) * magnitude
        stddev = math.sqrt(variance_scaled) * magnitude
        absolute = (
            self.settings.statistical_min_byte_scale
            if is_bytes
            else self.settings.statistical_min_scale
        )
        scale = max(stddev, absolute, mean * self.settings.statistical_relative_scale)
        saturation = self.settings.statistical_z_saturation
        # Infinite division from huge deviation / tiny scale saturates to a finite z.
        z = min(abs(current - mean) / scale, saturation)
        threshold = self.settings.statistical_z_threshold
        score = min(1.0, max(0.0, (z - threshold) / (saturation - threshold)))
        return FeatureDeviation(
            feature=name,
            window_seconds=window,
            baseline_mean=mean,
            baseline_stddev=stddev,
            effective_scale=scale,
            z_score=z,
            score=score,
            reason=(
                "saturated_deviation"
                if z >= saturation
                else "deviation"
                if score
                else "within_baseline"
            ),
            scale_floored=scale > stddev,
        )
