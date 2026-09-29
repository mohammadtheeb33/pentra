"""Explainability, finite scores and causal history selection using the canonical vector."""

import hashlib
import json
import math
import random
import statistics
from itertools import pairwise

import pytest
from pydantic import ValidationError

from packages.config import StatisticalSettings
from packages.detection.errors import InvalidFeatureError
from packages.features import MAX_AGGREGATION_WINDOW, FeatureVector
from packages.statistical.baseline import StatisticalDetector
from packages.statistical.errors import BaselineIntegrityError
from packages.statistical.result import StatisticalEvaluation, StatisticalPolicy
from tests.unit.statistical.samples import NOW, history, point


@pytest.fixture
def detector() -> StatisticalDetector:
    """Production defaults with isolated environment configuration."""
    return StatisticalDetector(StatisticalSettings(_env_file=None))


def test_stable_zero_variance_is_normal_and_explained(detector: StatisticalDetector) -> None:
    result = detector.score(point(), history())
    assert result.statistical_anomaly_score == 0
    assert result.history_size == 25
    assert result.insufficient_history is False
    assert result.reason == "within_baseline"
    assert len(result.deviations) == 12
    assert result.top_features == ()
    login = next(item for item in result.deviations if item.feature == "failed_logins_5m")
    assert login.baseline_mean == 2
    assert login.baseline_stddev == 0
    assert login.scale_floored
    assert login.effective_scale == 1
    assert login.window_seconds == 300


def test_sudden_spike_identifies_contributing_features(detector: StatisticalDetector) -> None:
    result = detector.score(point(failed_logins_5m=80, unique_destination_ports_5m=60), history())
    assert result.statistical_score == 1
    assert result.insufficient_history is False
    assert "failed_logins_5m" in result.top_features
    assert "unique_destination_ports_5m" in result.top_features
    assert len(result.top_features) <= 3
    assert result.reason == "deviation"
    assert all(math.isfinite(item.z_score) for item in result.deviations)


@pytest.mark.parametrize(("value", "expected"), [(2, 0), (5, 0), (8, 3 / 7), (12, 1), (80, 1)])
def test_documented_deadband_and_linear_saturation(
    detector: StatisticalDetector,
    value: int,
    expected: float,
) -> None:
    assert detector.score(point(value=value), history()).statistical_score == pytest.approx(
        expected
    )


def test_gradual_drift_adapts_and_large_jump_still_scores(detector: StatisticalDetector) -> None:
    rolling = [point(-5 * (25 - i), value=2 + i) for i in range(25)]
    gradual = detector.score(point(value=27), rolling)
    sudden = detector.score(point(value=100), rolling)
    assert gradual.statistical_score == 0
    assert sudden.statistical_score > gradual.statistical_score
    deviation = next(item for item in gradual.deviations if item.feature == "failed_logins_5m")
    assert deviation.baseline_mean == pytest.approx(statistics.mean(range(2, 27)))
    assert deviation.baseline_stddev == pytest.approx(statistics.pstdev(range(2, 27)))


@pytest.mark.parametrize("count", [0, 1, 19])
def test_missing_history_never_scores_a_spike_as_extreme(
    detector: StatisticalDetector,
    count: int,
) -> None:
    result = detector.score(point(value=1_000_000), history(count))
    assert result.statistical_score == 0
    assert result.insufficient_history
    assert result.reason == "insufficient_history"
    assert result.history_size == count
    assert result.deviations == ()


def test_minimum_history_boundary_is_explicit(detector: StatisticalDetector) -> None:
    assert detector.score(point(value=80), history(20)).statistical_score == 1


def test_host_schema_future_and_unknown_data_cannot_change_baseline(
    detector: StatisticalDetector,
) -> None:
    current = point(value=80)
    prior = history()
    expected = detector.score(current, prior)
    excluded = [
        *history(host="unrelated", value=80),
        point(5, value=80),
        current,
        point(-1, value=80),  # lies inside the current vector's five-minute window
        point(-200, value=80, known_at=NOW),  # not known strictly before the observation
        point(-300, value=80, known_at=point(1).known_at),
        point(-1500, value=80),  # outside configured rolling lookback
        point(-250).model_copy(update={"feature_set_version": "future-version"}),
        point(10).model_copy(update={"event_rate": float("nan")}),
    ]
    assert detector.score(current, [*prior, *excluded]) == expected


def test_shared_window_boundary_is_allowed_but_overlap_is_not(
    detector: StatisticalDetector,
) -> None:
    selected = detector.select_history(point(), [point(-5), point(-4.999), point(-10)])
    assert [item.as_of for item in selected] == [point(-10).as_of, point(-5).as_of]


def test_bursty_dense_observations_do_not_inflate_history(detector: StatisticalDetector) -> None:
    dense = [point(-5 - i / 1000) for i in range(1000)]
    result = detector.score(point(value=80), dense)
    assert result.history_size == 1
    assert result.insufficient_history
    chosen = detector.select_history(point(), [point(-5.01), point(-9.99), point(-10.02)])
    assert all(b.as_of - a.as_of >= MAX_AGGREGATION_WINDOW for a, b in pairwise(chosen))


def test_no_self_training_and_replay_order_is_irrelevant(detector: StatisticalDetector) -> None:
    prior = history()
    current = point(value=80)
    first = detector.score(current, prior)
    for seed in range(10):
        shuffled = [*prior, *prior, current]
        random.Random(seed).shuffle(shuffled)
        assert detector.score(current, shuffled) == first
    assert detector.score(point(), prior).statistical_score == 0


def test_calendar_features_are_excluded(detector: StatisticalDetector) -> None:
    result = detector.score(point(hour_of_day=0, day_of_week=0), history())
    assert result.statistical_score == 0
    assert {item.feature for item in result.deviations}.isdisjoint({"hour_of_day", "day_of_week"})


@pytest.mark.parametrize("value", [None, float("nan"), float("inf"), float("-inf"), "12", True])
def test_invalid_numeric_input_is_rejected_not_imputed(
    detector: StatisticalDetector, value: object
) -> None:
    current = point().model_copy(update={"event_rate": value})
    with pytest.raises(InvalidFeatureError):
        detector.score(current, history())


def test_missing_values_and_corrupt_history_fail_explicitly(detector: StatisticalDetector) -> None:
    missing = point().model_dump()
    del missing["bytes_received_5m"]
    current = FeatureVector.model_construct(**missing)
    with pytest.raises(InvalidFeatureError):
        detector.score(current, history())
    bad_history = [point(-200).model_copy(update={"bytes_sent_5m": -1}), *history()]
    with pytest.raises(BaselineIntegrityError):
        detector.score(point(), bad_history)
    with pytest.raises(BaselineIntegrityError, match="conflicting"):
        detector.score(point(), [*history(), point(-5, value=7)])


def test_large_finite_values_and_tiny_scale_stay_finite() -> None:
    detector = StatisticalDetector(
        StatisticalSettings(
            _env_file=None, statistical_min_scale=1e-300, statistical_relative_scale=0
        )
    )
    prior = [value.model_copy(update={"event_rate": 0.0}) for value in history()]
    result = detector.score(point(event_rate=1e308), prior)
    assert result.statistical_score == 1
    assert all(math.isfinite(item.z_score) for item in result.deviations)
    huge = [value.model_copy(update={"bytes_sent_5m": int(1e308)}) for value in history()]
    assert math.isfinite(detector.score(point(), huge).statistical_score)
    with pytest.raises(InvalidFeatureError):
        detector.score(point().model_copy(update={"bytes_sent_5m": 10**1000}), history())


@pytest.mark.parametrize("seed", range(10))
def test_scores_are_deterministic_bounded_and_explanations_finite(seed: int) -> None:
    rng = random.Random(seed)
    detector = StatisticalDetector(StatisticalSettings(_env_file=None))
    prior = [
        point(-5 * i, value=rng.randrange(1000), event_rate=rng.random() * 1e10)
        for i in range(1, 50)
    ]
    current = point(value=rng.randrange(10000), event_rate=rng.random() * 1e12)
    result = detector.score(current, prior)
    assert result == detector.score(current, list(reversed(prior)))
    assert 0 <= result.statistical_score <= 1
    assert all(
        math.isfinite(item.baseline_mean)
        and math.isfinite(item.baseline_stddev)
        and 0 <= item.score <= 1
        for item in result.deviations
    )


def test_policy_fingerprint_tracks_behavior_and_bounded_history() -> None:
    settings = StatisticalSettings(_env_file=None, statistical_max_samples=20)
    detector = StatisticalDetector(settings)
    result = detector.score(point(), history(100))
    assert result.history_size == 20
    assert result.baseline_start == point(-100).as_of
    assert (
        detector.policy_fingerprint
        != StatisticalDetector(
            settings.model_copy(update={"statistical_z_threshold": 4.0})
        ).policy_fingerprint
    )


def test_results_carry_the_policy_values_behind_the_fingerprint() -> None:
    """ADIS-P2-010: a stored result explains itself without the active configuration."""
    settings = StatisticalSettings(
        _env_file=None, statistical_z_threshold=2.5, statistical_min_byte_scale=512.0
    )
    detector = StatisticalDetector(settings)

    for result in (detector.score(point(), history()), detector.score(point(), history(3))):
        assert result.policy == StatisticalPolicy(
            history_seconds=settings.statistical_history_seconds,
            min_history=settings.statistical_min_history,
            max_samples=settings.statistical_max_samples,
            z_threshold=2.5,
            z_saturation=settings.statistical_z_saturation,
            min_scale=settings.statistical_min_scale,
            min_byte_scale=512.0,
            relative_scale=settings.statistical_relative_scale,
            top_features=settings.statistical_top_features,
        )
        assert result.policy.fingerprint() == result.policy_fingerprint
        assert result.model_dump(mode="json")["policy"]["z_threshold"] == 2.5


def test_storing_policy_values_keeps_the_fingerprint_and_result_ids_stable() -> None:
    settings = StatisticalSettings(_env_file=None)
    legacy = {
        "algorithm": "host-zscore-v1",
        "schema": "1.0",
        **{
            name: getattr(settings, name)
            for name in (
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
        },
    }
    expected = hashlib.sha256(
        json.dumps(legacy, sort_keys=True, separators=(",", ":")).encode()
    ).hexdigest()

    assert StatisticalDetector(settings).policy_fingerprint == expected


def test_policy_values_must_match_their_fingerprint(detector: StatisticalDetector) -> None:
    stored = detector.score(point(), history()).model_dump(mode="json")
    stored["policy"]["z_threshold"] = 99.0

    with pytest.raises(ValidationError, match="disagree with their fingerprint"):
        StatisticalEvaluation.model_validate(stored)


@pytest.mark.parametrize(
    "changes",
    [
        {"statistical_max_samples": 1},
        {"statistical_max_samples": 19},
        {"statistical_z_threshold": 10},
        {"statistical_z_saturation": float("inf")},
        {"statistical_min_scale": 0},
        {"statistical_relative_scale": -1},
    ],
)
def test_invalid_policy_is_rejected(changes: dict[str, object]) -> None:
    with pytest.raises(ValidationError):
        StatisticalSettings(_env_file=None, **changes)  # type: ignore[arg-type]


def test_history_window_must_fit_minimum_independent_samples() -> None:
    with pytest.raises(ValueError, match="minimum spaced"):
        StatisticalDetector(StatisticalSettings(_env_file=None, statistical_history_seconds=600))
