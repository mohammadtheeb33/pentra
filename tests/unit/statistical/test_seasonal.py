"""``entity-seasonal-v1``: an entity's window against the same time of earlier weeks."""

import random
from datetime import timedelta

import pytest

from packages.config import Environment, SeasonalSettings, StatisticalSettings
from packages.statistical.result import (
    SEASONAL_VERSION,
    StatisticalEvaluation,
    StatisticalPolicy,
)
from packages.statistical.seasonal import (
    SeasonalSample,
    policy_of,
    reference_slots,
    score,
    select_reference,
)
from tests.unit.fusion.window_samples import START, reference, window_features

POLICY = policy_of(SeasonalSettings.model_validate({"app_env": Environment.TEST}))


def test_the_reference_is_the_same_time_of_each_earlier_week() -> None:
    slots = reference_slots(START, POLICY)
    assert len(slots) == 4
    assert slots[0] == (
        START - timedelta(days=7, hours=1),
        START - timedelta(days=7) + timedelta(hours=1),
    )
    assert slots[-1][1] == START - timedelta(days=28) + timedelta(hours=1)


def test_reference_selection_ignores_order_and_bounds_each_week() -> None:
    samples = reference(START, per_week=200)
    small = POLICY.model_copy(update={"max_samples": 40})
    chosen = select_reference(START, samples, small)
    shuffled = samples[:]
    random.Random(7).shuffle(shuffled)
    assert select_reference(START, shuffled, small) == chosen
    assert len(chosen) == 40
    weeks = {(START - sample.as_of).days // 7 for sample in chosen}
    assert weeks == {0, 1, 2, 3}  # every week keeps its share (10 each)


def test_a_window_outside_the_slots_is_not_reference() -> None:
    far = SeasonalSample(START - timedelta(days=7, hours=3), window_features(out_flows_5m=9))
    assert select_reference(START, [far], POLICY) == ()


def test_two_different_windows_at_one_time_are_an_integrity_error() -> None:
    moment = START - timedelta(days=7)
    with pytest.raises(ValueError, match="two different"):
        select_reference(
            START,
            [
                SeasonalSample(moment, window_features(out_flows_5m=1)),
                SeasonalSample(moment, window_features(out_flows_5m=2)),
            ],
            POLICY,
        )


def test_warm_up_abstains() -> None:
    result = score(START, window_features(out_flows_5m=900), reference(START, per_week=5), POLICY)
    assert (result.insufficient_history, result.reason, result.history_size) == (
        True,
        "insufficient_history",
        20,
    )


def test_a_usual_value_is_within_baseline_and_a_rise_scores() -> None:
    usual = reference(START, out_flows_5m=40, out_bytes_5m=1_000_000)
    quiet = score(START, window_features(out_flows_5m=44, out_bytes_5m=1_100_000), usual, POLICY)
    assert (quiet.statistical_anomaly_score, quiet.reason) == (0, "within_baseline")
    spike = score(START, window_features(out_flows_5m=900, out_bytes_5m=1_000_000), usual, POLICY)
    assert spike.statistical_anomaly_score == 1.0
    assert spike.top_features[0] == "out_flows_5m"
    deviation = next(item for item in spike.deviations if item.feature == "out_flows_5m")
    assert (deviation.baseline_mean, deviation.reason) == (40.0, "saturated_deviation")


def test_a_drop_is_not_evidence() -> None:
    usual = reference(START, out_flows_5m=400, in_flows_5m=400)
    result = score(START, window_features(), usual, POLICY)
    assert result.statistical_anomaly_score == 0


def test_seasonal_and_host_evaluations_validate_and_keep_their_kind() -> None:
    result = score(
        START, window_features(out_flows_5m=900), reference(START, out_flows_5m=40), POLICY
    )
    stored = StatisticalEvaluation.model_validate(result.model_dump(mode="json"))
    assert stored == result
    assert stored.algorithm_version == SEASONAL_VERSION
    host = StatisticalPolicy.from_settings(
        StatisticalSettings.model_validate({"app_env": Environment.TEST})
    )
    forged = {**result.model_dump(mode="json"), "policy": host.model_dump(mode="json")}
    with pytest.raises(ValueError, match="kind disagrees"):
        StatisticalEvaluation.model_validate(forged)


def test_missing_or_non_finite_values_are_refused() -> None:
    values = window_features()
    del values["out_flows_5m"]
    with pytest.raises(ValueError, match="missing or not finite"):
        score(START, values, [], POLICY)
    with pytest.raises(ValueError, match="missing or not finite"):
        score(START, window_features(out_bytes_5m=float("inf")), [], POLICY)


def test_settings_keep_threshold_below_saturation() -> None:
    with pytest.raises(ValueError, match="SATURATION"):
        SeasonalSettings.model_validate(
            {
                "app_env": Environment.TEST,
                "statistical_season_z_threshold": 5,
                "statistical_season_z_saturation": 5,
            }
        )
