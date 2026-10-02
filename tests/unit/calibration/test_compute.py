"""Per-tier thresholds bound the false-positive rate measured on labelled benign scores."""

import random
from uuid import uuid4

import numpy as np
import pytest
from pydantic import JsonValue, ValidationError

from packages.calibration import (
    CalibrationResult,
    CalibrationTargets,
    LabelledScore,
    calibrate,
    dataset_sha256,
    detector_identity,
    false_positive_rate_upper,
)
from packages.calibration.compute import _false_positives
from packages.response import RESPONSE_TIERS

TARGETS = CalibrationTargets()


def samples(
    benign: int, malicious: int, *, seed: int = 1, benign_top: float = 0.6
) -> list[LabelledScore]:
    rng = random.Random(seed)
    return [
        LabelledScore(event_id=uuid4(), score=rng.uniform(0, benign_top), label="benign")
        for _ in range(benign)
    ] + [
        LabelledScore(event_id=uuid4(), score=rng.uniform(0.5, 1.0), label="malicious")
        for _ in range(malicious)
    ]


def run(items: list[LabelledScore], targets: CalibrationTargets = TARGETS) -> CalibrationResult:
    return calibrate(
        items,
        targets,
        fusion_version="v1:abc",
        model_versions={"isolation_forest": {"name": "if", "version": "1"}},
        environment="lab",
        label_sources=[("lab_scenario", "run-1")],
    )


# ------------------------------------------------------------------------ the bound


def test_zero_false_positives_need_about_three_over_n_benign_observations() -> None:
    assert false_positive_rate_upper(0, 300, 0.95) == pytest.approx(0.00994, abs=1e-4)
    assert false_positive_rate_upper(0, 100, 0.95) == pytest.approx(0.0295, abs=1e-4)


def test_the_bound_rises_with_false_positives_and_falls_with_evidence() -> None:
    bounds = [false_positive_rate_upper(k, 1_000, 0.95) for k in range(0, 50)]
    assert bounds == sorted(bounds)
    assert false_positive_rate_upper(5, 10_000, 0.95) < false_positive_rate_upper(5, 1_000, 0.95)
    assert false_positive_rate_upper(10, 10, 0.95) == 1.0
    assert false_positive_rate_upper(0, 0, 0.95) == 1.0


def test_the_bound_refuses_impossible_counts() -> None:
    with pytest.raises(ValueError, match="between 0"):
        false_positive_rate_upper(11, 10, 0.95)


# ----------------------------------------------------------------------- thresholds


def test_every_tier_is_calibrated_with_enough_benign_observations() -> None:
    result = run(samples(1_000, 100))

    for tier in RESPONSE_TIERS:
        calibration = result.tiers[tier]
        assert calibration.reason == "calibrated"
        assert calibration.threshold is not None
        assert calibration.false_positive_rate_upper <= TARGETS.max_false_positive_rate[tier]


@pytest.mark.parametrize("seed", range(10))
def test_each_threshold_is_the_lowest_that_meets_its_target(seed: int) -> None:
    items = samples(800, 60, seed=seed)
    result = run(items)
    benign = sorted(s.score for s in items if s.label == "benign")
    array = np.asarray(benign)
    for tier in RESPONSE_TIERS:
        threshold = result.tiers[tier].threshold
        assert threshold is not None
        lower = [score for score in benign if score < threshold]
        if not lower:
            continue
        # The next lower candidate (the largest benign score below the threshold) fails,
        # unless the threshold was raised to a less disruptive tier's.
        candidate = lower[-1]
        bound = false_positive_rate_upper(
            _false_positives(array, candidate), len(benign), TARGETS.confidence
        )
        raised = tier != "rate_limit" and threshold == result.tiers["rate_limit"].threshold
        assert bound > TARGETS.max_false_positive_rate[tier] or raised


def test_thresholds_never_decrease_with_disruption() -> None:
    for seed in range(20):
        thresholds = run(samples(600, 50, seed=seed)).thresholds()
        values = [thresholds[tier] for tier in RESPONSE_TIERS]
        known = [value for value in values if value is not None]
        assert known == sorted(known)


def test_too_few_benign_observations_cannot_meet_a_strict_target() -> None:
    result = run(samples(150, 60))

    assert result.tiers["rate_limit"].reason == "calibrated"
    assert result.tiers["block"].reason == "target_unreachable"  # needs about 300
    assert result.tiers["isolate"].reason == "lower_tier_uncalibrated"
    assert result.thresholds() == {
        "rate_limit": result.tiers["rate_limit"].threshold,
        "block": None,
        "isolate": None,
    }


def test_insufficient_samples_calibrate_nothing() -> None:
    result = run(samples(1_000, 5))  # min_malicious is 30

    assert {value.reason for value in result.tiers.values()} == {"insufficient_samples"}
    assert set(result.thresholds().values()) == {None}


def test_a_benign_score_of_one_leaves_no_threshold() -> None:
    items = samples(1_000, 100)
    items.append(LabelledScore(event_id=uuid4(), score=1.0, label="benign"))
    strict = CalibrationTargets(
        max_false_positive_rate={"rate_limit": 0.0005, "block": 0.0005, "isolate": 0.0005},
        min_benign=100,
    )

    result = run(items, strict)

    assert result.tiers["rate_limit"].threshold is None


def test_an_event_may_appear_once() -> None:
    item = LabelledScore(event_id=uuid4(), score=0.2, label="benign")

    with pytest.raises(ValueError, match="once"):
        run([item, item])


# ----------------------------------------------------------------------- identity


def test_the_dataset_fingerprint_ignores_order() -> None:
    items = samples(50, 10)

    assert dataset_sha256(items) == dataset_sha256(list(reversed(items)))
    assert dataset_sha256(items) != dataset_sha256(items[1:])


def test_the_same_measurement_has_the_same_id_and_other_targets_another() -> None:
    items = samples(500, 50)
    lenient = CalibrationTargets(
        max_false_positive_rate={"rate_limit": 0.05, "block": 0.02, "isolate": 0.01}
    )

    assert run(items).id == run(list(reversed(items))).id
    assert run(items).id != run(items, lenient).id


def test_detector_identity_ignores_the_per_observation_baseline() -> None:
    first: dict[str, JsonValue] = {
        "statistical": {"name": "s", "version": "1", "baseline_fingerprint": "a"}
    }
    second: dict[str, JsonValue] = {
        "statistical": {"name": "s", "version": "1", "baseline_fingerprint": "b"}
    }

    assert detector_identity(first) == detector_identity(second)
    assert detector_identity(first) != detector_identity(
        {"statistical": {"name": "s", "version": "2", "baseline_fingerprint": "a"}}
    )


# ------------------------------------------------------------------------ targets


def test_targets_cover_every_tier() -> None:
    with pytest.raises(ValidationError):
        CalibrationTargets(max_false_positive_rate={"rate_limit": 0.01, "block": 0.01})


def test_a_more_disruptive_tier_may_not_tolerate_more_false_positives() -> None:
    with pytest.raises(ValidationError, match="more disruptive"):
        CalibrationTargets(
            max_false_positive_rate={"rate_limit": 0.01, "block": 0.02, "isolate": 0.01}
        )
