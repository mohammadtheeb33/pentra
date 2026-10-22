"""cp-fpr-v2: the false-positive bound counts independence units, not correlated rows.

Regression for ADIS-P7-001: Phase 7 measured the ``cp-fpr-v1`` bounds exceeded on every
locked test, because consecutive observations of one host are not independent samples.
"""

import random
from datetime import UTC, datetime, timedelta, timezone
from uuid import uuid4

import pytest
from pydantic import ValidationError

from ml.evaluation.calibration import independence_unit
from packages.calibration import (
    CALIBRATION_VERSION,
    UNIT_CALIBRATION_VERSION,
    CalibrationResult,
    CalibrationTargets,
    LabelledScore,
    calibrate,
    dataset_sha256,
)

TARGETS = CalibrationTargets()


def run(items: list[LabelledScore]) -> CalibrationResult:
    return calibrate(
        items,
        TARGETS,
        fusion_version="v1:abc",
        model_versions={"isolation_forest": {"name": "if", "version": "1"}},
        environment="lab",
        label_sources=[("lab_scenario", "run-1")],
    )


def correlated(units: int, per_unit: int, *, seed: int = 3) -> list[LabelledScore]:
    """Benign units whose observations share one level, plus well-separated attacks."""
    rng = random.Random(seed)
    items: list[LabelledScore] = []
    for unit in range(units):
        level = rng.uniform(0.0, 0.6)
        for _ in range(per_unit):
            score = min(1.0, max(0.0, level + rng.uniform(-0.01, 0.01)))
            items.append(
                LabelledScore(event_id=uuid4(), score=score, label="benign", unit=f"host/{unit}")
            )
    items += [
        LabelledScore(event_id=uuid4(), score=rng.uniform(0.8, 1.0), label="malicious", unit="x")
        for _ in range(50)
    ]
    return items


def without_units(items: list[LabelledScore]) -> list[LabelledScore]:
    return [item.model_copy(update={"unit": None}) for item in items]


def test_samples_with_units_give_a_unit_calibration() -> None:
    result = run(correlated(400, 5))
    assert result.calibration_version == UNIT_CALIBRATION_VERSION
    for tier in result.tiers.values():
        assert tier.benign_units == 400
        assert tier.false_positive_units is not None
    assert run(without_units(correlated(400, 5))).calibration_version == CALIBRATION_VERSION


def test_correlated_rows_cannot_buy_a_threshold_that_units_do_not_support() -> None:
    # 150 benign units of 40 near-identical rows each: 6,000 rows look like strong evidence
    # to cp-fpr-v1, but only 150 independent units exist.
    items = correlated(150, 40)
    by_row = run(without_units(items))
    by_unit = run(items)
    assert by_row.tiers["isolate"].threshold is not None  # 6,000 "independent" rows
    assert by_unit.tiers["isolate"].threshold is None  # 0.5 % needs about 600 units
    for tier in ("rate_limit", "block"):
        row, unit = by_row.tiers[tier].threshold, by_unit.tiers[tier].threshold
        assert row is not None
        assert unit is None or unit >= row


def test_a_unit_calibration_equals_one_sample_per_unit_at_its_highest_score() -> None:
    items = correlated(500, 6, seed=9)
    highest: dict[str, float] = {}
    for item in items:
        if item.label == "benign" and item.unit is not None:
            highest[item.unit] = max(highest.get(item.unit, 0.0), item.score)
    reduced = [
        LabelledScore(event_id=uuid4(), score=score, label="benign") for score in highest.values()
    ] + [item.model_copy(update={"unit": None}) for item in items if item.label == "malicious"]
    assert run(items).thresholds() == run(reduced).thresholds()


def test_too_few_units_calibrate_nothing_however_many_rows() -> None:
    result = run(correlated(60, 200))  # 12,000 rows, 60 units < min_benign 100
    assert {tier.reason for tier in result.tiers.values()} == {"insufficient_samples"}


def test_every_sample_names_its_unit_or_none_does() -> None:
    items = correlated(150, 2)
    items[0] = items[0].model_copy(update={"unit": None})
    with pytest.raises(ValueError, match="every sample"):
        run(items)


def test_units_are_part_of_the_dataset_fingerprint() -> None:
    items = correlated(150, 2)
    assert dataset_sha256(items) != dataset_sha256(without_units(items))
    assert dataset_sha256(items) == dataset_sha256(list(reversed(items)))


def test_the_version_and_the_unit_counts_must_agree() -> None:
    unit_result = run(correlated(400, 3))
    with pytest.raises(ValidationError, match="unit counts"):
        CalibrationResult.model_validate(
            {**unit_result.model_dump(), "calibration_version": CALIBRATION_VERSION}
        )
    row_result = run(without_units(correlated(400, 3)))
    with pytest.raises(ValidationError, match="unit counts"):
        CalibrationResult.model_validate(
            {**row_result.model_dump(), "calibration_version": UNIT_CALIBRATION_VERSION}
        )


def test_an_independence_unit_is_a_host_and_a_utc_hour() -> None:
    local = datetime(2026, 1, 5, 14, 59, tzinfo=timezone(timedelta(hours=2)))
    assert independence_unit("web-1", local) == "web-1/2026-01-05T12"
    assert independence_unit("web-1", local.astimezone(UTC)) == "web-1/2026-01-05T12"
    assert independence_unit("web-1", local + timedelta(minutes=1)) == "web-1/2026-01-05T13"
