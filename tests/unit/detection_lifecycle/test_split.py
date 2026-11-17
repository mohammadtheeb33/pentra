"""The training job's automatic split and the periods after it (Step 2.12-b)."""

from datetime import UTC, datetime, timedelta

import pytest

from ml.training.split import SplitPlan
from packages.detection_lifecycle.split import (
    InsufficientDataError,
    SplitDurations,
    earliest_calibration_start,
    earliest_test_start,
    plan_network_split,
)

FIRST = datetime(2026, 11, 1, tzinfo=UTC)
DAY = timedelta(days=1)
DURATIONS = SplitDurations(train=7 * DAY, validation=DAY, holdout=DAY, embargo=DAY)


def test_the_split_uses_the_most_recent_data_with_embargoes() -> None:
    last = FIRST + 15 * DAY
    split = plan_network_split(FIRST, last, DURATIONS)
    assert split.test_until == last + timedelta(seconds=1)
    assert split.test_until - split.validation_until == 2 * DAY
    assert split.validation_until - split.train_until == 2 * DAY
    assert split.train_until - split.since == 7 * DAY
    assert split.since > FIRST
    plan = SplitPlan.model_validate(split.split_plan())
    assert plan.require_calendar_coverage
    assert plan.embargo_seconds == 86_400


def test_since_lengthens_train() -> None:
    split = plan_network_split(FIRST, FIRST + 15 * DAY, DURATIONS, since=FIRST)
    assert split.since == FIRST
    assert split.train_until - split.since > 7 * DAY


def test_too_little_data_says_how_much_more() -> None:
    with pytest.raises(InsufficientDataError, match=r"about 2\.0 more days"):
        plan_network_split(FIRST, FIRST + 9 * DAY, DURATIONS)
    with pytest.raises(InsufficientDataError):
        plan_network_split(FIRST, FIRST + 15 * DAY, DURATIONS, since=FIRST + 10 * DAY)


def test_calibration_and_test_wait_for_the_bundle_and_an_embargo() -> None:
    trained = FIRST + 11 * DAY
    assert earliest_calibration_start(trained, trained - DAY, DAY) == trained + DAY
    assert earliest_calibration_start(trained, trained + 3 * DAY, DAY) == trained + 3 * DAY
    calibrated = FIRST + 14 * DAY
    assert earliest_test_start(calibrated, calibrated, DAY) == calibrated + DAY
