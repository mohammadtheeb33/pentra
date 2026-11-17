"""The automatic split of a network's collected data for its training job (Step 2.12-b).

docs/PHASE2_DEVELOPMENT_PLAN.md §3: a network's data is used in four periods separated
by an embargo (the longest feature look-back), in this order:

``TRAIN`` (models and novelty baseline, at least 7 days covering every weekday and hour)
→ ``VAL`` (thresholds and early stopping) → ``CAL`` (joint calibration, in shadow) →
``TEST`` (independent measurement, in shadow).

The training job uses the first two. ``VAL`` holds the trainers' validation partition and,
one embargo later, their held-out partition (reported metrics only), because the trainers
read three partitions (``ml.training.split.SplitPlan``, built from :class:`NetworkSplit`).
``CAL`` and ``TEST`` are collected later, after the bundle runs in shadow;
:func:`earliest_calibration_start` and :func:`earliest_test_start` keep each after the
previous one plus the embargo.

The most recent data is used, so retraining after a network changed learns its present.
"""

from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any

END_MARGIN = timedelta(seconds=1)
"""The last vector's ``window_end`` is inside the held-out partition (ends are exclusive)."""


class InsufficientDataError(ValueError):
    """The network has not collected enough data yet; the message says how much more."""


@dataclass(frozen=True, slots=True)
class SplitDurations:
    """Partition lengths of the training job (settings ``DETECTION_*_DAYS``)."""

    train: timedelta
    validation: timedelta
    holdout: timedelta
    embargo: timedelta

    @property
    def total(self) -> timedelta:
        """The data span the job needs."""
        return self.train + self.validation + self.holdout + 2 * self.embargo


@dataclass(frozen=True, slots=True)
class NetworkSplit:
    """The training job's cutoffs (the trainers' ``SplitPlan`` fields)."""

    since: datetime
    train_until: datetime
    validation_until: datetime
    test_until: datetime
    embargo: timedelta

    def split_plan(self) -> dict[str, Any]:
        """The JSON form of ``ml.training.split.SplitPlan`` (calendar coverage required)."""
        return {
            "since": self.since.isoformat(),
            "train_until": self.train_until.isoformat(),
            "validation_until": self.validation_until.isoformat(),
            "test_until": self.test_until.isoformat(),
            "embargo_seconds": self.embargo.total_seconds(),
            "require_calendar_coverage": True,
        }


def plan_network_split(
    first: datetime,
    last: datetime,
    durations: SplitDurations,
    *,
    since: datetime | None = None,
) -> NetworkSplit:
    """The split ending at ``last``; ``since`` lengthens TRAIN back to an earlier start.

    Raises:
        InsufficientDataError: ``[first, last]`` is shorter than the job needs.
    """
    if last < first:
        raise InsufficientDataError("the network has no data yet")
    test_until = last + END_MARGIN
    validation_until = test_until - durations.holdout - durations.embargo
    train_until = validation_until - durations.validation - durations.embargo
    start = train_until - durations.train if since is None else since
    if start < first or train_until - start < durations.train:
        missing = durations.total - (test_until - first)
        days = max(missing / timedelta(days=1), 0.0)
        raise InsufficientDataError(
            f"collect about {days:.1f} more days: the job needs {durations.total.days} days "
            f"({durations.train.days} train, {durations.validation.days} validation, "
            f"{durations.holdout.days} held out, two embargoes) from {first.isoformat()}"
        )
    return NetworkSplit(
        since=start,
        train_until=train_until,
        validation_until=validation_until,
        test_until=test_until,
        embargo=durations.embargo,
    )


def earliest_calibration_start(
    trained_until: datetime, activated_at: datetime, embargo: timedelta
) -> datetime:
    """The earliest ``CAL`` start: after the bundle runs and one embargo after its data."""
    return max(activated_at, trained_until + embargo)


def earliest_test_start(
    calibrated_until: datetime, activated_at: datetime, embargo: timedelta
) -> datetime:
    """The earliest ``TEST`` start: after the calibrated bundle runs, one embargo after ``CAL``."""
    return max(activated_at, calibrated_until + embargo)
