"""Chronological, purged train/validation/test separation for rolling telemetry.

Per-event vectors and entity windows (feature set 5.0, Step 2.21-a) split alike: both
carry ``window_end``, ``known_at`` and the calendar features.
"""

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import timedelta
from typing import Annotated, Final, Self, overload
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, model_validator

from packages.detection.preprocessing import validate_any
from packages.events.canonical.v1 import UtcDatetime
from packages.features import MAX_AGGREGATION_WINDOW, EventFeatureVector
from packages.features.window_record import AnyFeatureVector, EntityWindowVector

WEEKDAYS: Final = 7
HOURS: Final = 24


class SplitPlan(BaseModel):
    """Explicit UTC cutoffs and a gap at least as long as the feature look-back window.

    ``hour_of_day`` and ``day_of_week`` are model inputs, so by default the training
    partition must contain every weekday and every hour of day: a model fitted on part of
    the week flags the unseen calendar values as anomalous. Turning the check off is an
    explicit, recorded decision (``require_calendar_coverage`` in the model provenance).
    """

    model_config = ConfigDict(frozen=True, extra="forbid")
    since: UtcDatetime
    train_until: UtcDatetime
    validation_until: UtcDatetime
    test_until: UtcDatetime
    embargo_seconds: Annotated[float, Field(ge=300, allow_inf_nan=False)] = (
        MAX_AGGREGATION_WINDOW.total_seconds()
    )
    require_calendar_coverage: bool = True

    @model_validator(mode="after")
    def _ordered(self) -> Self:
        if not self.since < self.train_until < self.validation_until < self.test_until:
            raise ValueError("split cutoffs must strictly increase")
        gap = timedelta(seconds=self.embargo_seconds)
        if (
            self.validation_until - self.train_until <= gap
            or self.test_until - self.validation_until <= gap
        ):
            raise ValueError("validation and test intervals must exceed the embargo")
        return self


@dataclass(frozen=True, slots=True)
class CalendarCoverage:
    """Distinct UTC weekdays and hours of day among fitted rows."""

    weekdays: int
    hours: int

    @property
    def complete(self) -> bool:
        """Whether every weekday and every hour of day occurs."""
        return self.weekdays == WEEKDAYS and self.hours == HOURS


def calendar_coverage(rows: Sequence[AnyFeatureVector]) -> CalendarCoverage:
    """The calendar values the model inputs ``day_of_week``/``hour_of_day`` take in ``rows``."""
    return CalendarCoverage(
        weekdays=len({row.features["day_of_week"] for row in rows}),
        hours=len({row.features["hour_of_day"] for row in rows}),
    )


def check_calendar_coverage(rows: Sequence[AnyFeatureVector], plan: SplitPlan) -> CalendarCoverage:
    """Refuse to fit on part of the week unless the plan explicitly allows it.

    Raises:
        ValueError: When coverage is required and a weekday or hour of day is missing.
    """
    coverage = calendar_coverage(rows)
    if plan.require_calendar_coverage and not coverage.complete:
        raise ValueError(
            "training data must cover every weekday and hour of day "
            f"(weekdays {coverage.weekdays}/{WEEKDAYS}, hours {coverage.hours}/{HOURS}); "
            "extend the training range or set require_calendar_coverage to false explicitly"
        )
    return coverage


@dataclass(frozen=True, slots=True)
class FeatureSplits[V: AnyFeatureVector]:
    """Nonoverlapping, chronologically ordered vectors plus the excluded count."""

    training: tuple[V, ...]
    validation: tuple[V, ...]
    test: tuple[V, ...]
    purged_count: int


@overload
def split_vectors(
    records: Sequence[EventFeatureVector],
    plan: SplitPlan,
    *,
    groups: Mapping[UUID, str] | None = None,
) -> FeatureSplits[EventFeatureVector]: ...
@overload
def split_vectors(
    records: Sequence[EntityWindowVector],
    plan: SplitPlan,
    *,
    groups: Mapping[UUID, str] | None = None,
) -> FeatureSplits[EntityWindowVector]: ...
@overload
def split_vectors(
    records: Sequence[AnyFeatureVector],
    plan: SplitPlan,
    *,
    groups: Mapping[UUID, str] | None = None,
) -> FeatureSplits[AnyFeatureVector]: ...
def split_vectors(
    records: Sequence[AnyFeatureVector],
    plan: SplitPlan,
    *,
    groups: Mapping[UUID, str] | None = None,
) -> FeatureSplits[AnyFeatureVector]:
    """Keep receipt-late rows and overlapping windows out of earlier partitions.

    Training must be known before train_until. Validation/test start after a full
    look-back gap and must be known before their respective cutoff. Thus no event can
    contribute to windows on both sides of a split. Tied times are never randomized.

    ``groups`` optionally maps vector ids to a session or incident id (for example from
    future labelled data). A group is never evaluated on after it was seen: its rows are
    purged from validation when it occurs in training, and from test when it occurs in
    training or validation. Rows without a group are unaffected.
    """
    checked = [validate_any(record) for record in records]
    if len({record.id for record in checked}) != len(checked):
        raise ValueError("duplicate feature vector ids in dataset")
    ordered = sorted(checked, key=lambda row: (row.window_end, row.id))
    train: list[AnyFeatureVector] = []
    validation: list[AnyFeatureVector] = []
    test: list[AnyFeatureVector] = []
    gap = timedelta(seconds=plan.embargo_seconds)
    for row in ordered:
        if plan.since <= row.window_end < plan.train_until and row.known_at < plan.train_until:
            train.append(row)
        elif (
            plan.train_until + gap <= row.window_end < plan.validation_until
            and row.known_at < plan.validation_until
        ):
            validation.append(row)
        elif (
            plan.validation_until + gap <= row.window_end < plan.test_until
            and row.known_at < plan.test_until
        ):
            test.append(row)
    if groups is not None:
        validation, test = _purge_groups(train, validation, test, groups)
    if len(train) < 2 or not validation or not test:
        raise ValueError("insufficient data for a legitimate purged train/validation/test split")
    check_calendar_coverage(train, plan)
    return FeatureSplits(
        tuple(train),
        tuple(validation),
        tuple(test),
        len(records) - len(train) - len(validation) - len(test),
    )


def _purge_groups(
    train: Sequence[AnyFeatureVector],
    validation: Sequence[AnyFeatureVector],
    test: Sequence[AnyFeatureVector],
    groups: Mapping[UUID, str],
) -> tuple[list[AnyFeatureVector], list[AnyFeatureVector]]:
    """Drop evaluation rows whose group already occurred in an earlier partition."""
    seen = {groups[row.id] for row in train if row.id in groups}
    kept_validation = [row for row in validation if groups.get(row.id) not in seen]
    seen |= {groups[row.id] for row in kept_validation if row.id in groups}
    kept_test = [row for row in test if groups.get(row.id) not in seen]
    return kept_validation, kept_test
