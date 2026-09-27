"""Chronological, purged train/validation/test separation for rolling telemetry."""

from collections.abc import Sequence
from dataclasses import dataclass
from datetime import timedelta
from typing import Annotated, Self

from pydantic import BaseModel, ConfigDict, Field, model_validator

from packages.detection.preprocessing import validate_record
from packages.events.canonical.v1 import UtcDatetime
from packages.features import MAX_AGGREGATION_WINDOW, EventFeatureVector


class SplitPlan(BaseModel):
    """Explicit UTC cutoffs and a gap at least as long as the feature look-back window."""

    model_config = ConfigDict(frozen=True, extra="forbid")
    since: UtcDatetime
    train_until: UtcDatetime
    validation_until: UtcDatetime
    test_until: UtcDatetime
    embargo_seconds: Annotated[float, Field(ge=300, allow_inf_nan=False)] = (
        MAX_AGGREGATION_WINDOW.total_seconds()
    )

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
class FeatureSplits:
    """Nonoverlapping, chronologically ordered vectors plus the excluded count."""

    training: tuple[EventFeatureVector, ...]
    validation: tuple[EventFeatureVector, ...]
    test: tuple[EventFeatureVector, ...]
    purged_count: int


def split_vectors(records: Sequence[EventFeatureVector], plan: SplitPlan) -> FeatureSplits:
    """Keep receipt-late rows and overlapping windows out of earlier partitions.

    Training must be known before train_until. Validation/test start after a full
    look-back gap and must be known before their respective cutoff. Thus no event can
    contribute to windows on both sides of a split. Tied times are never randomized.
    """
    checked = [validate_record(record) for record in records]
    if len({record.id for record in checked}) != len(checked):
        raise ValueError("duplicate feature vector ids in dataset")
    ordered = sorted(checked, key=lambda row: (row.window_end, row.id))
    train: list[EventFeatureVector] = []
    validation: list[EventFeatureVector] = []
    test: list[EventFeatureVector] = []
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
    if len(train) < 2 or not validation or not test:
        raise ValueError("insufficient data for a legitimate purged train/validation/test split")
    return FeatureSplits(
        tuple(train),
        tuple(validation),
        tuple(test),
        len(records) - len(train) - len(validation) - len(test),
    )
