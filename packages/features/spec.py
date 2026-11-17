"""Feature definitions: what a behavioral feature means, independent of how it is computed."""

from datetime import timedelta
from enum import StrEnum
from typing import Final, Self

from pydantic import BaseModel, ConfigDict, Field, model_validator
from pydantic_core import PydanticCustomError

from packages.events.canonical import EventCategory

FEATURE_NAME_PATTERN: Final = r"^[a-z][a-z0-9_]{0,63}$"


class FeatureType(StrEnum):
    """What a feature measures; decides its value type and how models should encode it."""

    COUNT = "count"
    """Number of qualifying events in the window (integer >= 0)."""
    DISTINCT_COUNT = "distinct_count"
    """Number of distinct values of an attribute in the window (integer >= 0)."""
    SUM = "sum"
    """Sum of a counter attribute over the window (integer >= 0)."""
    RATE = "rate"
    """Events per unit of time over the window (float >= 0)."""
    RATIO = "ratio"
    """Share of qualifying events in the window (float 0..maximum)."""
    CYCLIC = "cyclic"
    """Position in a calendar cycle (integer 0..maximum); encode cyclically, not linearly."""
    FLAG = "flag"
    """A property of the observation itself, 0 or 1 (feature set 5.0: completeness flags)."""

    @property
    def is_windowed(self) -> bool:
        """Whether the feature aggregates events over a window (all but calendar and flags)."""
        return self not in (FeatureType.CYCLIC, FeatureType.FLAG)

    @property
    def value_type(self) -> type[int] | type[float]:
        """Python type of the feature's values."""
        return float if self in (FeatureType.RATE, FeatureType.RATIO) else int


class DefaultBehavior(StrEnum):
    """What a feature yields when there is nothing to aggregate."""

    ZERO_WHEN_EMPTY = "zero_when_empty"
    """No qualifying events in the window yields ``default_value`` (zero).

    No activity is an observation, not missing data. Qualifying events that lack the
    aggregated attribute (a flow without ``bytes_sent``) are skipped, not counted as zero.
    """
    ALWAYS_DEFINED = "always_defined"
    """Computed from the observation time alone, so it is never missing and has no default."""


class FeatureSpec(BaseModel):
    """The contract of one behavioral feature. Changing any field changes the feature set."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    name: str = Field(pattern=FEATURE_NAME_PATTERN, description="Stable feature name.")
    type: FeatureType = Field(description="What the feature measures.")
    description: str = Field(min_length=1, description="Exact meaning, including edge cases.")
    aggregation_window: timedelta | None = Field(
        description="Look-back window ending at the observation time; None for calendar features."
    )
    default_behavior: DefaultBehavior = Field(description="Value when there is nothing to count.")
    default_value: int | float | None = Field(
        description="Value produced for an empty window; None when always defined."
    )
    unit: str = Field(min_length=1, description="Unit of the value, for display.")
    source_categories: tuple[EventCategory, ...] = Field(
        description="Event categories the feature reads; empty for calendar features."
    )
    maximum: int | None = Field(
        default=None, description="Inclusive upper bound, if any; every feature is >= 0."
    )

    @model_validator(mode="after")
    def _consistent(self) -> Self:
        if self.type.is_windowed:
            if self.aggregation_window is None or self.aggregation_window <= timedelta(0):
                raise PydanticCustomError(
                    "feature_window", "windowed features need a positive aggregation_window"
                )
            if self.default_behavior is not DefaultBehavior.ZERO_WHEN_EMPTY or (
                self.default_value != 0
            ):
                raise PydanticCustomError(
                    "feature_default", "windowed features default to zero when the window is empty"
                )
            if not self.source_categories:
                raise PydanticCustomError(
                    "feature_sources", "windowed features must name their source categories"
                )
        else:
            if self.aggregation_window is not None or self.source_categories:
                raise PydanticCustomError(
                    "feature_window", "calendar features read no events and have no window"
                )
            if self.default_behavior is not DefaultBehavior.ALWAYS_DEFINED or (
                self.default_value is not None
            ):
                raise PydanticCustomError(
                    "feature_default", "calendar features are always defined and have no default"
                )
            if self.maximum is None:
                raise PydanticCustomError("feature_maximum", "calendar features need a maximum")
        if self.maximum is not None and self.maximum < 0:
            raise PydanticCustomError("feature_maximum", "maximum must not be negative")
        return self
