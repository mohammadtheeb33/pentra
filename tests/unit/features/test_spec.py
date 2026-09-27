"""Feature specs: the rules every feature definition must satisfy."""

from datetime import timedelta

import pytest
from pydantic import ValidationError

from packages.events.canonical import EventCategory
from packages.features import DefaultBehavior, FeatureSpec, FeatureType

WINDOWED: dict[str, object] = {
    "name": "failed_logins_1m",
    "type": "count",
    "description": "Failed login attempts in the last minute.",
    "aggregation_window": timedelta(minutes=1),
    "default_behavior": "zero_when_empty",
    "default_value": 0,
    "unit": "login attempts",
    "source_categories": ["authentication"],
}
CALENDAR: dict[str, object] = {
    "name": "hour_of_day",
    "type": "cyclic",
    "description": "Hour of the observation time in UTC.",
    "aggregation_window": None,
    "default_behavior": "always_defined",
    "default_value": None,
    "unit": "hour",
    "source_categories": [],
    "maximum": 23,
}


def test_windowed_spec_is_valid() -> None:
    spec = FeatureSpec.model_validate(WINDOWED)

    assert spec.type is FeatureType.COUNT
    assert spec.aggregation_window == timedelta(minutes=1)
    assert spec.default_behavior is DefaultBehavior.ZERO_WHEN_EMPTY
    assert spec.source_categories == (EventCategory.AUTHENTICATION,)
    assert spec.maximum is None


def test_calendar_spec_is_valid() -> None:
    spec = FeatureSpec.model_validate(CALENDAR)

    assert spec.aggregation_window is None
    assert spec.default_value is None
    assert spec.maximum == 23


@pytest.mark.parametrize(
    "overrides",
    [
        pytest.param({"aggregation_window": None}, id="no-window"),
        pytest.param({"aggregation_window": timedelta(0)}, id="zero-window"),
        pytest.param({"aggregation_window": timedelta(seconds=-1)}, id="negative-window"),
        pytest.param({"default_behavior": "always_defined"}, id="not-zero-default"),
        pytest.param({"default_value": 1}, id="non-zero-default-value"),
        pytest.param({"default_value": None}, id="missing-default-value"),
        pytest.param({"source_categories": []}, id="no-sources"),
        pytest.param({"maximum": -1}, id="negative-maximum"),
        pytest.param({"name": "Failed-Logins"}, id="bad-name"),
        pytest.param({"name": "1m_failed"}, id="name-starts-with-digit"),
        pytest.param({"description": ""}, id="empty-description"),
        pytest.param({"unit": ""}, id="empty-unit"),
        pytest.param({"type": "median"}, id="unknown-type"),
        pytest.param({"window": "PT1M"}, id="unknown-field"),
    ],
)
def test_windowed_spec_rejects(overrides: dict[str, object]) -> None:
    with pytest.raises(ValidationError):
        FeatureSpec.model_validate({**WINDOWED, **overrides})


@pytest.mark.parametrize(
    "overrides",
    [
        pytest.param({"aggregation_window": timedelta(minutes=5)}, id="window"),
        pytest.param({"source_categories": ["system"]}, id="sources"),
        pytest.param({"default_behavior": "zero_when_empty"}, id="zero-default"),
        pytest.param({"default_value": 0}, id="default-value"),
        pytest.param({"maximum": None}, id="no-maximum"),
    ],
)
def test_calendar_spec_rejects(overrides: dict[str, object]) -> None:
    with pytest.raises(ValidationError):
        FeatureSpec.model_validate({**CALENDAR, **overrides})


def test_spec_is_immutable() -> None:
    spec = FeatureSpec.model_validate(WINDOWED)

    with pytest.raises(ValidationError):
        spec.name = "other"  # type: ignore[misc]


@pytest.mark.parametrize(
    ("feature_type", "windowed", "value_type"),
    [
        (FeatureType.COUNT, True, int),
        (FeatureType.DISTINCT_COUNT, True, int),
        (FeatureType.SUM, True, int),
        (FeatureType.RATE, True, float),
        (FeatureType.CYCLIC, False, int),
    ],
)
def test_feature_type_properties(
    feature_type: FeatureType, windowed: bool, value_type: type[int] | type[float]
) -> None:
    assert feature_type.is_windowed is windowed
    assert feature_type.value_type is value_type
