"""Feature set 1.0 contract: any change here requires a new FEATURE_SET_VERSION."""

from datetime import timedelta

from packages.events.canonical import EventCategory
from packages.features import (
    FEATURE_CATALOG,
    FEATURE_CATALOG_V2,
    FEATURE_CATALOG_V3,
    FEATURE_CATALOG_V4,
    FEATURE_NAMES,
    FEATURE_SET_VERSION,
    FEATURES_BY_NAME,
    FLOW_CONTEXT_FEATURES,
    MAX_AGGREGATION_WINDOW,
    FeatureVector,
)
from packages.features.extractor import CALENDAR_FUNCTIONS, WINDOWED_FUNCTIONS

M1 = timedelta(minutes=1)
M5 = timedelta(minutes=5)
AUTH = (EventCategory.AUTHENTICATION,)
NET = (EventCategory.NETWORK,)
PROC = (EventCategory.PROCESS,)
ALL = tuple(EventCategory)

# name, type, window, default behavior, default value, sources, maximum
CONTRACT_1_0: tuple[tuple[object, ...], ...] = (
    ("failed_logins_1m", "count", M1, "zero_when_empty", 0, AUTH, None),
    ("failed_logins_5m", "count", M5, "zero_when_empty", 0, AUTH, None),
    ("successful_logins_5m", "count", M5, "zero_when_empty", 0, AUTH, None),
    ("unique_source_ips_5m", "distinct_count", M5, "zero_when_empty", 0, AUTH + NET, None),
    ("unique_destination_ports_5m", "distinct_count", M5, "zero_when_empty", 0, NET, None),
    ("connection_count_1m", "count", M1, "zero_when_empty", 0, NET, None),
    ("connection_count_5m", "count", M5, "zero_when_empty", 0, NET, None),
    ("bytes_sent_5m", "sum", M5, "zero_when_empty", 0, NET, None),
    ("bytes_received_5m", "sum", M5, "zero_when_empty", 0, NET, None),
    ("process_spawn_count_5m", "count", M5, "zero_when_empty", 0, PROC, None),
    ("unique_processes_5m", "distinct_count", M5, "zero_when_empty", 0, PROC, None),
    ("event_rate", "rate", M5, "zero_when_empty", 0.0, ALL, None),
    ("hour_of_day", "cyclic", None, "always_defined", None, (), 23),
    ("day_of_week", "cyclic", None, "always_defined", None, (), 6),
)

REQUESTED = {
    "failed_logins_1m",
    "failed_logins_5m",
    "successful_logins_5m",
    "unique_source_ips_5m",
    "unique_destination_ports_5m",
    "connection_count_1m",
    "connection_count_5m",
    "bytes_sent_5m",
    "bytes_received_5m",
    "process_spawn_count_5m",
    "unique_processes_5m",
    "event_rate",
    "hour_of_day",
    "day_of_week",
}


def test_catalog_matches_the_1_0_contract() -> None:
    actual = tuple(
        (
            spec.name,
            spec.type.value,
            spec.aggregation_window,
            spec.default_behavior.value,
            spec.default_value,
            spec.source_categories,
            spec.maximum,
        )
        for spec in FEATURE_CATALOG
    )

    assert FEATURE_SET_VERSION == "1.0"
    assert actual == CONTRACT_1_0


def test_default_values_have_the_feature_value_type() -> None:
    for spec in FEATURE_CATALOG:
        if spec.default_value is not None:
            assert type(spec.default_value) is spec.type.value_type, spec.name


def test_catalog_covers_every_requested_feature_once() -> None:
    assert set(FEATURE_NAMES) == REQUESTED
    assert len(FEATURE_NAMES) == len(REQUESTED)


def test_every_feature_is_described_with_its_unit() -> None:
    for spec in FEATURE_CATALOG:
        assert spec.description.endswith("."), spec.name
        assert spec.unit, spec.name


def test_lookup_and_names_follow_catalog_order() -> None:
    assert tuple(FEATURES_BY_NAME) == FEATURE_NAMES
    assert all(FEATURES_BY_NAME[spec.name] is spec for spec in FEATURE_CATALOG)


def test_max_window_is_the_longest_window() -> None:
    assert MAX_AGGREGATION_WINDOW == M5


def test_catalog_serializes_to_json() -> None:
    documents = [spec.model_dump(mode="json") for spec in FEATURE_CATALOG]

    assert documents[0]["aggregation_window"] == "PT1M"
    assert documents[-1]["aggregation_window"] is None
    assert documents[0]["source_categories"] == ["authentication"]


def test_every_feature_has_exactly_one_function() -> None:
    # Feature set 4.0 holds every feature of every supported set (each is a prefix).
    assert FEATURE_CATALOG_V2[: len(FEATURE_CATALOG)] == FEATURE_CATALOG
    assert FEATURE_CATALOG_V3[: len(FEATURE_CATALOG_V2)] == FEATURE_CATALOG_V2
    assert FEATURE_CATALOG_V4[: len(FEATURE_CATALOG_V3)] == FEATURE_CATALOG_V3
    windowed = {spec.name for spec in FEATURE_CATALOG_V4 if spec.aggregation_window is not None}
    calendar = {spec.name for spec in FEATURE_CATALOG_V4 if spec.aggregation_window is None}

    assert set(WINDOWED_FUNCTIONS) == windowed
    assert set(CALENDAR_FUNCTIONS) == calendar


def test_feature_set_3_0_adds_the_one_minute_flow_features() -> None:
    actual = tuple(
        (spec.name, spec.type.value, spec.aggregation_window, spec.source_categories)
        for spec in FLOW_CONTEXT_FEATURES
    )
    assert actual == (
        ("dominant_signature_connections_1m", "count", M1, NET),
        ("unique_destination_ports_1m", "distinct_count", M1, NET),
        ("unique_destination_ips_1m", "distinct_count", M1, NET),
    )
    assert (*FEATURE_CATALOG_V2, *FLOW_CONTEXT_FEATURES) == FEATURE_CATALOG_V3


def test_vector_fields_follow_the_catalog() -> None:
    fields = FeatureVector.model_fields
    feature_fields = [name for name in fields if name in FEATURES_BY_NAME]

    assert tuple(feature_fields) == FEATURE_NAMES
    assert list(fields)[len(fields) - len(FEATURE_NAMES) :] == list(FEATURE_NAMES)
    for spec in FEATURE_CATALOG:
        field = fields[spec.name]
        assert field.description == spec.description
        assert field.annotation is spec.type.value_type
        assert field.is_required()
