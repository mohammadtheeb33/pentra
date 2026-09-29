"""The clustering space admits only the 12 derived behavioral features, log-scaled."""

import math
from typing import Any
from uuid import uuid4

import numpy as np
import pytest
from pydantic import ValidationError

from packages.clustering import CLUSTER_FEATURE_SET, CLUSTER_FEATURES, AnomalyPoint, decode, encode
from tests.unit.clustering.samples import START

QUIET = dict.fromkeys(CLUSTER_FEATURES, 0.0)


def test_the_feature_set_is_the_windowed_behavior_without_calendar_or_identity() -> None:
    assert CLUSTER_FEATURE_SET == "cluster-features-v1"
    assert CLUSTER_FEATURES == (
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
    )


def test_axes_count_orders_of_magnitude() -> None:
    values = {**QUIET, "failed_logins_1m": 9, "bytes_sent_5m": 999_999, "event_rate": 0.0}
    point = encode(values)
    assert point[CLUSTER_FEATURES.index("failed_logins_1m")] == 1.0
    assert point[CLUSTER_FEATURES.index("bytes_sent_5m")] == pytest.approx(6.0)
    assert point[CLUSTER_FEATURES.index("event_rate")] == 0.0
    assert decode(2.0) == pytest.approx(99.0)
    assert all(
        decode(float(value)) == pytest.approx(values[name])
        for name, value in zip(CLUSTER_FEATURES, point, strict=True)
    )


def test_the_transform_does_not_depend_on_other_points() -> None:
    values = {**QUIET, "connection_count_5m": 1234}
    assert np.array_equal(encode(values), encode(dict(values)))


@pytest.mark.parametrize(
    "values",
    [
        {name: 0.0 for name in CLUSTER_FEATURES if name != "event_rate"},  # missing
        {**QUIET, "hour_of_day": 3},  # calendar is not an axis
        {**QUIET, "username": 1},  # identity is not an axis
        {**QUIET, "failed_logins_1m": -1},
        {**QUIET, "failed_logins_1m": math.nan},
        {**QUIET, "bytes_sent_5m": math.inf},
        {**QUIET, "event_rate": True},
        {**QUIET, "event_rate": "5"},
    ],
)
def test_anything_but_finite_derived_features_is_refused(values: dict[str, Any]) -> None:
    with pytest.raises(ValueError, match="clustering"):
        encode(values)


def point(**changes: object) -> dict[str, object]:
    return {
        "anomaly_result_id": uuid4(),
        "host_id": "web-1",
        "observed_at": START,
        "detected_at": START,
        "final_score": 0.9,
        "features": QUIET,
        **changes,
    }


def test_a_valid_anomaly_point() -> None:
    anomaly = AnomalyPoint.model_validate(
        point(reason_codes=("MULTI_MODEL_AGREEMENT",), statistical_top_features=("event_rate",))
    )
    assert anomaly.reason_codes == ("MULTI_MODEL_AGREEMENT",)


@pytest.mark.parametrize(
    "change",
    [
        {"features": {**QUIET, "password": 1.0}},
        {"features": {**QUIET, "day_of_week": 2}},
        {"payload": {"command_line": "secret"}},  # raw telemetry has no place here
        {"src_ip": "203.0.113.7"},
        {"username": "alice"},
        {"final_score": 1.5},
        {"final_score": math.nan},
        {"observed_at": "2026-09-27T00:00:00"},  # naive time
        {"host_id": ""},
        {"reason_codes": ("not a code",)},
        {"statistical_top_features": ("password",)},
    ],
)
def test_anomaly_points_carry_derived_values_only(change: dict[str, object]) -> None:
    with pytest.raises(ValidationError):
        AnomalyPoint.model_validate(point(**change))


def test_errors_never_echo_input_values() -> None:
    with pytest.raises(ValidationError) as error:
        AnomalyPoint.model_validate(point(host_id="x" * 300 + "secret-marker"))
    assert "secret-marker" not in str(error.value)
