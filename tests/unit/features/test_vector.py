"""The FeatureVector model: completeness, bounds and serialization."""

from datetime import timedelta

import pytest
from pydantic import ValidationError

from packages.features import FEATURE_NAMES, FeatureVector, ObservationPoint
from tests.unit.features.timeline import AS_OF, HOST

VALUES: dict[str, int | float] = {
    "failed_logins_1m": 4,
    "failed_logins_5m": 9,
    "successful_logins_5m": 1,
    "unique_source_ips_5m": 3,
    "unique_destination_ports_5m": 2,
    "connection_count_1m": 5,
    "connection_count_5m": 12,
    "bytes_sent_5m": 10_000,
    "bytes_received_5m": 20_000,
    "process_spawn_count_5m": 6,
    "unique_processes_5m": 4,
    "event_rate": 5.4,
    "hour_of_day": 12,
    "day_of_week": 5,
}


def _document(**overrides: object) -> dict[str, object]:
    return {"host_id": HOST, "as_of": AS_OF, "known_at": AS_OF, **VALUES, **overrides}


def test_vector_holds_every_feature() -> None:
    vector = FeatureVector.model_validate(_document())

    assert vector.feature_set_version == "1.0"
    assert vector.failed_logins_1m == 4
    assert vector.event_rate == 5.4
    assert vector.feature_values() == VALUES
    assert tuple(vector.feature_values()) == FEATURE_NAMES


def test_array_is_in_catalog_order() -> None:
    vector = FeatureVector.model_validate(_document())

    assert vector.as_array() == tuple(float(VALUES[name]) for name in FEATURE_NAMES)
    assert all(type(value) is float for value in vector.as_array())


def test_vector_exposes_its_observation() -> None:
    vector = FeatureVector.model_validate(_document(known_at=AS_OF + timedelta(seconds=2)))

    assert vector.observation == ObservationPoint(
        host_id=HOST, as_of=AS_OF, known_at=AS_OF + timedelta(seconds=2)
    )


def test_vector_round_trips_through_json() -> None:
    vector = FeatureVector.model_validate(_document())

    assert FeatureVector.model_validate_json(vector.model_dump_json()) == vector


def test_rate_accepts_an_integral_value() -> None:
    vector = FeatureVector.model_validate(_document(event_rate=0))

    assert vector.event_rate == 0.0
    assert type(vector.event_rate) is float


@pytest.mark.parametrize("name", FEATURE_NAMES)
def test_every_feature_is_required(name: str) -> None:
    document = _document()
    del document[name]

    with pytest.raises(ValidationError):
        FeatureVector.model_validate(document)


@pytest.mark.parametrize(
    "overrides",
    [
        pytest.param({"failed_logins_1m": -1}, id="negative-count"),
        pytest.param({"failed_logins_1m": True}, id="bool-count"),
        pytest.param({"failed_logins_1m": 1.0}, id="float-count"),
        pytest.param({"failed_logins_1m": "1"}, id="string-count"),
        pytest.param({"event_rate": -0.1}, id="negative-rate"),
        pytest.param({"event_rate": float("nan")}, id="nan-rate"),
        pytest.param({"event_rate": float("inf")}, id="infinite-rate"),
        pytest.param({"hour_of_day": 24}, id="hour-24"),
        pytest.param({"day_of_week": 7}, id="day-7"),
        pytest.param({"feature_set_version": "2.0"}, id="other-version"),
        pytest.param({"known_at": AS_OF - timedelta(seconds=1)}, id="as-of-after-known-at"),
        pytest.param({"as_of": "2026-09-26T12:00:00"}, id="naive-as-of"),
        pytest.param({"host_id": None}, id="no-host"),
        pytest.param({"unknown_feature_5m": 1}, id="unknown-feature"),
    ],
)
def test_vector_rejects_invalid_values(overrides: dict[str, object]) -> None:
    with pytest.raises(ValidationError):
        FeatureVector.model_validate(_document(**overrides))


def test_errors_do_not_echo_input() -> None:
    with pytest.raises(ValidationError) as caught:
        FeatureVector.model_validate(_document(host_id="bad host secret-ish"))

    assert "secret-ish" not in str(caught.value)


def test_vector_is_immutable() -> None:
    vector = FeatureVector.model_validate(_document())

    with pytest.raises(ValidationError):
        vector.failed_logins_1m = 0  # type: ignore[misc]
