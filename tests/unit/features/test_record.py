"""EventFeatureVector: the stored and streamed contract of one event's features."""

from datetime import timedelta
from uuid import UUID, uuid4

import pytest
from pydantic import ValidationError

from packages.events import EventEnvelope
from packages.events.canonical import CanonicalEvent
from packages.features import (
    FEATURE_VECTOR_EVENT_TYPE,
    MAX_AGGREGATION_WINDOW,
    EventFeatureVector,
    FeatureVectorError,
    ObservationPoint,
    extract_feature_vector,
    feature_vector_id,
)
from packages.features.record import FEATURE_VECTOR_NAMESPACE
from tests.unit.features.timeline import flow, login

TRACE = "4bf92f3577b34da6a3ce929d0e0e4736"


def _record() -> EventFeatureVector:
    event = login(latency=timedelta(seconds=2))
    events: list[CanonicalEvent] = [event, flow(), login(ago=timedelta(seconds=40))]
    vector = extract_feature_vector(events, ObservationPoint.for_event(event))
    return EventFeatureVector.from_vector(event.event_id, vector)


def test_vector_ids_are_derived_from_the_event_and_version() -> None:
    event_id = UUID("0f8b0a8e-5d0c-4d7b-9d0e-2b8f3f0c9a11")

    assert feature_vector_id(event_id, "1.0") == feature_vector_id(event_id, "1.0")
    assert feature_vector_id(event_id, "1.0") != feature_vector_id(event_id, "2.0")
    assert feature_vector_id(event_id, "1.0").version == 5
    # Pinned: stored ids must never change, or recomputations would add rows.
    assert UUID("5f0c3a8e-2b1d-4c7e-9a4f-6d8e1b2c3a90") == FEATURE_VECTOR_NAMESPACE
    assert feature_vector_id(event_id, "1.0") == UUID("7d905be6-53bc-50d4-9fa8-59aa0bb8a3a0")


def test_record_mirrors_the_vector() -> None:
    record = _record()
    vector = record.to_vector()

    assert record.window_end == vector.as_of
    assert record.window_start == vector.as_of - MAX_AGGREGATION_WINDOW
    assert record.known_at == vector.known_at
    assert record.feature_schema_version == "1.0"
    assert record.features == vector.feature_values()
    assert record.observation == vector.observation


def test_record_round_trips_through_json() -> None:
    record = _record()

    assert EventFeatureVector.model_validate_json(record.model_dump_json()) == record


def _document(**overrides: object) -> dict[str, object]:
    return {**_record().model_dump(mode="json"), **overrides}


@pytest.mark.parametrize(
    "overrides",
    [
        pytest.param({"id": str(uuid4())}, id="random-id"),
        pytest.param({"feature_schema_version": "2.0"}, id="unknown-version"),
        pytest.param({"window_start": "2026-09-26T11:00:00Z"}, id="wrong-window"),
        pytest.param({"known_at": "2026-09-26T11:00:00Z"}, id="known-before-window-end"),
        pytest.param({"extra": 1}, id="unknown-field"),
    ],
)
def test_inconsistent_records_are_rejected(overrides: dict[str, object]) -> None:
    with pytest.raises(ValidationError):
        EventFeatureVector.model_validate(_document(**overrides))


@pytest.mark.parametrize(
    "change",
    [
        pytest.param(lambda f: f.pop("event_rate"), id="missing-feature"),
        pytest.param(lambda f: f.update(extra_feature_5m=1), id="unknown-feature"),
        pytest.param(lambda f: f.update(failed_logins_1m=-1), id="negative"),
        pytest.param(lambda f: f.update(failed_logins_1m=1.5), id="float-count"),
        pytest.param(lambda f: f.update(hour_of_day=24), id="out-of-range"),
    ],
)
def test_features_must_match_their_version(change: object) -> None:
    features = dict(_record().features)
    assert callable(change)
    change(features)

    with pytest.raises(ValidationError, match="features do not match"):
        EventFeatureVector.model_validate(_document(features=features))


def test_envelope_carries_the_vector_id_version_and_trace() -> None:
    record = _record()

    envelope = record.to_envelope(producer="adis-feature-generator", trace_id=TRACE)

    assert envelope.event_id == record.id
    assert envelope.event_type == FEATURE_VECTOR_EVENT_TYPE
    assert envelope.event_version == 1
    assert envelope.timestamp == record.window_end
    assert envelope.trace_id == TRACE
    assert EventFeatureVector.from_envelope(envelope) == record


def _envelope(**overrides: object) -> EventEnvelope:
    envelope = _record().to_envelope(producer="adis-feature-generator", trace_id=TRACE)
    return envelope.model_copy(update=overrides)


@pytest.mark.parametrize(
    ("overrides", "message"),
    [
        pytest.param({"event_type": "network.flow"}, "not a feature vector", id="other-type"),
        pytest.param({"event_version": 2}, "disagrees", id="other-version"),
        pytest.param({"event_id": uuid4()}, "disagrees", id="other-id"),
    ],
)
def test_foreign_or_inconsistent_envelopes_are_refused(
    overrides: dict[str, object], message: str
) -> None:
    with pytest.raises(FeatureVectorError, match=message):
        EventFeatureVector.from_envelope(_envelope(**overrides))


def test_unsupported_schema_versions_are_refused_by_name() -> None:
    payload = {**_record().model_dump(mode="json"), "feature_schema_version": "9.0"}

    with pytest.raises(FeatureVectorError, match="unsupported feature_schema_version"):
        EventFeatureVector.from_envelope(_envelope(payload=payload))


def test_invalid_payload_errors_name_fields_not_values() -> None:
    payload = {**_record().model_dump(mode="json"), "host_id": "bad host secret-ish"}

    with pytest.raises(FeatureVectorError, match="host_id") as caught:
        EventFeatureVector.from_envelope(_envelope(payload=payload))

    assert "secret-ish" not in str(caught.value)
