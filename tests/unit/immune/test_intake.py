"""The Phase 2 → Phase 3 contract: only final fused anomalies are accepted."""

import json
from typing import Any

import pytest

from packages.events import EventEnvelope
from packages.fusion.contracts import FusionResult, contribution
from packages.fusion.engine import fuse
from packages.immune.intake import (
    COMPONENT_EVENT_TYPES,
    FINAL_EVENT_TYPE,
    RejectedAnomalyError,
    parse_final_anomaly,
)
from packages.kafka.serialization import serialize_envelope
from tests.unit.detection.samples import sample
from tests.unit.fusion.helpers import policy, results, version


def fused(scores: tuple[float, float, float] = (0.2, 0.6, 0.9)) -> FusionResult:
    vector = sample(1)
    signals = {
        name: contribution(name, result, vector, expected_version=version(result))
        for name, result in results(vector, scores).items()
    }
    return fuse(vector, signals, policy())


def encoded(envelope: EventEnvelope) -> bytes:
    return serialize_envelope(envelope)


def edited(envelope: EventEnvelope, **payload: Any) -> bytes:  # noqa: ANN401
    return encoded(envelope.model_copy(update={"payload": {**envelope.payload, **payload}}))


def reason(value: bytes | None) -> str:
    with pytest.raises(RejectedAnomalyError) as caught:
        parse_final_anomaly(value)
    return caught.value.reason


def test_a_final_fused_anomaly_is_accepted() -> None:
    result = fused()
    envelope = result.to_envelope(producer="adis-fusion", trace_id="a" * 32)

    accepted = parse_final_anomaly(encoded(envelope))

    assert accepted.result == result
    assert accepted.id == result.id == envelope.event_id
    assert accepted.trace_id == "a" * 32
    assert envelope.event_type == FINAL_EVENT_TYPE


def test_component_scores_are_refused() -> None:
    vector = sample(1)
    envelopes = [
        item.to_envelope(producer="adis-detector", trace_id="b" * 32)
        for item in results(vector).values()
    ]

    assert {envelope.event_type for envelope in envelopes} == COMPONENT_EVENT_TYPES
    assert [reason(encoded(envelope)) for envelope in envelopes] == ["component_score"] * 3


def test_other_event_types_and_versions_are_refused() -> None:
    envelope = fused().to_envelope(producer="adis-fusion", trace_id="a" * 32)

    assert reason(encoded(envelope.model_copy(update={"event_type": "feature.vector"}))) == (
        "wrong_event_type"
    )
    assert envelope.event_version == 2  # levelled result (fusion weighted-mean-v3)
    for wrong in (1, 3):
        assert reason(encoded(envelope.model_copy(update={"event_version": wrong}))) == (
            "unsupported_version"
        )


@pytest.mark.parametrize(
    "value", [None, b"", b"not json", b"[]", b'{"event_type": "detector.anomaly_fused"}']
)
def test_undecodable_records_are_refused(value: bytes | None) -> None:
    assert reason(value) == "undecodable"


@pytest.mark.parametrize(
    "changes",
    [
        {"final_anomaly_score": 1.5},
        {"final_anomaly_score": -0.1},
        {"final_anomaly_score": "0.9"},
        {"final_anomaly_score": 0.123},  # disagrees with the stored evidence
        {"if_score": 2.0},
        {"degraded": True},  # disagrees with the missing detectors
        {"missing_detectors": ["statistical"]},
        {"host_id": "../etc"},
        {"unknown": 1},
    ],
)
def test_malformed_results_are_refused(changes: dict[str, Any]) -> None:
    envelope = fused().to_envelope(producer="adis-fusion", trace_id="a" * 32)

    assert reason(edited(envelope, **changes)) == "invalid_result"


@pytest.mark.parametrize("token", ["NaN", "Infinity", "-Infinity"])
def test_non_finite_scores_are_refused(token: str) -> None:
    envelope = fused().to_envelope(producer="adis-fusion", trace_id="a" * 32)
    document = json.loads(encoded(envelope))
    raw = json.dumps(document).replace(
        f'"final_anomaly_score": {document["payload"]["final_anomaly_score"]}',
        f'"final_anomaly_score": {token}',
    )
    assert token in raw

    assert reason(raw.encode()) in {"undecodable", "invalid_result"}


def test_inconsistent_identities_are_refused() -> None:
    result = fused()
    envelope = result.to_envelope(producer="adis-fusion", trace_id="a" * 32)
    other = fused((0.9, 0.9, 0.9))

    assert reason(edited(envelope, id=str(other.feature_vector_id))) == "identity_mismatch"
    assert reason(encoded(envelope.model_copy(update={"event_id": other.feature_vector_id}))) == (
        "identity_mismatch"
    )
    payload = dict(envelope.payload)
    payload.pop("id")
    assert reason(encoded(envelope.model_copy(update={"payload": payload}))) == (
        "identity_mismatch"
    )
