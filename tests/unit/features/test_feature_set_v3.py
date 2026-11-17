"""Feature set 3.0: the one-minute flow features and both extractors' agreement."""

import random
from datetime import timedelta
from typing import Any

import pytest

from packages.events.canonical import CanonicalEvent
from packages.features import (
    FEATURE_NAMES_V2,
    FEATURE_SET_V3,
    EventFeatureVector,
    EventRecord,
    FeatureVectorV3,
    HostFeatureState,
    ObservationPoint,
    extract_feature_vector,
    feature_names,
    vector_type,
)
from packages.features.functions import (
    connection_signature,
    dominant_signature_connections,
    size_class,
)
from tests.unit.features.test_feature_set_v2 import _random_event
from tests.unit.features.timeline import AS_OF, HOST, flow, icmp_flow, login, point

M1 = timedelta(minutes=1)
V3: dict[str, Any] = {"feature_set_version": FEATURE_SET_V3}


def test_set_3_0_extends_set_2_0() -> None:
    names = feature_names(FEATURE_SET_V3)
    assert names[: len(FEATURE_NAMES_V2)] == FEATURE_NAMES_V2
    assert names[len(FEATURE_NAMES_V2) :] == (
        "dominant_signature_connections_1m",
        "unique_destination_ports_1m",
        "unique_destination_ips_1m",
    )
    assert vector_type(FEATURE_SET_V3) is FeatureVectorV3


def test_size_classes_and_signatures() -> None:
    assert [size_class(v) for v in (None, 0, 1, 255, 256)] == [-1, 0, 1, 8, 9]
    small = flow(dst_port=80, bytes_sent=60, bytes_received=None)
    assert connection_signature(small)[1:] == (80, 6, -1)
    assert connection_signature(icmp_flow())[1] == -1


def test_a_flood_repeats_one_signature_and_ordinary_traffic_does_not() -> None:
    flood = [flow(dst_port=80, bytes_sent=60 + i % 3, bytes_received=0) for i in range(40)]
    mixed = [
        flow(dst_port=port, bytes_sent=size, bytes_received=size * 3)
        for port, size in ((443, 900), (443, 70_000), (53, 80), (22, 4_000))
    ]
    old = flow(ago=timedelta(minutes=2), dst_port=80, bytes_sent=60, bytes_received=0)
    at = point()
    assert dominant_signature_connections([*flood, old], at, M1) == 40
    assert dominant_signature_connections(mixed, at, M1) == 1
    assert dominant_signature_connections([login()], at, M1) == 0


def test_one_minute_fan_out() -> None:
    scan = [flow(dst_ip="10.0.0.9", dst_port=port) for port in range(1, 101)]
    vector = extract_feature_vector(scan, point(), **V3).feature_values()
    assert vector["unique_destination_ports_1m"] == 100
    assert vector["unique_destination_ips_1m"] == 1
    assert vector["dominant_signature_connections_1m"] == 1  # every port differs


def test_a_stored_3_0_record_round_trips() -> None:
    event = flow()
    vector = extract_feature_vector([event], point(), **V3)
    record = EventFeatureVector.from_vector(event.event_id, vector)
    assert record.feature_schema_version == FEATURE_SET_V3
    assert record.to_vector() == vector
    envelope = record.to_envelope(producer="test", trace_id="a" * 32)
    assert EventFeatureVector.from_envelope(envelope) == record


def _random_flow_heavy_event(rng: random.Random) -> CanonicalEvent:
    if rng.random() < 0.5:
        return _random_event(rng)
    return flow(
        ago=timedelta(seconds=rng.uniform(-30, 200)),
        latency=timedelta(seconds=rng.choice([0.0, rng.uniform(0, 30), rng.uniform(-300, 0)])),
        dst_ip=rng.choice(["10.0.0.9", "10.0.0.10", "198.51.100.3"]),
        dst_port=rng.choice([80, 443, 22]),
        bytes_sent=rng.choice([None, 60, 61, 900]),
        bytes_received=rng.choice([None, 0, 1_500]),
    )


@pytest.mark.parametrize("seed", range(8))
def test_the_incremental_state_equals_the_reference(seed: int) -> None:
    rng = random.Random(seed)
    events = [_random_flow_heavy_event(rng) for _ in range(150)]
    state = HostFeatureState(HOST, complete_since=AS_OF - timedelta(hours=1), **V3)
    for event in events:
        state.add(EventRecord.of(event))
    for event in sorted(events, key=lambda e: (e.received_at, e.event_id)):
        at = ObservationPoint.for_event(event)
        assert state.vector(at) == extract_feature_vector(events, at, **V3)
    for event in rng.sample(events, 20):
        at = ObservationPoint.for_event(event)
        assert state.vector(at) == extract_feature_vector(events, at, **V3)
