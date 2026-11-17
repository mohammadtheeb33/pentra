"""Feature set 4.0: one-minute counts of the observed event's own entities (Step 2.10).

The window is ``(t - 60 s, t]`` of event time at the observed event's time, over events
received by its receipt, each ``event_id`` once. The incremental state must equal the
reference extractor for any input order, including events whose event time is older
than events already processed (a long flow reported after short ones), and after the
history is compacted and loaded back.
"""

import random
from collections.abc import Sequence
from datetime import timedelta
from typing import Any

import pytest

from packages.events.canonical import CanonicalEvent
from packages.features import (
    FEATURE_SET_V3,
    FEATURE_SET_V4,
    EventFeatureVector,
    EventRecord,
    FeatureVectorV4,
    HostFeatureState,
    IncompleteHistoryError,
    ObservationPoint,
    extract_feature_vector,
    feature_names,
    vector_type,
)
from packages.features.observation import ObservationSubject
from tests.unit.features.test_feature_set_v3 import _random_flow_heavy_event
from tests.unit.features.timeline import AS_OF, HOST, flow, login, point

V4: dict[str, Any] = {"feature_set_version": FEATURE_SET_V4}
ENTITY = (
    "signature_count_1m",
    "service_count_1m",
    "source_rate_1m",
    "source_ports_1m",
    "source_hosts_1m",
    "destination_sources_1m",
)


def _entity(events: Sequence[CanonicalEvent], observed: CanonicalEvent) -> dict[str, int | float]:
    values = extract_feature_vector(events, ObservationPoint.for_event(observed), **V4)
    return {name: values.feature_values()[name] for name in ENTITY}


def test_set_4_0_extends_set_3_0() -> None:
    names = feature_names(FEATURE_SET_V4)
    assert names[: len(feature_names(FEATURE_SET_V3))] == feature_names(FEATURE_SET_V3)
    assert names[len(feature_names(FEATURE_SET_V3)) :] == ENTITY
    assert vector_type(FEATURE_SET_V4) is FeatureVectorV4


def test_a_port_scan_fans_its_source_out() -> None:
    scan = [
        flow(ago=timedelta(seconds=50 - i // 3), src_ip="203.0.113.7", dst_port=port)
        for i, port in enumerate(range(1, 101))
    ]
    other = flow(ago=timedelta(seconds=5), src_ip="198.51.100.2", dst_port=443)
    values = _entity([*scan, other], scan[-1])
    assert values["source_ports_1m"] == 100
    assert values["source_rate_1m"] == 100
    assert values["source_hosts_1m"] == 1
    assert _entity([*scan, other], other)["source_ports_1m"] == 1


def test_a_distributed_attack_converges_on_one_destination() -> None:
    sources = [
        flow(ago=timedelta(seconds=40 - i), src_ip=f"203.0.113.{i}", dst_ip="10.0.0.9")
        for i in range(1, 31)
    ]
    assert _entity(sources, sources[-1])["destination_sources_1m"] == 30


def test_a_flood_repeats_the_observed_signature_and_service() -> None:
    flood = [
        flow(ago=timedelta(seconds=30 - i / 10), dst_port=80, bytes_sent=60, bytes_received=0)
        for i in range(50)
    ]
    # Earlier than the observed connection, so inside its window; same service, larger.
    different = flow(ago=timedelta(seconds=31), dst_port=80, bytes_sent=70_000, bytes_received=0)
    values = _entity([*flood, different], flood[-1])
    assert values["signature_count_1m"] == 50
    assert values["service_count_1m"] == 51
    assert _entity([*flood, different], different)["signature_count_1m"] == 1


def test_the_window_slides_with_the_event_and_excludes_its_start() -> None:
    edge = flow(ago=timedelta(seconds=70), src_ip="203.0.113.7")
    inside = flow(ago=timedelta(seconds=69), src_ip="203.0.113.7")
    observed = flow(ago=timedelta(seconds=10), src_ip="203.0.113.7")
    # Observed at AS_OF - 10 s: the window is (AS_OF - 70 s, AS_OF - 10 s].
    assert _entity([edge, inside, observed], observed)["source_rate_1m"] == 2


def test_login_attempts_count_for_their_source_only_in_the_rate() -> None:
    attempts = [login(ago=timedelta(seconds=20 + i), src_ip="203.0.113.7") for i in range(5)]
    connection = flow(ago=timedelta(seconds=5), src_ip="203.0.113.7", dst_port=22)
    values = _entity([*attempts, connection], connection)
    assert values["source_rate_1m"] == 6
    assert values["source_ports_1m"] == 1
    # Observed earlier than the connection: the source had reached no port yet.
    assert _entity([*attempts, connection], attempts[0])["source_ports_1m"] == 0


def test_events_without_the_entity_and_unobserved_points_count_zero() -> None:
    process_event = flow(ago=timedelta(seconds=5))
    vector = extract_feature_vector([process_event], point(), **V4).feature_values()
    assert all(vector[name] == 0 for name in ENTITY)  # point() observes no event
    assert ObservationSubject.of(login(src_ip=None)) == ObservationSubject()


def test_an_event_received_later_never_changes_an_earlier_vector() -> None:
    observed = flow(ago=timedelta(seconds=20), src_ip="203.0.113.7")
    later = flow(ago=timedelta(seconds=25), latency=timedelta(seconds=30), src_ip="203.0.113.7")
    # ``later`` happened before ``observed`` but was received after it: not known then.
    assert _entity([observed, later], observed)["source_rate_1m"] == 1


def test_an_older_event_received_after_newer_ones_is_exact_online() -> None:
    """The reviewer's case: 10:00:40, 10:00:50, 10:01:10 processed, then 10:00:45 arrives."""
    at = AS_OF - timedelta(seconds=30)
    times = (40, 50, 70)  # seconds after AS_OF - 100 s, received immediately
    early = [
        flow(ago=timedelta(seconds=100 - second), src_ip="203.0.113.7", dst_port=second)
        for second in times
    ]
    late_start = flow(
        ago=timedelta(seconds=100 - 45),
        latency=timedelta(seconds=40),  # a long flow, reported after the others
        src_ip="203.0.113.7",
        dst_port=45,
    )
    events = [*early, late_start]
    state = HostFeatureState(HOST, complete_since=at - timedelta(hours=1), **V4)
    for event in sorted(events, key=lambda e: e.received_at):
        state.add(EventRecord.of(event))
        observation = ObservationPoint.for_event(event)
        assert state.vector(observation) == extract_feature_vector(events, observation, **V4)


@pytest.mark.parametrize("seed", range(10))
def test_the_incremental_state_equals_the_reference(seed: int) -> None:
    rng = random.Random(seed)
    events = [_random_flow_heavy_event(rng) for _ in range(160)]
    state = HostFeatureState(HOST, complete_since=AS_OF - timedelta(hours=1), **V4)
    for event in events:
        state.add(EventRecord.of(event))
    for event in sorted(events, key=lambda e: (e.received_at, e.event_id)):
        at = ObservationPoint.for_event(event)
        assert state.vector(at) == extract_feature_vector(events, at, **V4)
    for event in rng.sample(events, 25):  # observations behind the windows: scanned
        at = ObservationPoint.for_event(event)
        assert state.vector(at) == extract_feature_vector(events, at, **V4)


@pytest.mark.parametrize("seed", range(4))
def test_compacted_history_is_refused_then_exact_after_backfill(seed: int) -> None:
    rng = random.Random(seed)
    events = sorted(
        (_random_flow_heavy_event(rng) for _ in range(120)), key=lambda e: e.received_at
    )
    state = HostFeatureState(HOST, complete_since=AS_OF - timedelta(hours=1), **V4)
    for event in events:
        state.add(EventRecord.of(event))
        state.vector(ObservationPoint.for_event(event))
    newest = max(ObservationPoint.for_event(event).as_of for event in events)
    state.compact(newest - timedelta(seconds=30))
    oldest = min(events, key=lambda e: ObservationPoint.for_event(e).as_of)
    at = ObservationPoint.for_event(oldest)
    with pytest.raises(IncompleteHistoryError):
        state.vector(at)
    since = at.as_of - timedelta(minutes=10)
    state.backfill((EventRecord.of(event) for event in events), since=since)
    assert state.vector(at) == extract_feature_vector(events, at, **V4)


def test_a_stored_4_0_record_round_trips() -> None:
    event = flow()
    vector = extract_feature_vector([event], ObservationPoint.for_event(event), **V4)
    record = EventFeatureVector.from_vector(event.event_id, vector)
    assert record.feature_schema_version == FEATURE_SET_V4
    assert record.to_vector() == vector
    envelope = record.to_envelope(producer="test", trace_id="a" * 32)
    assert EventFeatureVector.from_envelope(envelope) == record
