"""Explicit overflow of the rolling state, and ingest counters no limit affects (Step 2.10-c).

With ``limit`` M, the (M + 1)-th held event is dropped: the state never claims a window is
complete while a dropped event may be in it, values meanwhile are lower bounds of the
reference, and completeness returns only once compaction has passed every dropped event
(windows reaching back then load history) or the state is rebuilt from history.
"""

import random
from datetime import timedelta
from typing import Any

import pytest

from packages.events.canonical import CanonicalEvent
from packages.features import (
    FEATURE_SET_V4,
    Admission,
    EventRecord,
    HostFeatureState,
    IncompleteHistoryError,
    ObservationPoint,
    extract_feature_vector,
)
from packages.features.ingest import IngestCounters, ingest_counts
from packages.features.rolling import DroppedSpan
from tests.unit.features.test_feature_set_v3 import _random_flow_heavy_event
from tests.unit.features.timeline import AS_OF, HOST, flow, login

V4: dict[str, Any] = {"feature_set_version": FEATURE_SET_V4}
LIMIT = 100


def _flood(count: int, *, start_seconds: float = 240.0, step: float = 0.5) -> list[CanonicalEvent]:
    """``count`` connections from one source, one every ``step`` seconds, received at once."""
    return [
        flow(ago=timedelta(seconds=start_seconds - index * step), src_ip="203.0.113.7", dst_port=80)
        for index in range(count)
    ]


def _span(state: HostFeatureState) -> DroppedSpan | None:
    """Read the span afresh (a property mypy would keep narrowed across asserts)."""
    return state.dropped


def _state(limit: int = LIMIT) -> HostFeatureState:
    return HostFeatureState(HOST, complete_since=AS_OF - timedelta(hours=1), limit=limit, **V4)


def test_the_event_beyond_the_limit_is_dropped_and_marks_its_windows_incomplete() -> None:
    events = _flood(LIMIT + 1)
    state = _state()
    admissions = [state.add(EventRecord.of(event)) for event in events]

    assert admissions[:LIMIT] == [Admission.ADDED] * LIMIT
    assert admissions[LIMIT] is Admission.DROPPED
    assert state.dropped is not None
    assert state.dropped.count == 1
    last = ObservationPoint.for_event(events[-1])
    assert not state.complete(last)
    assert state.complete(ObservationPoint.for_event(events[0]))  # before any dropped event


def test_values_while_overflowing_are_lower_bounds_of_the_reference() -> None:
    events = _flood(LIMIT + 40)
    state = _state()
    for event in events:
        state.add(EventRecord.of(event))
    at = ObservationPoint.for_event(events[-1])
    online = state.vector(at).feature_values()
    reference = extract_feature_vector(events, at, **V4).feature_values()
    assert online["connection_count_1m"] < reference["connection_count_1m"]
    assert all(
        online[name] <= reference[name]
        for name in reference
        if name not in ("hour_of_day", "day_of_week", "login_failure_ratio_5m", "event_rate_5m")
    )


def test_an_old_event_leaving_the_window_does_not_restore_completeness() -> None:
    events = _flood(LIMIT + 5)
    state = _state()
    for event in events:
        state.add(EventRecord.of(event))
    later = flow(ago=timedelta(seconds=60), src_ip="198.51.100.9")
    state.add(EventRecord.of(later))  # still full: dropped too
    at = ObservationPoint.for_event(later)
    # The flood's first events left this window, but the dropped span did not.
    assert not state.complete(at)


def test_completeness_returns_once_compaction_passes_every_dropped_event() -> None:
    events = _flood(LIMIT + 10, start_seconds=600.0, step=1.0)
    state = _state()
    for event in events:
        state.add(EventRecord.of(event))
        state.vector(ObservationPoint.for_event(event))
    assert state.dropped is not None
    # Compaction never takes events from a window still over them: first the stream moves
    # on (an observation after the longest window), then the dropped span can be passed.
    state.compact(state.dropped.last_event_time + timedelta(seconds=1))
    assert state.dropped is not None
    state.vector(
        ObservationPoint(
            host_id=HOST,
            as_of=AS_OF - timedelta(seconds=20),
            known_at=AS_OF - timedelta(seconds=20),
        )
    )
    state.compact(state.dropped.last_event_time + timedelta(seconds=1))
    assert _span(state) is None

    quiet = flow(ago=timedelta(seconds=10), src_ip="198.51.100.9")
    assert state.add(EventRecord.of(quiet)) is not Admission.DROPPED
    at = ObservationPoint.for_event(quiet)
    assert state.complete(at)
    assert state.vector(at) == extract_feature_vector([*events, quiet], at, **V4)
    old = ObservationPoint.for_event(events[-1])
    with pytest.raises(IncompleteHistoryError):  # reaching the dropped events: load history
        state.vector(old)


def test_a_rebuilt_state_is_exact() -> None:
    events = _flood(LIMIT + 30)
    state = _state()
    for event in events:
        state.add(EventRecord.of(event))
    rebuilt = _state(limit=10 * LIMIT)
    rebuilt.backfill(
        (EventRecord.of(event) for event in events), since=AS_OF - timedelta(minutes=30)
    )
    at = ObservationPoint.for_event(events[-1])
    assert rebuilt.dropped is None
    assert rebuilt.vector(at) == extract_feature_vector(events, at, **V4)


def test_a_lowered_limit_applies_to_new_events() -> None:
    events = _flood(60)
    state = _state(limit=1_000)
    for event in events[:40]:
        state.add(EventRecord.of(event))
    state.limit = 40
    assert state.add(EventRecord.of(events[40])) is Admission.DROPPED


@pytest.mark.parametrize("seed", range(5))
def test_an_unlimited_state_never_overflows(seed: int) -> None:
    rng = random.Random(seed)
    events = [_random_flow_heavy_event(rng) for _ in range(150)]
    state = HostFeatureState(HOST, complete_since=AS_OF - timedelta(hours=1), **V4)
    for event in events:
        assert state.add(EventRecord.of(event)) is not Admission.DROPPED
    assert state.dropped is None
    assert all(state.complete(ObservationPoint.for_event(event)) for event in events)


# ------------------------------------------------------------------------- ingest counters


@pytest.mark.parametrize("seed", range(6))
def test_ingest_counters_equal_the_reference_and_stay_bounded(seed: int) -> None:
    rng = random.Random(seed)
    events = sorted(
        (_random_flow_heavy_event(rng) for _ in range(200)), key=lambda event: event.received_at
    )
    counters = IngestCounters(retention_seconds=120)
    for index, event in enumerate(events):
        counters.add(event)
        # Read once later events (up to the lateness) were already counted, as online.
        reference = ingest_counts(events, event.received_at)
        assert counters.read(event.received_at) == reference, index
        assert len(counters) <= 122


def test_ingest_excludes_the_observed_second_and_counts_failures_and_bytes() -> None:
    same_second = flow(ago=timedelta(seconds=10), bytes_sent=100, bytes_received=50)
    earlier = flow(ago=timedelta(seconds=30), bytes_sent=1_000, bytes_received=0)
    failures = [login(ago=timedelta(seconds=20 + i)) for i in range(3)]
    counts = ingest_counts([same_second, earlier, *failures], same_second.received_at)
    assert counts.events == 4
    assert counts.connections == 1
    assert counts.connection_bytes == 1_000
    assert counts.failed_logins == 3
