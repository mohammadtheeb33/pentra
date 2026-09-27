"""The rolling host state: identical to the reference functions, and incremental."""

import random
from collections.abc import Sequence
from datetime import UTC, datetime, timedelta

import pytest

from packages.events.canonical import CanonicalEvent, NetworkProtocol
from packages.features import (
    MAX_AGGREGATION_WINDOW,
    Admission,
    EventRecord,
    FeatureVector,
    HostFeatureState,
    IncompleteHistoryError,
    ObservationPoint,
    event_time,
    extract_feature_vector,
    rolling,
)
from tests.unit.features.test_extractor import _random_event
from tests.unit.features.timeline import (
    AS_OF,
    HOST,
    OTHER_HOST,
    flow,
    icmp_flow,
    login,
    point,
    process,
    system,
)

S = timedelta(seconds=1)
M1 = timedelta(minutes=1)
EPOCH = datetime(2000, 1, 1, tzinfo=UTC)
SEEDS = range(40)


def _state(complete_since: datetime = EPOCH) -> HostFeatureState:
    return HostFeatureState(HOST, complete_since=complete_since)


def _score(state: HostFeatureState, event: CanonicalEvent) -> FeatureVector:
    return state.vector(ObservationPoint.for_event(event))


# ------------------------------------------------------------------------------ records


def test_login_attempts_are_classified_with_their_outcome_and_source() -> None:
    failed = EventRecord.of(login(src_ip="203.0.113.7"))
    succeeded = EventRecord.of(login(success=True))
    logout = EventRecord.of(login(event_type="authentication.logout", success=True))

    assert (failed.login, str(failed.source_ip)) == (False, "203.0.113.7")
    assert succeeded.login is True
    assert (logout.login, logout.source_ip) == (None, None)


def test_connections_carry_their_destination_and_bytes() -> None:
    record = EventRecord.of(flow(dst_port=53, protocol="udp", bytes_sent=5, bytes_received=None))
    closing = EventRecord.of(flow(event_type="network.connection_closed", bytes_sent=9))
    portless = EventRecord.of(icmp_flow())

    assert record.connection
    assert record.destination == (NetworkProtocol.UDP, 53)
    assert (record.bytes_sent, record.bytes_received) == (5, None)
    assert (closing.connection, closing.bytes_sent, closing.source_ip) == (False, None, None)
    assert (portless.connection, portless.destination) == (True, None)


def test_process_events_carry_their_name_and_spawn_flag() -> None:
    started = EventRecord.of(process(process_name="bash"))
    ended = EventRecord.of(process(process_name="bash", event_type="process.terminated"))

    assert (started.spawn, started.process_name) == (True, "bash")
    assert (ended.spawn, ended.process_name) == (False, "bash")


def test_records_sit_at_the_feature_event_time() -> None:
    forged = login(latency=-timedelta(hours=1))

    record = EventRecord.of(forged)

    assert record.event_time == event_time(forged) == forged.received_at
    assert EventRecord.of(system()).login is None


# ------------------------------------------------------------------------------ admission


def test_admission_reports_new_duplicate_and_late_events() -> None:
    state = _state()
    first, second, straggler = login(ago=30 * S), login(ago=10 * S), login(ago=40 * S)

    assert state.add(EventRecord.of(first)) is Admission.ADDED
    assert state.add(EventRecord.of(first)) is Admission.DUPLICATE
    state.add(EventRecord.of(second))
    _score(state, second)
    assert state.add(EventRecord.of(straggler)) is Admission.LATE
    assert len(state) == 3


def test_a_late_event_counts_from_then_on() -> None:
    state = _state()
    scored, straggler = login(ago=10 * S), login(ago=20 * S)
    state.add(EventRecord.of(scored))
    before = state.vector(point(known_at=AS_OF))

    state.add(EventRecord.of(straggler))
    after = state.vector(point(known_at=AS_OF + S))

    assert (before.failed_logins_1m, after.failed_logins_1m) == (1, 2)


# ------------------------------------------------------------------------------ parity


def _arrival_order(
    events: Sequence[CanonicalEvent], rng: random.Random, disorder: timedelta
) -> list[CanonicalEvent]:
    """Receipt order, with each event delayed by up to ``disorder``."""
    delays = {event.event_id: rng.uniform(0, disorder.total_seconds()) for event in events}
    return sorted(
        events, key=lambda event: event.received_at + timedelta(seconds=delays[event.event_id])
    )


def _history(
    events: Sequence[CanonicalEvent], since: datetime, received_until: datetime
) -> list[EventRecord]:
    """What the database returns: timestamp after ``since``, received by the bound."""
    return [
        EventRecord.of(event)
        for event in events
        if event.timestamp > since and event.received_at <= received_until
    ]


def _stream(seed: int, *, slack: timedelta) -> tuple[int, int]:
    """Replay a random stream like the feature generator; returns (scored, backfills).

    Events arrive in receipt order, each delayed by up to the allowed lateness, and some
    were spooled at the source for minutes before being received. An event is scored
    once an event received ``lateness`` after it has arrived; history is compacted behind
    the latest observation and backfilled from the full stream (the database) when an
    older event needs it. Every vector must equal the reference computation.
    """
    rng = random.Random(seed)
    lateness = timedelta(seconds=20)
    events = [_random_event(rng, host=HOST) for _ in range(120)]
    events += [
        login(
            ago=timedelta(seconds=rng.uniform(300, 600)),
            latency=timedelta(seconds=rng.uniform(240, 480)),
            success=rng.random() < 0.5,
        )
        for _ in range(8)
    ]
    state = _state(complete_since=AS_OF - timedelta(hours=3))
    arrived: list[CanonicalEvent] = []
    pending: list[CanonicalEvent] = []
    newest: datetime | None = None
    latest: datetime | None = None
    scored = backfills = 0

    def score(ready: list[CanonicalEvent]) -> None:
        nonlocal scored, backfills, latest
        for event in sorted(ready, key=lambda e: (e.received_at, e.event_id)):
            at = ObservationPoint.for_event(event)
            try:
                vector = state.vector(at)
            except IncompleteHistoryError as gap:
                assert newest is not None
                since = gap.needed_since - slack
                state.backfill(_history(arrived, since, newest), since=since)
                backfills += 1
                vector = state.vector(at)
            assert vector == extract_feature_vector(events, at)
            scored += 1
            latest = at.as_of if latest is None else max(latest, at.as_of)
        if latest is not None:
            keep_from = min([latest, *(event_time(e) for e in pending)])
            state.compact(keep_from - MAX_AGGREGATION_WINDOW - slack)

    for event in _arrival_order(events, rng, disorder=lateness):
        arrived.append(event)
        state.add(EventRecord.of(event))
        pending.append(event)
        newest = event.received_at if newest is None else max(newest, event.received_at)
        ready = [e for e in pending if e.received_at <= newest - lateness]
        pending = [e for e in pending if e.received_at > newest - lateness]
        if ready:
            score(ready)
    score(pending)
    return scored, backfills


@pytest.mark.parametrize("seed", SEEDS)
@pytest.mark.parametrize("slack", [timedelta(0), timedelta(seconds=30), timedelta(minutes=5)])
def test_streaming_equals_the_reference_under_bounded_reordering(
    seed: int, slack: timedelta
) -> None:
    scored, _ = _stream(seed, slack=slack)

    assert scored == 128


def test_the_stream_replay_exercises_backfills() -> None:
    backfills = sum(_stream(seed, slack=timedelta(0))[1] for seed in SEEDS)

    assert backfills > 0


@pytest.mark.parametrize("seed", range(10))
def test_backward_observations_are_exact_and_leave_the_windows_intact(seed: int) -> None:
    rng = random.Random(seed)
    events = [_random_event(rng, host=HOST) for _ in range(80)]
    state = _state()
    for event in events:
        state.add(EventRecord.of(event))
    points = [ObservationPoint.for_event(event) for event in events]
    rng.shuffle(points)

    for at in points:
        assert state.vector(at) == extract_feature_vector(events, at)


def test_other_hosts_events_are_never_added_by_callers_but_observation_is_checked() -> None:
    state = _state()

    with pytest.raises(ValueError, match="another host"):
        state.vector(point(host=OTHER_HOST))


# ------------------------------------------------------------------------------ history


def test_observations_before_the_complete_history_are_refused() -> None:
    state = _state(complete_since=AS_OF - M1)
    event = login(ago=10 * S)
    state.add(EventRecord.of(event))

    with pytest.raises(IncompleteHistoryError) as caught:
        _score(state, event)

    assert caught.value.host_id == HOST
    assert caught.value.needed_since == event.timestamp - MAX_AGGREGATION_WINDOW


def test_backfill_extends_the_history_and_skips_what_is_held() -> None:
    state = _state(complete_since=AS_OF - M1)
    older, recent = login(ago=3 * M1), login(ago=10 * S)
    state.add(EventRecord.of(recent))
    since = AS_OF - timedelta(minutes=10)

    state.backfill([EventRecord.of(older), EventRecord.of(recent)], since=since)

    assert state.complete_since == since
    assert len(state) == 2
    assert _score(state, recent) == extract_feature_vector([older, recent], point_for(recent))


def point_for(event: CanonicalEvent) -> ObservationPoint:
    return ObservationPoint.for_event(event)


def test_compaction_forgets_old_events_but_never_inside_a_window() -> None:
    state = _state()
    old, recent = system(ago=20 * M1), system(ago=10 * S)
    for event in (old, recent):
        state.add(EventRecord.of(event))
    _score(state, recent)

    removed = state.compact(AS_OF)  # asks for too much: clamped to the 5-minute window

    assert removed == 1
    assert state.complete_since == recent.timestamp - MAX_AGGREGATION_WINDOW
    assert len(state) == 1
    assert _score(state, recent).event_rate == pytest.approx(0.2)


def test_compaction_below_the_complete_history_does_nothing() -> None:
    state = _state(complete_since=AS_OF)

    assert state.compact(AS_OF - M1) == 0
    assert state.complete_since == AS_OF


# ------------------------------------------------------------------------------ cost


def test_each_event_enters_each_window_once(monkeypatch: pytest.MonkeyPatch) -> None:
    """Scoring n events in order costs O(n) window updates, not O(n^2)."""
    additions = 0
    original = rolling._WindowStats.add

    def counting_add(self: rolling._WindowStats, record: EventRecord) -> None:
        nonlocal additions
        additions += 1
        original(self, record)

    monkeypatch.setattr(rolling._WindowStats, "add", counting_add)
    state = _state()
    events = [flow(ago=timedelta(milliseconds=100 * (2_000 - i)), dst_port=i) for i in range(2_000)]
    for event in events:
        state.add(EventRecord.of(event))
        _score(state, event)

    assert additions <= len(events) * len(rolling.WINDOW_LENGTHS)
