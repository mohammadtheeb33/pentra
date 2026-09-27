"""Observation points and the event-visibility rules that prevent future-data leakage."""

from datetime import datetime, timedelta, timezone

import pytest
from pydantic import ValidationError

from packages.features import ObservationPoint, event_time, is_visible, window_events
from tests.unit.features.timeline import AS_OF, HOST, OTHER_HOST, flow, login, point, system

M5 = timedelta(minutes=5)


# ------------------------------------------------------------------------------ event time


def test_event_time_is_the_source_timestamp() -> None:
    event = login(ago=timedelta(seconds=30), latency=timedelta(seconds=3))

    assert event_time(event) == event.timestamp == AS_OF - timedelta(seconds=30)


def test_event_time_never_passes_the_receipt_time() -> None:
    forged = login(ago=timedelta(seconds=30), latency=-timedelta(days=1))

    assert forged.timestamp > forged.received_at
    assert event_time(forged) == forged.received_at


# ------------------------------------------------------------------------------ observation


def test_observation_normalizes_offsets_to_utc() -> None:
    at = ObservationPoint.model_validate(
        {"host_id": HOST, "as_of": "2026-09-26T15:00:00+03:00", "known_at": AS_OF}
    )

    assert at.as_of == AS_OF
    assert at.as_of.tzinfo is not None
    assert at.as_of.utcoffset() == timedelta(0)


@pytest.mark.parametrize(
    "document",
    [
        pytest.param({"host_id": HOST, "as_of": "2026-09-26T12:00:00"}, id="naive-as-of"),
        pytest.param({"host_id": HOST, "as_of": 1_790_000_000}, id="epoch-as-of"),
        pytest.param({"host_id": "", "as_of": AS_OF}, id="empty-host"),
        pytest.param({"host_id": "web 1", "as_of": AS_OF}, id="bad-host"),
        pytest.param({"host_id": HOST, "as_of": AS_OF, "extra": 1}, id="unknown-field"),
    ],
)
def test_observation_rejects_invalid_input(document: dict[str, object]) -> None:
    with pytest.raises(ValidationError):
        ObservationPoint.model_validate({"known_at": AS_OF, **document})


def test_observation_cannot_look_past_what_is_known() -> None:
    with pytest.raises(ValidationError, match="as_of must not be later than known_at"):
        point(as_of=AS_OF, known_at=AS_OF - timedelta(microseconds=1))


def test_observation_is_immutable() -> None:
    at = point()

    with pytest.raises(ValidationError):
        at.as_of = AS_OF - M5  # type: ignore[misc]


def test_observation_for_an_event_is_its_receipt() -> None:
    event = login(ago=timedelta(seconds=30), latency=timedelta(seconds=2))

    at = ObservationPoint.for_event(event)

    assert at.host_id == HOST
    assert at.as_of == event.timestamp
    assert at.known_at == event.received_at


def test_observation_for_a_future_dated_event_is_clamped() -> None:
    forged = login(latency=-timedelta(hours=1))

    at = ObservationPoint.for_event(forged)

    assert at.as_of == at.known_at == forged.received_at


def test_observation_needs_an_attributed_host() -> None:
    with pytest.raises(ValueError, match="host_id"):
        ObservationPoint.for_event(login(host=None))


# ------------------------------------------------------------------------------ visibility


def test_event_at_the_observation_time_is_visible() -> None:
    assert is_visible(login(ago=timedelta(0)), point())


def test_event_received_exactly_at_known_at_is_visible() -> None:
    event = login(ago=timedelta(seconds=5), latency=timedelta(seconds=5))

    assert is_visible(event, point(known_at=AS_OF))


def test_future_event_is_invisible() -> None:
    event = login(ago=-timedelta(microseconds=1))

    assert not is_visible(event, point(known_at=AS_OF + timedelta(hours=1)))


def test_event_received_after_known_at_is_invisible() -> None:
    late = login(ago=timedelta(seconds=30), latency=timedelta(seconds=31))

    assert not is_visible(late, point(known_at=AS_OF))
    assert is_visible(late, point(known_at=AS_OF + timedelta(seconds=1)))


@pytest.mark.parametrize("host", [OTHER_HOST, None])
def test_other_hosts_are_invisible(host: str | None) -> None:
    assert not is_visible(login(host=host), point())


# ------------------------------------------------------------------------------ windows


def test_window_start_is_exclusive_and_end_inclusive() -> None:
    at_start = system(ago=M5)
    after_start = system(ago=M5 - timedelta(microseconds=1))
    at_end = system(ago=timedelta(0))

    selected = list(window_events([at_start, after_start, at_end], point(), M5))

    assert selected == [after_start, at_end]


def test_adjacent_windows_never_share_an_event() -> None:
    boundary = system(ago=M5)
    earlier = point(as_of=AS_OF - M5)

    assert list(window_events([boundary], point(), M5)) == []
    assert list(window_events([boundary], earlier, M5)) == [boundary]


def test_each_event_id_counts_once() -> None:
    event = system()

    assert list(window_events([event, event, event], point(), M5)) == [event]


def test_forged_future_timestamp_stays_in_its_receipt_window() -> None:
    # Received 30 s before AS_OF, but claims to have happened a year later.
    year = timedelta(days=365)
    forged = login(ago=-year, latency=-(year + timedelta(seconds=30)))

    assert forged.received_at == AS_OF - timedelta(seconds=30)
    assert list(window_events([forged], point(), M5)) == [forged]


def test_window_selection_ignores_input_order() -> None:
    events = [system(ago=timedelta(seconds=s)) for s in (10, 400, 20, 30)]

    forward = {e.event_id for e in window_events(events, point(), M5)}
    backward = {e.event_id for e in window_events(reversed(events), point(), M5)}

    assert forward == backward == {events[0].event_id, events[2].event_id, events[3].event_id}


@pytest.mark.parametrize("window", [timedelta(0), -M5])
def test_window_must_be_positive_before_any_iteration(window: timedelta) -> None:
    with pytest.raises(ValueError, match="positive"):
        window_events([flow()], point(), window)


def test_observation_accepts_any_utc_offset_for_windows() -> None:
    plus_three = timezone(timedelta(hours=3))
    at = ObservationPoint(
        host_id=HOST,
        as_of=datetime(2026, 9, 26, 15, 0, tzinfo=plus_three),
        known_at=datetime(2026, 9, 26, 15, 0, tzinfo=plus_three),
    )

    assert list(window_events([system(ago=timedelta(seconds=1))], at, M5)) != []
