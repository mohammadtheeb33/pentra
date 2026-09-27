"""Feature functions: exact semantics of each behavioral feature."""

from collections.abc import Iterator
from datetime import UTC, datetime, timedelta

import pytest

from packages.events.canonical import CanonicalEvent
from packages.features import (
    FEATURE_CATALOG,
    FeatureSpec,
    bytes_received,
    bytes_sent,
    compute_feature,
    connection_count,
    day_of_week,
    event_rate,
    failed_logins,
    hour_of_day,
    process_spawn_count,
    successful_logins,
    unique_destination_ports,
    unique_processes,
    unique_source_ips,
)
from tests.unit.features.timeline import (
    OTHER_HOST,
    flow,
    icmp_flow,
    login,
    point,
    process,
    system,
)

M1 = timedelta(minutes=1)
M5 = timedelta(minutes=5)
S = timedelta(seconds=1)
WINDOWED = [spec for spec in FEATURE_CATALOG if spec.aggregation_window is not None]


# ------------------------------------------------------------------------------ defaults


@pytest.mark.parametrize("spec", WINDOWED, ids=lambda spec: spec.name)
def test_empty_window_yields_the_default(spec: FeatureSpec) -> None:
    value = compute_feature(spec, [], point())

    assert value == spec.default_value
    assert type(value) is spec.type.value_type


@pytest.mark.parametrize("spec", WINDOWED, ids=lambda spec: spec.name)
def test_other_hosts_activity_yields_the_default(spec: FeatureSpec) -> None:
    others: list[CanonicalEvent] = [
        login(host=OTHER_HOST),
        login(host=OTHER_HOST, success=True),
        flow(host=OTHER_HOST),
        process(host=OTHER_HOST),
        system(host=OTHER_HOST),
        system(host=None),
    ]

    assert compute_feature(spec, others, point()) == spec.default_value


@pytest.mark.parametrize("spec", WINDOWED, ids=lambda spec: spec.name)
def test_activity_older_than_the_window_yields_the_default(spec: FeatureSpec) -> None:
    assert spec.aggregation_window is not None
    old = spec.aggregation_window
    events: list[CanonicalEvent] = [
        login(ago=old),
        login(ago=old, success=True),
        flow(ago=old),
        process(ago=old),
    ]

    assert compute_feature(spec, events, point()) == spec.default_value


# ------------------------------------------------------------------------------ logins


def test_failed_logins_count_only_failed_login_attempts() -> None:
    events: list[CanonicalEvent] = [
        login(),
        login(ago=30 * S),
        login(success=True),
        login(event_type="authentication.login.ssh"),
        login(event_type="authentication.logout", success=True),
        login(event_type="authentication.logins_summary"),
        flow(),
    ]

    assert failed_logins(events, point(), M5) == 3


def test_failed_logins_windows_differ() -> None:
    events: list[CanonicalEvent] = [login(ago=10 * S), login(ago=2 * M1), login(ago=4 * M1)]

    assert failed_logins(events, point(), M1) == 1
    assert failed_logins(events, point(), M5) == 3


def test_successful_logins_count_only_successful_login_attempts() -> None:
    events: list[CanonicalEvent] = [
        login(success=True),
        login(success=True, ago=4 * M1),
        login(),
        login(event_type="authentication.logout", success=True),
    ]

    assert successful_logins(events, point(), M5) == 2


# ------------------------------------------------------------------------------ addresses and ports


def test_unique_source_ips_span_logins_and_connections() -> None:
    events: list[CanonicalEvent] = [
        login(src_ip="203.0.113.7"),
        login(src_ip="203.0.113.7", ago=20 * S),
        login(src_ip="::ffff:203.0.113.7"),  # the schema maps it to 203.0.113.7
        login(src_ip=None, src_port=None, dst_ip=None, dst_port=None, protocol=None),
        login(src_ip="2001:db8::1", success=True),
        flow(src_ip="10.0.0.5"),
        flow(src_ip="203.0.113.7", dst_ip="10.0.0.9"),
        system(),
    ]

    assert unique_source_ips(events, point(), M5) == 3


def test_unique_source_ips_ignore_non_login_authentication() -> None:
    events: list[CanonicalEvent] = [
        login(event_type="authentication.logout", success=True, src_ip="198.51.100.1")
    ]

    assert unique_source_ips(events, point(), M5) == 0


def test_unique_source_ips_accept_a_one_pass_iterator() -> None:
    events: Iterator[CanonicalEvent] = iter([login(src_ip="203.0.113.7"), flow(src_ip="10.0.0.5")])

    assert unique_source_ips(events, point(), M5) == 2


def test_unique_destination_ports_are_protocol_scoped() -> None:
    events: list[CanonicalEvent] = [
        flow(dst_port=53, protocol="tcp"),
        flow(dst_port=53, protocol="udp"),
        flow(dst_port=53, protocol="udp", ago=40 * S),
        flow(dst_port=443),
        icmp_flow(),
        login(dst_port=22),
    ]

    assert unique_destination_ports(events, point(), M5) == 3


# ------------------------------------------------------------------------------ connections


def test_connection_count_counts_flows_and_openings_only() -> None:
    events: list[CanonicalEvent] = [
        flow(),
        flow(event_type="network.connection_opened"),
        flow(event_type="network.flow.summary"),
        flow(event_type="network.connection_closed"),
        icmp_flow(),
        login(),
    ]

    assert connection_count(events, point(), M5) == 4


def test_connection_count_windows_differ() -> None:
    events: list[CanonicalEvent] = [
        flow(ago=5 * S),
        flow(ago=59 * S),
        flow(ago=M1),
        flow(ago=3 * M1),
    ]

    assert connection_count(events, point(), M1) == 2
    assert connection_count(events, point(), M5) == 4


def test_bytes_are_summed_and_missing_counters_skipped() -> None:
    events: list[CanonicalEvent] = [
        flow(bytes_sent=100, bytes_received=1_000),
        flow(bytes_sent=250, bytes_received=None),
        flow(bytes_sent=None, bytes_received=4),
        flow(bytes_sent=7, event_type="network.connection_closed"),
        login(bytes_sent=999, bytes_received=999),
    ]

    assert bytes_sent(events, point(), M5) == 350
    assert bytes_received(events, point(), M5) == 1_004


def test_bytes_sum_does_not_overflow() -> None:
    huge = 2**63 - 1
    events: list[CanonicalEvent] = [flow(bytes_sent=huge), flow(bytes_sent=huge)]

    assert bytes_sent(events, point(), M5) == 2 * huge


# ------------------------------------------------------------------------------ processes


def test_process_spawns_count_started_processes_only() -> None:
    events: list[CanonicalEvent] = [
        process(),
        process(process_name="bash", process_id=7),
        process(event_type="process.started.child"),
        process(event_type="process.terminated"),
        system(),
    ]

    assert process_spawn_count(events, point(), M5) == 3


def test_unique_processes_are_exact_names_of_any_process_event() -> None:
    events: list[CanonicalEvent] = [
        process(process_name="cmd.exe"),
        process(process_name="CMD.EXE"),
        process(process_name="cmd.exe", ago=30 * S),
        process(process_name="bash", event_type="process.terminated"),
    ]

    assert unique_processes(events, point(), M5) == 3


# ------------------------------------------------------------------------------ rate


def test_event_rate_is_events_per_minute_of_every_category() -> None:
    events: list[CanonicalEvent] = [
        login(),
        flow(),
        process(),
        system(),
        system(ago=4 * M1),
        flow(ago=6 * M1),
    ]

    assert event_rate(events, point(), M5) == pytest.approx(1.0)
    assert event_rate(events, point(), M1) == pytest.approx(4.0)
    assert type(event_rate(events, point(), M5)) is float


# ------------------------------------------------------------------------------ calendar


@pytest.mark.parametrize(
    ("as_of", "hour", "day"),
    [
        (datetime(2026, 9, 26, 12, 0, tzinfo=UTC), 12, 5),  # Saturday
        (datetime(2026, 9, 27, 23, 59, 59, 999_999, tzinfo=UTC), 23, 6),  # Sunday
        (datetime(2026, 9, 28, 0, 0, tzinfo=UTC), 0, 0),  # Monday
    ],
)
def test_calendar_features_read_the_observation_time(as_of: datetime, hour: int, day: int) -> None:
    at = point(as_of=as_of)

    assert hour_of_day(at) == hour
    assert day_of_week(at) == day


def test_calendar_features_use_utc_not_the_input_offset() -> None:
    # 01:30 on Monday in UTC+3 is 22:30 on Sunday in UTC.
    at = point(as_of=datetime.fromisoformat("2026-09-28T01:30:00+03:00"))

    assert hour_of_day(at) == 22
    assert day_of_week(at) == 6
