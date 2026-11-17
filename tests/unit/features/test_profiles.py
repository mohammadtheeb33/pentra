"""Entity profiles of feature set 5.0: daily sets, caps, the snapshot and its readiness."""

import random
from datetime import UTC, date, datetime, timedelta
from ipaddress import ip_address

from packages.events.canonical import NetworkProtocol
from packages.features import profiles
from packages.features.profiles import (
    PROFILE_MIN_DAYS,
    DailyProfile,
    DailyProfileBuilder,
    combine,
    profiles_checksum,
    snapshot_day,
    snapshot_days,
)
from packages.features.windows import FlowRecord
from tests.unit.features.test_feature_set_v5 import ME, inbound, out, reply

DAY = date(2026, 9, 26)  # AS_OF of the timeline is noon of this day


def _build(records: list[FlowRecord], day: date = DAY) -> DailyProfile:
    builder = DailyProfileBuilder(day)
    for record in records:
        builder.add(ME, record)
    return builder.build()[ME]


def test_a_day_holds_its_peers_services_and_answered_listening_ports() -> None:
    records = [
        out("8.8.8.8"),
        out("10.20.0.9", port=445, sport=50_001),
        inbound("203.0.113.7", port=22, back=300),  # answered: listening
        inbound("203.0.113.8", port=23, back=0, sport=51_001),  # refused
        out("1.1.1.1", uni=True, sport=50_002),
        reply("1.1.1.1", sport=50_002),
    ]
    profile = _build(records)
    assert profile.peers == {ip_address("8.8.8.8"), ip_address("10.20.0.9"), ip_address("1.1.1.1")}
    assert profile.services == {(NetworkProtocol.TCP, 443), (NetworkProtocol.TCP, 445)}
    assert profile.listening == {(NetworkProtocol.TCP, 22)}
    assert profile.requests == 5
    assert not profile.saturated
    assert DailyProfile.from_json(ME, DAY, profile.to_json()) == profile


def test_the_day_and_its_receipt_grace_bound_the_input() -> None:
    builder = DailyProfileBuilder(DAY - timedelta(days=1))
    assert not builder.add(ME, out())  # noon of the next day
    builder = DailyProfileBuilder(DAY)
    late = out(seconds=60, latency=13 * 3600)  # received 01:00 the next day: after the grace
    assert not builder.add(ME, late)
    assert builder.add(ME, out(seconds=60, latency=12 * 3600 + 20 * 60, sport=50_100))


def test_profiles_ignore_order_and_keep_the_smallest_values_when_capped(
    monkeypatch: object,
) -> None:
    monkeypatch.setattr(profiles, "PROFILE_MAX_PEERS", 5)  # type: ignore[attr-defined]
    records = [out(f"198.51.100.{n}", sport=40_000 + n) for n in range(1, 21)]
    shuffled = records[:]
    random.Random(3).shuffle(shuffled)
    first, second = _build(records), _build(shuffled)
    assert first == second
    assert first.saturated
    assert first.peers == {ip_address(f"198.51.100.{n}") for n in range(1, 6)}
    assert profiles_checksum([first]) == profiles_checksum([second])


def test_the_snapshot_day_turns_over_an_hour_after_midnight() -> None:
    midnight = datetime(2026, 9, 26, tzinfo=UTC)
    assert snapshot_day(midnight + timedelta(minutes=59)) == date(2026, 9, 24)
    assert snapshot_day(midnight + timedelta(hours=1)) == date(2026, 9, 25)
    days = snapshot_days(date(2026, 9, 25))
    assert (len(days), days[0], days[-1]) == (14, date(2026, 9, 12), date(2026, 9, 25))


def _daily(entity: str, day: date, peers: list[str], *, saturated: bool = False) -> DailyProfile:
    return DailyProfile(
        entity,
        day,
        frozenset(map(ip_address, peers)),
        frozenset(),
        frozenset(),
        saturated,
        len(peers),
        0,
        0,
    )


def test_the_snapshot_unions_its_days_and_counts_popularity() -> None:
    day = date(2026, 9, 25)
    built = datetime(2026, 9, 26, 0, 40, tzinfo=UTC)
    snapshot = combine(
        [
            _daily("ip:10.0.0.1", day, ["8.8.8.8", "1.1.1.1"]),
            _daily("ip:10.0.0.1", day - timedelta(days=3), ["9.9.9.9"]),
            _daily("ip:10.0.0.2", day, ["8.8.8.8"]),
            _daily("ip:10.0.0.3", day - timedelta(days=20), ["8.8.8.8"]),  # outside: ignored
            _daily("ip:10.0.0.4", day, ["8.8.4.4"], saturated=True),
        ],
        day=day,
        built_at=built,
        days_covered=PROFILE_MIN_DAYS,
    )
    assert snapshot.profile("ip:10.0.0.1").peers == {
        ip_address("8.8.8.8"),
        ip_address("1.1.1.1"),
        ip_address("9.9.9.9"),
    }
    assert snapshot.popularity(ip_address("8.8.8.8")) == 2
    assert snapshot.popularity(ip_address("4.4.4.4")) == 0
    assert snapshot.profile("ip:10.0.0.4").saturated
    assert snapshot.profile("ip:10.0.0.9").peers == frozenset()
    assert snapshot.ready(built)
    assert not snapshot.ready(built - timedelta(seconds=1))
    thin = combine([], day=day, built_at=built, days_covered=PROFILE_MIN_DAYS - 1)
    assert not thin.ready(built + timedelta(days=1))
