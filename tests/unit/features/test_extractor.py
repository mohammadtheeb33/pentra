"""Whole-vector extraction, including the no-leakage and online/offline parity properties."""

import random
from datetime import timedelta

import pytest

from packages.events.canonical import CanonicalEvent
from packages.features import (
    FEATURE_CATALOG,
    FeatureSpec,
    FeatureType,
    FeatureVector,
    ObservationPoint,
    compute_feature,
    event_time,
    extract_feature_vector,
)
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
SEEDS = range(25)


def _brute_force_scenario() -> list[CanonicalEvent]:
    """Password guessing from two addresses, a successful login, then a shell and scanning."""
    return [
        *(login(ago=(i + 1) * 20 * S, src_ip="203.0.113.7") for i in range(8)),  # 20 s .. 160 s
        login(ago=5 * S, src_ip="198.51.100.9"),
        login(ago=3 * S, src_ip="198.51.100.9", success=True),
        flow(ago=2 * S, dst_port=22, bytes_sent=5_000, bytes_received=90_000),
        flow(ago=90 * S, dst_port=443, bytes_sent=1_000, bytes_received=None),
        flow(ago=4 * M1, dst_port=53, protocol="udp", bytes_sent=80, bytes_received=160),
        flow(event_type="network.connection_closed", bytes_sent=10**9),
        icmp_flow(ago=30 * S, src_ip="10.0.0.5", bytes_sent=64, bytes_received=64),
        process(ago=2 * S, process_name="bash", process_id=900),
        process(ago=1 * S, process_name="curl", process_id=901),
        process(ago=1 * S, process_name="bash", process_id=902, event_type="process.terminated"),
        system(ago=6 * M1),  # outside every window
        login(ago=-S),  # future
        flow(ago=10 * S, latency=20 * S),  # received after known_at
        login(host=OTHER_HOST),
    ]


def test_scenario_vector_has_the_expected_values() -> None:
    vector = extract_feature_vector(_brute_force_scenario(), point(known_at=AS_OF))

    assert vector.feature_values() == {
        "failed_logins_1m": 3,  # 20 s, 40 s, 5 s
        "failed_logins_5m": 9,
        "successful_logins_5m": 1,
        "unique_source_ips_5m": 3,  # 203.0.113.7, 198.51.100.9, 10.0.0.5 (flow sources)
        "unique_destination_ports_5m": 3,  # tcp/22, tcp/443, udp/53
        "connection_count_1m": 2,  # tcp/22 and the ICMP flow
        "connection_count_5m": 4,
        "bytes_sent_5m": 6_144,
        "bytes_received_5m": 90_224,
        "process_spawn_count_5m": 2,
        "unique_processes_5m": 2,
        "event_rate": pytest.approx(18 / 5),  # 10 logins, 5 network, 3 process events
        "hour_of_day": 12,
        "day_of_week": 5,
    }
    assert vector.host_id == HOST
    assert vector.as_of == vector.known_at == AS_OF


def test_empty_history_yields_defaults_and_the_calendar() -> None:
    vector = extract_feature_vector([], point())

    for spec in FEATURE_CATALOG:
        if spec.type is FeatureType.CYCLIC:
            continue
        assert getattr(vector, spec.name) == spec.default_value, spec.name
    assert (vector.hour_of_day, vector.day_of_week) == (12, 5)


def test_extraction_accepts_a_one_pass_iterator() -> None:
    events = _brute_force_scenario()

    assert extract_feature_vector(iter(events), point()) == extract_feature_vector(events, point())


@pytest.mark.parametrize("seed", range(5))
def test_extraction_ignores_input_order_and_duplicates(seed: int) -> None:
    events = _brute_force_scenario()
    shuffled = [*events, *events[:5]]
    random.Random(seed).shuffle(shuffled)

    assert extract_feature_vector(shuffled, point()) == extract_feature_vector(events, point())


def test_compute_feature_rejects_features_outside_the_catalog() -> None:
    foreign = FEATURE_CATALOG[0].model_copy(update={"name": "failed_logins_2m"})

    with pytest.raises(KeyError):
        compute_feature(foreign, [], point())


def test_compute_feature_uses_the_spec_window() -> None:
    events = [login(ago=2 * M1)]
    by_name: dict[str, FeatureSpec] = {spec.name: spec for spec in FEATURE_CATALOG}

    assert compute_feature(by_name["failed_logins_1m"], events, point()) == 0
    assert compute_feature(by_name["failed_logins_5m"], events, point()) == 1


# ------------------------------------------------------------------------------ leakage


def _random_event(rng: random.Random, *, host: str) -> CanonicalEvent:
    """An event of any kind placed between 8 min before and 2 min after AS_OF."""
    ago = timedelta(seconds=rng.uniform(-120, 480))
    latency = timedelta(seconds=rng.choice([0.0, rng.uniform(0, 45), rng.uniform(-3_600, 0)]))
    kind = rng.randrange(5)
    if kind == 0:
        return login(
            ago=ago,
            latency=latency,
            host=host,
            success=rng.random() < 0.3,
            src_ip=f"203.0.113.{rng.randrange(1, 6)}",
        )
    if kind == 1:
        return flow(
            ago=ago,
            latency=latency,
            host=host,
            src_ip=f"10.0.0.{rng.randrange(1, 6)}",
            dst_port=rng.choice([22, 53, 80, 443, 3389]),
            bytes_sent=rng.choice([None, rng.randrange(10_000)]),
            bytes_received=rng.choice([None, rng.randrange(10_000)]),
        )
    if kind == 2:
        return process(
            ago=ago,
            latency=latency,
            host=host,
            process_name=rng.choice(["bash", "sshd", "curl", "python3"]),
            event_type=rng.choice(["process.started", "process.terminated"]),
        )
    if kind == 3:
        return system(ago=ago, latency=latency, host=host)
    return icmp_flow(ago=ago, latency=latency, host=host)


def _history(rng: random.Random, size: int = 120) -> list[CanonicalEvent]:
    return [_random_event(rng, host=rng.choice([HOST, HOST, OTHER_HOST])) for _ in range(size)]


def _is_known_past(event: CanonicalEvent, at: ObservationPoint) -> bool:
    return event.received_at <= at.known_at and event_time(event) <= at.as_of


@pytest.mark.parametrize("seed", SEEDS)
def test_future_and_unknown_events_never_change_a_vector(seed: int) -> None:
    rng = random.Random(seed)
    at = point(known_at=AS_OF + timedelta(seconds=rng.uniform(0, 30)))
    history = _history(rng)
    past = [event for event in history if _is_known_past(event, at)]
    leaked = [event for event in history if not _is_known_past(event, at)]

    assert leaked, "the generated history must contain future or unknown events"
    assert extract_feature_vector(history, at) == extract_feature_vector(past, at)


@pytest.mark.parametrize("seed", SEEDS)
def test_other_hosts_never_change_a_vector(seed: int) -> None:
    history = _history(random.Random(seed))
    own = [event for event in history if event.host_id == HOST]

    assert extract_feature_vector(history, point()) == extract_feature_vector(own, point())


@pytest.mark.parametrize("seed", SEEDS)
def test_offline_replay_reproduces_online_vectors(seed: int) -> None:
    """Scoring each event as it arrives equals recomputing it later from stored events.

    Online, the detector only has the events received so far. Offline, training reads the
    complete history, later events included. ``ObservationPoint.for_event`` makes both
    compute the same vector.
    """
    rng = random.Random(seed)
    stored = [event for event in _history(rng) if event.host_id == HOST]
    arrival_order = sorted(stored, key=lambda event: event.received_at)

    received: list[CanonicalEvent] = []
    online: list[FeatureVector] = []
    for event in arrival_order:
        received.append(event)
        online.append(extract_feature_vector(received, ObservationPoint.for_event(event)))

    offline = [
        extract_feature_vector(stored, ObservationPoint.for_event(event)) for event in arrival_order
    ]

    assert online == offline
