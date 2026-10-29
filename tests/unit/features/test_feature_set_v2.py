"""Feature set 2.0: the context features, their contract and both extractors' agreement."""

import random
from datetime import timedelta
from ipaddress import ip_address

import pytest
from pydantic import ValidationError

from packages.events.canonical import CanonicalEvent
from packages.features import (
    CONTEXT_FEATURES,
    FEATURE_CATALOG,
    FEATURE_CATALOG_V2,
    FEATURE_NAMES,
    FEATURE_NAMES_V2,
    FEATURE_SET_V2,
    FEATURE_SET_VERSION,
    EventFeatureVector,
    EventRecord,
    FeatureVector,
    FeatureVectorV2,
    HostFeatureState,
    ObservationPoint,
    extract_feature_vector,
    feature_names,
    vector_type,
)
from packages.features.functions import (
    external_bytes_sent,
    external_connection_count,
    external_inbound_ports,
    failed_login_usernames,
    failed_logins_external,
    is_external,
    login_failure_ratio,
    unique_destination_ips,
)
from packages.features.spec import FeatureType
from tests.unit.features.timeline import AS_OF, HOST, flow, icmp_flow, login, point, process, system

M5 = timedelta(minutes=5)
NEW = (
    "failed_logins_external_5m",
    "failed_login_usernames_5m",
    "login_failure_ratio_5m",
    "external_connection_count_5m",
    "external_inbound_ports_5m",
    "external_bytes_sent_5m",
    "unique_destination_ips_5m",
)


# ------------------------------------------------------------------------ contract


def test_set_2_0_is_set_1_0_followed_by_the_context_features() -> None:
    assert FEATURE_CATALOG_V2[: len(FEATURE_CATALOG)] == FEATURE_CATALOG
    assert (*FEATURE_NAMES, *NEW) == FEATURE_NAMES_V2
    assert tuple(spec.name for spec in CONTEXT_FEATURES) == NEW
    assert all(spec.aggregation_window == M5 for spec in CONTEXT_FEATURES)
    assert feature_names(FEATURE_SET_VERSION) == FEATURE_NAMES
    assert feature_names(FEATURE_SET_V2) == FEATURE_NAMES_V2
    ratio = CONTEXT_FEATURES[2]
    assert (ratio.type, ratio.maximum, ratio.type.value_type) == (FeatureType.RATIO, 1, float)


def test_the_vector_classes_follow_their_catalogs() -> None:
    assert vector_type(FEATURE_SET_VERSION) is FeatureVector
    assert vector_type(FEATURE_SET_V2) is FeatureVectorV2
    fields = list(FeatureVectorV2.model_fields)
    assert fields[-len(FEATURE_NAMES_V2) :] == list(FEATURE_NAMES_V2)
    with pytest.raises(KeyError):
        vector_type("9.9")


def test_versions_never_mix() -> None:
    v2 = extract_feature_vector([login()], point(), feature_set_version=FEATURE_SET_V2)
    document = v2.model_dump()
    with pytest.raises(ValidationError):
        FeatureVector.model_validate(document)  # 1.0 forbids the context fields
    with pytest.raises(ValidationError):
        FeatureVectorV2.model_validate({**document, "feature_set_version": "1.0"})
    missing = {key: value for key, value in document.items() if key != NEW[0]}
    with pytest.raises(ValidationError):
        FeatureVectorV2.model_validate(missing)  # every feature is required
    v1 = extract_feature_vector([login()], point())
    assert type(v1) is FeatureVector
    assert v1.feature_values() == {
        name: value for name, value in v2.feature_values().items() if name in FEATURE_NAMES
    }


def test_a_stored_record_of_each_version_round_trips() -> None:
    event = login()
    for version in (FEATURE_SET_VERSION, FEATURE_SET_V2):
        vector = extract_feature_vector([event], point(), feature_set_version=version)
        record = EventFeatureVector.from_vector(event.event_id, vector)
        assert record.feature_schema_version == version
        assert set(record.features) == set(feature_names(version))
        assert record.to_vector() == vector
        envelope = record.to_envelope(producer="test", trace_id="a" * 32)
        assert envelope.event_version == int(version[0])
        assert EventFeatureVector.from_envelope(envelope) == record
    other = EventFeatureVector.from_vector(
        event.event_id, extract_feature_vector([event], point())
    ).model_dump()
    with pytest.raises(ValidationError):
        EventFeatureVector.model_validate({**other, "feature_schema_version": FEATURE_SET_V2})


# ---------------------------------------------------------------------- definitions


@pytest.mark.parametrize(
    ("address", "external"),
    [
        ("10.20.1.5", False),
        ("172.31.255.1", False),
        ("172.32.0.1", True),
        ("192.168.0.1", False),
        ("100.64.3.2", False),
        ("127.0.0.1", False),
        ("169.254.1.1", False),
        ("203.0.113.7", True),  # documentation ranges stand for the internet
        ("198.51.100.1", True),
        ("192.0.2.1", True),
        ("8.8.8.8", True),
        ("::1", False),
        ("fe80::1", False),
        ("fd00::5", False),
        ("2001:db8::1", True),
        ("::ffff:10.0.0.1", False),  # IPv4-mapped: judged as its IPv4 address
        ("::ffff:8.8.8.8", True),
    ],
)
def test_internal_and_external_addresses(address: str, external: bool) -> None:
    assert is_external(ip_address(address)) is external


def test_login_context_features() -> None:
    events: list[CanonicalEvent] = [
        login(src_ip="203.0.113.7", username="root"),
        login(src_ip="203.0.113.8", username="admin"),
        login(src_ip="10.0.0.4", username="admin"),
        login(src_ip=None, username=None),
        login(src_ip="203.0.113.9", success=True),
        login(ago=timedelta(minutes=6), src_ip="203.0.113.7", username="oracle"),  # outside
    ]
    at = point()
    assert failed_logins_external(events, at, M5) == 2
    assert failed_login_usernames(events, at, M5) == 2
    assert login_failure_ratio(events, at, M5) == 4 / 5
    assert login_failure_ratio([flow()], at, M5) == 0.0


def test_connection_context_features() -> None:
    events: list[CanonicalEvent] = [
        flow(src_ip="10.0.0.5", dst_ip="10.0.0.9", dst_port=443, bytes_sent=100),
        flow(src_ip="10.0.0.5", dst_ip="198.51.100.20", dst_port=443, bytes_sent=5_000),
        flow(src_ip="10.0.0.5", dst_ip="198.51.100.20", dst_port=443, bytes_sent=None),
        flow(src_ip="203.0.113.50", dst_ip="10.0.0.9", dst_port=22, bytes_sent=60),
        flow(src_ip="203.0.113.50", dst_ip="10.0.0.9", dst_port=23, bytes_sent=60),
        flow(src_ip="203.0.113.51", dst_ip="10.0.0.9", dst_port=22, bytes_sent=60),
        icmp_flow(src_ip="203.0.113.52", dst_ip="10.0.0.9"),
        flow(event_type="network.connection_closed", dst_ip="198.51.100.99", bytes_sent=9),
    ]
    at = point()
    assert external_connection_count(events, at, M5) == 6
    assert external_inbound_ports(events, at, M5) == 2  # tcp/22 and tcp/23; ICMP has none
    assert external_bytes_sent(events, at, M5) == 5_000
    assert unique_destination_ips(events, at, M5) == 2


def test_operations_and_attacks_differ_on_the_context_features() -> None:
    """The dimensions the features add: who is on the other side, how many accounts."""
    backup = [flow(src_ip="10.0.0.9", dst_ip="10.0.0.250", dst_port=873, bytes_sent=900_000_000)]
    upload = [flow(src_ip="10.0.0.9", dst_ip="203.0.113.240", dst_port=443, bytes_sent=900_000_000)]
    for name in ("bytes_sent_5m",):
        assert (
            extract_feature_vector(backup, point()).feature_values()[name]
            == extract_feature_vector(upload, point()).feature_values()[name]
        )
    v2 = {"feature_set_version": FEATURE_SET_V2}
    assert extract_feature_vector(backup, point(), **v2).feature_values()[NEW[5]] == 0
    assert extract_feature_vector(upload, point(), **v2).feature_values()[NEW[5]] == 900_000_000


# ------------------------------------------------- the two extractors always agree


def _random_event(rng: random.Random) -> CanonicalEvent:
    ago = timedelta(seconds=rng.uniform(-60, 420))
    latency = timedelta(seconds=rng.choice([0.0, rng.uniform(0, 30), rng.uniform(-900, 0)]))
    addresses = ["10.0.0.4", "10.0.0.9", "172.20.1.1", "203.0.113.7", "198.51.100.3", "fd00::2"]
    kind = rng.randrange(5)
    if kind == 0:
        return login(
            ago=ago,
            latency=latency,
            success=rng.random() < 0.4,
            src_ip=rng.choice([None, *addresses[:5]]),
            username=rng.choice([None, "root", "admin", "alice", "bob"]),
        )
    if kind == 1:
        source = rng.choice(addresses)
        family = [a for a in addresses if (":" in a) == (":" in source)]
        return flow(
            ago=ago,
            latency=latency,
            src_ip=source,
            dst_ip=rng.choice(family),
            dst_port=rng.choice([22, 53, 443, 873, 3389]),
            bytes_sent=rng.choice([None, rng.randrange(1_000_000)]),
        )
    if kind == 2:
        return icmp_flow(ago=ago, latency=latency, src_ip=rng.choice(addresses[:5]))
    if kind == 3:
        return process(ago=ago, latency=latency)
    return system(ago=ago, latency=latency)


@pytest.mark.parametrize("seed", range(12))
def test_the_incremental_state_equals_the_reference(seed: int) -> None:
    rng = random.Random(seed)
    events = [_random_event(rng) for _ in range(150)]
    state = HostFeatureState(
        HOST, complete_since=AS_OF - timedelta(hours=1), feature_set_version=FEATURE_SET_V2
    )
    for event in events:
        state.add(EventRecord.of(event))
    forward = sorted(events, key=lambda e: (e.received_at, e.event_id))
    for event in forward:
        at = ObservationPoint.for_event(event)
        expected = extract_feature_vector(events, at, feature_set_version=FEATURE_SET_V2)
        assert state.vector(at) == expected
    # Observations behind the windows are scanned, not read from the aggregates.
    for event in rng.sample(events, 20):
        at = ObservationPoint.for_event(event)
        assert state.vector(at) == extract_feature_vector(
            events, at, feature_set_version=FEATURE_SET_V2
        )


def test_an_unknown_version_is_refused_up_front() -> None:
    with pytest.raises(KeyError):
        HostFeatureState(HOST, complete_since=AS_OF, feature_set_version="9.9")
    with pytest.raises(KeyError):
        extract_feature_vector([], point(), feature_set_version="9.9")
