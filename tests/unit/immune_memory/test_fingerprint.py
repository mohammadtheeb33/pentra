"""``behavior/v1`` fingerprints: deterministic, normalized, versioned and privacy-safe."""

import hashlib
import json
import math
import random
from typing import Any

import pytest

from packages.events.canonical import parse_canonical_event
from packages.immune_memory import (
    ACTIVITY_FEATURES,
    BehaviorEvidence,
    Fingerprint,
    FingerprintInputError,
    UnsupportedFingerprintVersionError,
    behavior_evidence,
    canonical_json,
    evidence_from_event,
    fingerprint_behavior,
    require_supported,
)
from packages.immune_memory.fingerprint import activity_level, digest, port_class
from tests.unit.events.canonical.samples import authentication, network, process

BRUTE_FORCE: dict[str, float] = {
    "failed_logins_1m": 6,
    "failed_logins_5m": 25,
    "successful_logins_5m": 0,
    "unique_source_ips_5m": 1,
    "unique_destination_ports_5m": 1,
    "connection_count_1m": 8,
    "connection_count_5m": 40,
    "bytes_sent_5m": 12_000,
    "bytes_received_5m": 30_000,
    "process_spawn_count_5m": 0,
    "unique_processes_5m": 0,
    "event_rate": 12.5,
    "hour_of_day": 3,
    "day_of_week": 2,
}
PORT_SCAN = {
    **BRUTE_FORCE,
    "failed_logins_1m": 0,
    "failed_logins_5m": 0,
    "unique_destination_ports_5m": 120,
    "connection_count_5m": 300,
    "event_rate": 60.0,
}
PROCESS_BURST = {
    **BRUTE_FORCE,
    "failed_logins_1m": 0,
    "failed_logins_5m": 0,
    "unique_destination_ports_5m": 0,
    "connection_count_1m": 0,
    "connection_count_5m": 0,
    "process_spawn_count_5m": 14,
    "unique_processes_5m": 3,
    "event_rate": 3.2,
    "unique_source_ips_5m": 0,
}


def evidence(**overrides: Any) -> BehaviorEvidence:  # noqa: ANN401
    """An SSH password-guessing burst, with ``overrides``."""
    values: dict[str, Any] = {
        "event_type": "authentication.login",
        "protocol": "tcp",
        "destination_port": 22,
        "auth_method": "password",
        "auth_success": False,
        "feature_schema_version": "1.0",
        "features": BRUTE_FORCE,
        **overrides,
    }
    return behavior_evidence(**values)


def value_of(item: BehaviorEvidence) -> str:
    return fingerprint_behavior(item).fingerprint.value


# Fixed inputs → fixed digests. A change to any v1 normalization rule fails here; such a
# change needs a new fingerprint version, never an edit of these values.
GOLDEN = [
    (
        {},
        "4903b45e4e2aa8c3456b8cad80b144ef321a92e8a26f1ab4897b9cbf83716142",
    ),
    (
        {
            "event_type": "network.flow",
            "destination_port": 8443,
            "auth_method": None,
            "auth_success": None,
            "features": PORT_SCAN,
        },
        "ca7cd920e2f6e2c089c14bedb6694694df8c8888b0e6ce3ee0314b25bcaeb0f9",
    ),
    (
        {
            "event_type": "process.started",
            "protocol": None,
            "destination_port": None,
            "auth_method": None,
            "auth_success": None,
            "features": PROCESS_BURST,
        },
        "8843d31a0eeb69ac774f58c38735674ee1da601362766058c5699f14eddf692f",
    ),
]


@pytest.mark.parametrize(("overrides", "expected"), GOLDEN)
def test_golden_vectors_pin_behavior_v1(overrides: dict[str, Any], expected: str) -> None:
    assert value_of(evidence(**overrides)) == expected


def test_the_digest_is_the_documented_domain_separated_sha256() -> None:
    computed = fingerprint_behavior(evidence())
    canonical = (
        b'{"activity":{"connection_count_5m":2,"event_rate":2,"failed_logins_5m":2,'
        b'"process_spawn_count_5m":0,"successful_logins_5m":0,'
        b'"unique_destination_ports_5m":1,"unique_processes_5m":0,"unique_source_ips_5m":1},'
        b'"auth_method":"password","auth_success":false,"destination_port":"22",'
        b'"event_type":"authentication.login","protocol":"tcp"}'
    )
    assert canonical_json(computed.input) == canonical
    expected = hashlib.sha256(b"adis-threat-fingerprint\x00behavior\x00v1\x00" + canonical)
    assert computed.fingerprint.value == expected.hexdigest()
    assert (computed.fingerprint.fingerprint_type, computed.fingerprint.fingerprint_version) == (
        "behavior",
        1,
    )
    assert computed.fingerprint.label == "behavior/v1"


def test_the_same_behavior_always_gives_the_same_fingerprint() -> None:
    first = fingerprint_behavior(evidence())
    assert {value_of(evidence()) for _ in range(50)} == {first.fingerprint.value}
    assert fingerprint_behavior(evidence()) == first


def test_feature_order_does_not_matter() -> None:
    rng = random.Random(7)
    expected = value_of(evidence())
    for _ in range(20):
        names = list(BRUTE_FORCE)
        rng.shuffle(names)
        shuffled = {name: BRUTE_FORCE[name] for name in names}
        assert value_of(evidence(features=shuffled)) == expected


@pytest.mark.parametrize("protocol", ["tcp", "TCP", "Tcp", " tcp "])
def test_protocol_case_is_normalized(protocol: str) -> None:
    assert value_of(evidence(protocol=protocol)) == value_of(evidence())


@pytest.mark.parametrize("method", ["password", "PASSWORD", "Password"])
def test_authentication_method_case_is_normalized(method: str) -> None:
    assert value_of(evidence(auth_method=method)) == value_of(evidence())


def test_irrelevant_event_fields_and_features_do_not_change_the_fingerprint() -> None:
    expected = value_of(evidence())
    variants = [
        authentication(),
        authentication(timestamp="2027-01-01T05:06:07Z", received_at="2027-01-01T05:06:08Z"),
        authentication(trace_id="4bf92f3577b34da6a3ce929d0e0e4736"),
        authentication(event_id="0f8b0a8e-5d0c-4d7b-9d0e-2b8f3f0c9a11"),
        authentication(src_ip="198.51.100.99", src_port=61000, dst_ip="10.9.9.9"),
        authentication(username="mallory", failure_reason="unknown_user"),
        authentication(host_id="db-7", agent_id="agent-99", source_name="auditd@db-7"),
        authentication(source_type="auditd", severity_hint="critical"),
        authentication(metadata={"pam_service": "sshd", "attempt": 41}),
    ]
    volatile = {"hour_of_day": 23, "day_of_week": 6, "bytes_sent_5m": 9, "failed_logins_1m": 0}
    for document in variants:
        for features in (BRUTE_FORCE, {**BRUTE_FORCE, **volatile}):
            event = parse_canonical_event(document)
            computed = evidence_from_event(event, features=features, feature_schema_version="1.0")
            assert value_of(computed) == expected


@pytest.mark.parametrize(
    "change",
    [
        {"destination_port": 3389},
        {"protocol": "udp"},
        {"auth_success": True},
        {"auth_method": "public_key"},
        {"event_type": "authentication.login.ssh"},
        {"features": {**BRUTE_FORCE, "failed_logins_5m": 4}},
        {"features": {**BRUTE_FORCE, "successful_logins_5m": 1}},
        {"features": {**BRUTE_FORCE, "unique_source_ips_5m": 30}},
        {"features": {**BRUTE_FORCE, "process_spawn_count_5m": 2}},
        {"features": {**BRUTE_FORCE, "connection_count_5m": 0}},
    ],
)
def test_material_behavior_differences_change_the_fingerprint(change: dict[str, Any]) -> None:
    assert value_of(evidence(**change)) != value_of(evidence())


def test_activity_levels_and_their_boundaries() -> None:
    assert [activity_level(v) for v in (0, 0.0, 0.01, 1, 9, 9.99, 10, 11, 1e9)] == [
        0,
        0,
        1,
        1,
        1,
        1,
        2,
        2,
        2,
    ]
    # Magnitudes inside a level are the same behavior.
    assert value_of(evidence(features={**BRUTE_FORCE, "failed_logins_5m": 11})) == value_of(
        evidence(features={**BRUTE_FORCE, "failed_logins_5m": 5_000})
    )


def test_port_classes() -> None:
    assert port_class(evidence()) == "22"
    assert port_class(evidence(destination_port=49_151)) == "49151"
    assert port_class(evidence(destination_port=49_152)) == "ephemeral"
    assert port_class(evidence(destination_port=None)) is None
    scanning = {**BRUTE_FORCE, "unique_destination_ports_5m": 10}
    flow = evidence(event_type="network.flow", auth_method=None, auth_success=None)
    scan = evidence(
        event_type="network.flow", auth_method=None, auth_success=None, features=scanning
    )
    assert (port_class(flow), port_class(scan)) == ("22", "varied")
    # The scanned port is incidental for flows, never for the service a login targets.
    assert port_class(evidence(features=scanning)) == "22"
    other_port = evidence(
        event_type="network.flow",
        auth_method=None,
        auth_success=None,
        features=scanning,
        destination_port=8080,
    )
    assert value_of(other_port) == value_of(scan)


def test_authentication_fields_count_only_for_authentication_events() -> None:
    flow = evidence(event_type="network.flow", auth_method=None, auth_success=None)
    with_auth = evidence(event_type="network.flow", auth_method="password", auth_success=True)
    assert value_of(flow) == value_of(with_auth)
    assert fingerprint_behavior(with_auth).input["auth_method"] is None


def test_versions_are_part_of_the_identity() -> None:
    canonical = canonical_json(fingerprint_behavior(evidence()).input)
    assert digest("behavior", 1, canonical) != digest("behavior", 2, canonical)
    with pytest.raises(UnsupportedFingerprintVersionError):
        fingerprint_behavior(evidence(), version=2)
    with pytest.raises(UnsupportedFingerprintVersionError):
        fingerprint_behavior(evidence(), version=0)


@pytest.mark.parametrize(
    ("fingerprint_type", "version"),
    [("behavior", 2), ("behavior", 0), ("network_pattern", 1), ("BEHAVIOR", 1)],
)
def test_unsupported_types_and_versions_are_refused(fingerprint_type: str, version: int) -> None:
    with pytest.raises(UnsupportedFingerprintVersionError):
        require_supported(fingerprint_type, version)
    with pytest.raises(UnsupportedFingerprintVersionError):
        Fingerprint.of(fingerprint_type, version, "a" * 64)


@pytest.mark.parametrize("value", ["A" * 64, "a" * 63, "a" * 65, "g" * 64, ""])
def test_a_stored_digest_must_be_64_lowercase_hex(value: str) -> None:
    with pytest.raises(FingerprintInputError):
        Fingerprint.of("behavior", 1, value)


@pytest.mark.parametrize(
    ("change", "secret"),
    [
        ({"event_type": "Authentication Login"}, "Authentication Login"),
        ({"protocol": "carrier-pigeon"}, "carrier-pigeon"),
        ({"protocol": "6"}, None),
        ({"auth_method": "magic-cookie"}, "magic-cookie"),
        ({"destination_port": 70_000}, "70000"),
        ({"destination_port": -1}, None),
        ({"destination_port": True}, None),
        ({"destination_port": "22"}, None),
        ({"auth_success": "yes"}, "yes"),
        ({"feature_schema_version": "9.0"}, None),
        ({"features": {k: v for k, v in BRUTE_FORCE.items() if k != "event_rate"}}, None),
        ({"features": {**BRUTE_FORCE, "failed_logins_5m": -1}}, None),
        ({"features": {**BRUTE_FORCE, "failed_logins_5m": math.nan}}, None),
        ({"features": {**BRUTE_FORCE, "failed_logins_5m": math.inf}}, None),
        ({"features": {**BRUTE_FORCE, "failed_logins_5m": True}}, None),
        ({"features": {**BRUTE_FORCE, "failed_logins_5m": "25"}}, None),
        ({"features": [1, 2, 3]}, None),
    ],
)
def test_malformed_evidence_is_refused_without_echoing_it(
    change: dict[str, Any], secret: str | None
) -> None:
    with pytest.raises(FingerprintInputError) as raised:
        evidence(**change)
    if secret is not None:
        assert secret not in str(raised.value)


def test_canonical_json_is_sorted_compact_ascii_and_refuses_floats() -> None:
    assert canonical_json({"b": 1, "a": {"d": None, "c": "é"}}) == (
        b'{"a":{"c":"\\u00e9","d":null},"b":1}'
    )
    for bad in ({"x": 1.0}, {"x": [1, 0.5]}, {"x": math.nan}, {"x": {1, 2}}):
        with pytest.raises(FingerprintInputError):
            canonical_json(bad)  # type: ignore[arg-type]


def test_no_sensitive_raw_fields_are_embedded() -> None:
    secrets = {
        "username": "alice.secret.user",
        "src_ip": "203.0.113.77",
        "dst_ip": "10.20.30.40",
        "src_port": 61234,
        "host_id": "payroll-db-01",
        "agent_id": "agent-secret-42",
        "source_name": "auditd@payroll-db-01",
        "trace_id": "4bf92f3577b34da6a3ce929d0e0e4736",
        "metadata": {"password": "hunter2", "note": "private customer note"},
    }
    event = parse_canonical_event(authentication(**secrets))
    computed = fingerprint_behavior(
        evidence_from_event(event, features=BRUTE_FORCE, feature_schema_version="1.0")
    )
    hashed = canonical_json(computed.input).decode()
    stored = json.dumps(computed.input)
    for text in (
        "alice.secret.user",
        "203.0.113.77",
        "10.20.30.40",
        "61234",
        "payroll-db-01",
        "agent-secret-42",
        "hunter2",
        "private customer note",
        "4bf92f3577b34da6a3ce929d0e0e4736",
        str(event.event_id),
        "2026-09-25",
    ):
        assert text not in hashed
        assert text not in stored
    assert set(computed.input) == {
        "activity",
        "auth_method",
        "auth_success",
        "destination_port",
        "event_type",
        "protocol",
    }
    activity = computed.input["activity"]
    assert isinstance(activity, dict)
    assert set(activity) == set(ACTIVITY_FEATURES)
    assert set(activity.values()) <= {0, 1, 2}


def test_evidence_from_events_of_each_category() -> None:
    for document, expected_port in (
        (network(dst_port=443), "443"),
        (process(), None),
        (authentication(dst_port=52_000), "ephemeral"),
    ):
        event = parse_canonical_event(document)
        computed = fingerprint_behavior(
            evidence_from_event(event, features=BRUTE_FORCE, feature_schema_version="1.0")
        )
        assert computed.input["destination_port"] == expected_port
        assert computed.input["event_type"] == event.event_type
    flow = fingerprint_behavior(
        evidence_from_event(
            parse_canonical_event(network()), features=BRUTE_FORCE, feature_schema_version="1.0"
        )
    )
    assert (flow.input["auth_method"], flow.input["auth_success"]) == (None, None)


def test_feature_set_2_0_gives_the_same_fingerprint_for_the_same_behavior() -> None:
    # 2.0 defines every activity feature exactly as 1.0; its extra context features are
    # ignored, so memory learned on one set recognizes the behavior on the other.
    context = {"failed_logins_external_5m": 12, "external_connection_count_5m": 0}
    v1 = fingerprint_behavior(evidence())
    v2 = fingerprint_behavior(
        evidence(feature_schema_version="2.0", features={**BRUTE_FORCE, **context})
    )
    assert v2.fingerprint == v1.fingerprint
    assert v2.input == v1.input
