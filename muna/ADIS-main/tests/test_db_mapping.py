"""Event -> database row mapping (no database needed)."""

import pytest

from adis.common.schema import NormalizedSecurityEvent
from adis.db.mapping import MappingError, hmac_accounts, map_event
from adis.gateway.examples import load_examples

VALID = load_examples("valid")


def event(name: str, **changes) -> NormalizedSecurityEvent:
    payload = {**VALID[name], "event_uid": "6f1c2a52-9a8e-4c1b-8a4e-2f0d8b7e5c31", **changes}
    return NormalizedSecurityEvent.model_validate(payload)


def test_categories_go_to_their_tables():
    assert map_event(event("system_logs_service_installed"), topic="system_logs").table == (
        "system_events"
    )
    assert map_event(event("auth_events_failed_logon"), topic="auth_events").table == (
        "authentication_events"
    )
    assert map_event(event("user_behavior_process_created"), topic="auth_events").table == (
        "user_activity_events"
    )
    assert map_event(event("network_flows_tcp_flow"), topic="network_flows").table == (
        "network_flows"
    )


def test_an_event_on_the_wrong_topic_is_refused():
    with pytest.raises(MappingError) as error:
        map_event(event("auth_events_failed_logon"), topic="system_logs")
    assert error.value.category == "routing_mismatch"


def test_promoted_fields_leave_metadata_and_nothing_is_invented():
    mapped = map_event(event("system_logs_service_installed"), topic="system_logs")
    row = mapped.row

    assert row["event_id"] == 7045 and row["channel"] == "System"
    assert "windows_event_id" not in row["safe_event_metadata"]
    assert row["data_origin"] == "telemetry"
    source = VALID["system_logs_service_installed"]["source"]
    assert mapped.source.source_name.startswith(f"{source}@")


def test_synthetic_label_is_kept():
    base = VALID["auth_events_failed_logon"]
    labelled = event("auth_events_failed_logon",
                     metadata={**base["metadata"], "synthetic_test_data": True})
    mapped = map_event(labelled, topic="auth_events")

    assert mapped.row["data_origin"] == "synthetic" and mapped.source.synthetic


def test_auth_status_and_pseudonyms():
    mapped = map_event(event("auth_events_failed_logon"), topic="auth_events",
                       pseudonymize=hmac_accounts(b"k"))
    again = map_event(event("auth_events_failed_logon"), topic="auth_events",
                      pseudonymize=hmac_accounts(b"k"))
    other_key = map_event(event("auth_events_failed_logon"), topic="auth_events",
                          pseudonymize=hmac_accounts(b"other"))

    assert mapped.row["authentication_status"] == "failure"
    assert mapped.row["account_identifier_kind"] == "hmac_sha256"
    assert mapped.row["account_identifier"] == again.row["account_identifier"]
    assert mapped.row["account_identifier"] != other_key.row["account_identifier"]


def test_exporter_flow_and_firewall_counters():
    flow = {
        "event_uid": "7f1c2a52-9a8e-4c1b-8a4e-2f0d8b7e5c31",
        "timestamp": "2026-10-10T14:37:08Z", "source": "network_flow_collector",
        "hostname": "fw-1", "event_type": "network_flow", "category": "network_flows",
        "source_ip": "10.0.0.1", "destination_ip": "10.0.0.2",
        "metadata": {
            "flow_source": "exporter", "exporter_id": "fw-1", "export_protocol": "ipfix",
            "observation_domain_id": 3, "export_sequence": 9, "protocol_number": 6,
            "packets": 0, "bytes": 0, "initiator_packets": 4, "initiator_bytes": 400,
            "responder_packets": 5, "responder_bytes": 900, "direction_model": "bidirectional",
            "tcp_flags_value": 18, "flow_start": "2026-10-10T14:36:08Z",
            "flow_end": "2026-10-10T14:37:08Z", "duration_seconds": 60.0,
        },
    }  # fmt: skip
    mapped = map_event(NormalizedSecurityEvent.model_validate(flow), topic="network_flows")
    row = mapped.row

    assert (row["packets"], row["bytes"], row["reverse_packets"], row["reverse_bytes"]) == (
        4, 400, 5, 900,
    )  # fmt: skip
    assert row["direction_model"] == "bidirectional" and row["tcp_flags"] == 18
    assert row["duration_ms"] == 60000 and row["sampling_rate"] is None
    assert mapped.exporter.exporter_type == "ipfix" and mapped.exporter.observation_domain_id == 3
    assert row["original_flow_reference"] == "ipfix:fw-1:domain=3:seq=9"


def test_the_gateway_example_flow_is_stored_without_guessing():
    mapped = map_event(event("network_flows_tcp_flow"), topic="network_flows")
    row = mapped.row

    assert row["flow_source"] == "pcap_derived"  # source "pcap"
    assert row["protocol"] == 6  # transport "tcp"
    assert (row["packets"], row["bytes"]) == (14, 2210)  # *_out: source -> destination
    assert (row["reverse_packets"], row["reverse_bytes"]) == (12, 9874)  # *_in
    assert row["direction_model"] == "bidirectional" and row["duration_ms"] == 1840
    assert row["sampling_rate"] == 1 and row["counts_are_sampled"] is False
    assert mapped.exporter.exporter_type == "pcap_derived"


def test_a_flow_without_protocol_or_source_type_is_refused():
    flow = event("network_flows_tcp_flow", source="syslog",
                 metadata={"source_port": 1, "destination_port": 2})
    with pytest.raises(MappingError) as error:
        map_event(flow, topic="network_flows")
    assert error.value.category == "flow_without_protocol"
