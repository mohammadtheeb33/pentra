"""PCAP-derived flows as SecurityEvent payloads."""

import json
from uuid import UUID

import pytest

from adis.collectors.pcap.flows import FlowAggregator
from adis.collectors.pcap.mapping import FLOW_NOTE, flow_payload
from adis.collectors.pcap.packets import ReadStats, read_packets
from adis.common.schema import EventCategory, SecurityEvent
from adis.kafka.topics import topic_for

from .conftest import SENSOR


def fixture_payloads(path, sensor=SENSOR):
    stats = ReadStats()
    aggregator = FlowAggregator(idle_timeout=30, active_timeout=120, max_flows=1000)
    flows = []
    for item in read_packets(path, stats):
        flows += aggregator.add(item)
    flows += aggregator.flush()
    return [
        flow_payload(
            flow,
            sensor=sensor,
            capture={
                "capture_mode": "offline_file",
                "capture_file": path.name,
                "capture_format": stats.capture_format,
            },
            idle_timeout=30,
            active_timeout=120,
        )
        for flow in flows
    ]


@pytest.fixture
def payloads(pcap_file):
    return fixture_payloads(pcap_file)


def find(payloads, src, dst, protocol):
    return next(
        p
        for p in payloads
        if p["source_ip"] == src and p["destination_ip"] == dst
        and p["metadata"]["protocol_number"] == protocol
    )


def test_every_flow_is_a_valid_network_flow_event(payloads):
    for payload in payloads:
        event = SecurityEvent.model_validate(payload)
        assert event.category is EventCategory.NETWORK_FLOWS
        assert topic_for(event.category) == "network_flows"
        assert event.source == "pcap"
        assert event.event_type == "pcap_flow"
        assert event.hostname == SENSOR


def test_flows_are_marked_as_pcap_derived_not_exporter_records(payloads):
    for payload in payloads:
        assert payload["metadata"]["flow_source"] == "pcap_derived"
        assert payload["metadata"]["flow_note"] == FLOW_NOTE
        assert "not a record from a NetFlow/IPFIX exporter" in FLOW_NOTE


def test_tcp_flow_payload(payloads):
    payload = find(payloads, "192.0.2.10", "198.51.100.20", 6)

    assert payload["timestamp"] == "2026-10-01T10:00:00Z"
    assert "severity" not in payload  # a capture does not report one; none is invented
    metadata = payload["metadata"]
    assert {key: metadata[key] for key in (
        "capture_file", "capture_format", "ip_version", "transport", "source_port",
        "destination_port", "first_seen", "last_seen", "duration_seconds", "packets", "bytes",
        "frame_bytes", "tcp_flags", "tcp_flag_counts", "end_reason", "idle_timeout_seconds",
        "active_timeout_seconds",
    )} == {
        "capture_file": "lab_sample.pcap",
        "capture_format": "pcap",
        "ip_version": 4,
        "transport": "tcp",
        "source_port": 51000,
        "destination_port": 443,
        "first_seen": "2026-10-01T10:00:00Z",
        "last_seen": "2026-10-01T10:00:00.071000Z",
        "duration_seconds": 0.071,
        "packets": 6,
        "bytes": 340,
        "frame_bytes": 424,
        "tcp_flags": ["FIN", "SYN", "PSH", "ACK"],
        "tcp_flag_counts": {"FIN": 1, "SYN": 1, "PSH": 1, "ACK": 5},
        "end_reason": "idle_timeout",
        "idle_timeout_seconds": 30,
        "active_timeout_seconds": 120,
    }


def test_ipv6_flow_payload(payloads):
    payload = find(payloads, "2001:db8::20", "2001:db8::10", 6)

    assert payload["metadata"]["ip_version"] == 6
    assert payload["metadata"]["tcp_flags"] == ["RST", "ACK"]
    SecurityEvent.model_validate(payload)


def test_flows_without_ports_have_no_port_fields(payloads):
    for protocol in (1, 47):
        metadata = find(payloads, "192.0.2.10", "198.51.100.20" if protocol == 1
                        else "198.51.100.99", protocol)["metadata"]
        assert "source_port" not in metadata and "destination_port" not in metadata
        assert "tcp_flags" not in metadata
    fragment = find(payloads, "192.0.2.10", "198.51.100.20", 17)["metadata"]
    assert fragment["fragments_without_ports"] == 1


def test_no_payload_or_link_layer_details_are_sent(payloads):
    text = json.dumps(payloads)

    assert "02:00:00:00:00:0a" not in text  # MAC addresses are not collected
    for payload in payloads:
        assert not set(payload["metadata"]) & {"payload", "data", "raw", "content"}


def test_event_uid_is_stable_and_depends_on_the_capture_point(pcap_file, payloads):
    again = fixture_payloads(pcap_file)
    other_sensor = fixture_payloads(pcap_file, sensor="other-sensor")

    assert [p["event_uid"] for p in payloads] == [p["event_uid"] for p in again]
    assert {p["event_uid"] for p in payloads}.isdisjoint(p["event_uid"] for p in other_sensor)
    assert len({p["event_uid"] for p in payloads}) == len(payloads)
    assert all(UUID(p["event_uid"]).version == 5 for p in payloads)


def test_pcapng_records_its_format(capture):
    payloads = fixture_payloads(capture)

    assert {p["metadata"]["capture_format"] for p in payloads} == {capture.suffix.lstrip(".")}
