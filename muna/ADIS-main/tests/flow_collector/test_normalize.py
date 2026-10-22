"""GoFlow2 record -> ADIS network_flow event, using real GoFlow2 output of SYNTHETIC exports."""

import json

import pytest

from adis.collectors.flowcollector.normalize import (
    ExporterInfo,
    InvalidFlowRecord,
    iso_utc_ns,
    normalize_flow,
    parse_line,
)
from adis.common.schema import SecurityEvent

from .conftest import LAB_EXPORTERS, LAB_LINES, normalized, raw


def test_every_authorized_record_is_a_valid_security_event():
    for line in LAB_LINES[:21]:
        event = SecurityEvent.model_validate(normalized(line))
        assert event.category.value == "network_flows"
        assert event.source == "network_flow_collector"
        assert event.event_type == "network_flow"
        assert event.hostname == event.metadata["exporter_id"]
        assert event.metadata["flow_source"] == "exporter"


def test_ipfix_record_carries_what_the_exporter_sent():
    event = normalized(0)
    m = event["metadata"]

    assert (event["source_ip"], event["destination_ip"]) == ("10.10.0.21", "198.51.100.80")
    assert m["export_protocol"] == "ipfix" and m["observation_domain_id"] == 1
    assert (m["packets"], m["bytes"]) == (42, 38_000)
    assert (m["source_port"], m["destination_port"], m["transport"]) == (51514, 443, "tcp")
    assert (m["ingress_interface"], m["egress_interface"], m["vlan_id"]) == (3, 1, 110)
    assert m["flow_direction"] == "ingress"
    assert m["flow_end_reason"] == "end_of_flow"
    assert m["tcp_flags"] == ["FIN", "SYN", "PSH", "ACK"]
    assert m["flow_times_reported"] is True and m["duration_seconds"] == 60.0
    assert event["timestamp"] == m["flow_end"] == "2026-10-10T14:36:58Z"
    assert m["direction_model"] == "unidirectional"


def test_fields_the_exporter_did_not_send_are_left_out():
    m = normalized(0)["metadata"]

    assert m["sampling_source"] == "not_reported"
    assert m["counts_are_sampled"] is None
    assert "sampling_interval" not in m
    assert "post_vlan_id" not in m
    assert "reverse_bytes" not in m
    assert "exporter_flow_id" not in m


def test_sampled_netflow_v9_counts_stay_as_exported():
    m = normalized(5)["metadata"]

    assert m["export_protocol"] == "netflow_v9" and m["sequence_unit"] == "packets"
    assert (m["sampling_interval"], m["sampling_source"]) == (100, "exporter")
    assert m["counts_are_sampled"] is True
    assert (m["packets"], m["bytes"]) == (1, 900)
    assert m["tcp_flags"] == ["PSH", "ACK"]


def test_bidirectional_firewall_record_keeps_reverse_counters():
    m = normalized(9)["metadata"]

    assert m["direction_model"] == "bidirectional"
    assert (m["reverse_packets"], m["reverse_bytes"]) == (10, 9_600)
    assert m["biflow_direction"] == "initiator"
    assert (m["sampling_interval"], m["counts_are_sampled"]) == (1, False)


def test_netflow_v5_icmp_and_ipv6_records():
    v5 = normalized(11)["metadata"]
    icmp = normalized(4)["metadata"]
    ipv6 = normalized(3)

    assert v5["export_protocol"] == "netflow_v5" and "observation_domain_id" not in v5
    assert v5["export_sequence"] == 1000 and v5["sequence_unit"] == "records"
    assert (icmp["icmp_type"], icmp["icmp_code"]) == (8, 0) and "source_port" not in icmp
    assert ipv6["metadata"]["ip_version"] == 6 and ipv6["source_ip"] == "2001:db8:a::25"


def test_the_same_exported_record_always_gets_the_same_event_uid():
    assert normalized(11)["event_uid"] == normalized(15)["event_uid"]  # duplicate v5 packet
    assert normalized(11)["event_uid"] != normalized(12)["event_uid"]


def test_times_are_not_invented_when_the_template_has_none():
    record = raw(0)
    del record["flow_start_abs"], record["flow_end_abs"]
    event = normalized(json.dumps(record))

    assert event["metadata"]["flow_times_reported"] is False
    assert "flow_start" not in event["metadata"] and "duration_seconds" not in event["metadata"]
    assert event["timestamp"] == event["metadata"]["observation_time"]


def test_ipfix_uptime_times_use_the_exported_system_init_time():
    record = raw(0)
    del record["flow_start_abs"], record["flow_end_abs"]
    init_ms = 1_791_642_000_000
    record |= {
        "start_sysuptime_ms": 1_000, "end_sysuptime_ms": 61_000, "system_init_time_ms": init_ms
    }
    m = normalized(json.dumps(record))["metadata"]

    assert m["flow_start"] == iso_utc_ns((init_ms + 1_000) * 1_000_000)
    assert m["duration_seconds"] == 60.0


def test_netflow_v9_absolute_milliseconds_are_converted():
    record = raw(5)
    del record["start_sysuptime_ms"], record["end_sysuptime_ms"]
    record |= {"flow_start_abs": 1_791_642_963_000, "flow_end_abs": 1_791_643_013_000}
    m = normalized(json.dumps(record))["metadata"]

    assert m["flow_start"] == "2026-10-10T14:36:03Z" and m["duration_seconds"] == 50.0


def test_configured_sampling_is_used_only_when_none_is_announced():
    edge = LAB_EXPORTERS["127.0.0.11"]
    configured = ExporterInfo(edge.id, edge.type, sampling_interval=1)

    assert normalized(0, configured)["metadata"]["sampling_source"] == "collector_config"
    core = ExporterInfo("lab-core-switch", "switch", sampling_interval=1)
    assert normalized(5, core)["metadata"]["sampling_interval"] == 100  # announced wins


def test_exporter_clock_ahead_is_kept_but_event_dated_by_arrival():
    record = raw(0)
    record["time_flow_end_ns"] = record["time_received_ns"] + 3_600 * 10**9
    event = normalized(json.dumps(record))

    assert event["metadata"]["exporter_clock_ahead_seconds"] == pytest.approx(3600, abs=1)
    assert event["timestamp"] == event["metadata"]["observation_time"]


def test_protocol_names_are_accepted():
    record = raw(0)
    record["proto"] = "TCP"
    assert normalized(json.dumps(record))["metadata"]["protocol_number"] == 6


@pytest.mark.parametrize(
    ("line", "reason"),
    [
        ("not json", "unparseable"),
        ("[1, 2]", "unparseable"),
        ('{"type": "NETFLOW_V1", "sampler_address": "127.0.0.11"}', "unsupported_type"),
        (
            '{"type": "IPFIX", "sampler_address": "?", "time_received_ns": 1}',
            "missing_exporter_address",
        ),
        ('{"type": "IPFIX", "sampler_address": "127.0.0.11"}', "missing_receive_time"),
    ],
)
def test_unusable_lines_are_rejected_with_a_reason(line, reason):
    with pytest.raises(InvalidFlowRecord) as error:
        parse_line(line)
    assert error.value.reason == reason


@pytest.mark.parametrize(
    ("changes", "reason"),
    [
        ({"src_addr": ""}, "missing_addresses"),
        ({"dst_addr": "2001:db8::1"}, "mixed_ip_versions"),
        ({"proto": 300}, "invalid_protocol"),
        ({"proto": "XYZ"}, "invalid_protocol"),
    ],
)
def test_records_that_cannot_become_events(changes, reason):
    record = raw(0) | changes
    with pytest.raises(InvalidFlowRecord) as error:
        normalize_flow(parse_line(json.dumps(record)), LAB_EXPORTERS["127.0.0.11"])
    assert error.value.reason == reason
