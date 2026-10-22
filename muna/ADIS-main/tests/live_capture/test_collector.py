"""LiveFlowCollector with a simulated capture source (no Npcap, no real interface)."""

import json
import logging
import threading

import pytest

from adis.collectors.gateway_client import Delivery, DeliveryResult
from adis.collectors.livecapture.source import CaptureUnavailable

from .conftest import INTERFACE, RETRY, SENSOR, RecordingSender, meta


def test_flows_are_sent_and_the_capture_stops_at_its_duration(make_live, tmp_path):
    sender = RecordingSender()
    collector, source = make_live(
        [(0.1, meta(0.1)), (0.2, meta(0.2)), (0.3, meta(0.3, src="198.51.100.20",
                                                   dst="192.0.2.10", sport=443, dport=50000))],
        sender,
    )

    summary = collector.run(duration=5)

    assert source.started and source.stopped
    assert (summary.stop_reason, summary.flows, summary.delivered) == ("duration_reached", 2, 2)
    assert summary.elapsed_seconds == 5
    assert dict(summary.topics) == {"network_flows": 2}
    outbound = next(p for p in sender.payloads if p["source_ip"] == "192.0.2.10")
    assert outbound["source"] == "live_capture"
    assert outbound["event_type"] == "pcap_flow"
    assert outbound["category"] == "network_flows"
    assert outbound["hostname"] == SENSOR
    metadata = outbound["metadata"]
    assert metadata["flow_source"] == "pcap_derived"
    assert metadata["capture_mode"] == "live_interface"
    assert metadata["capture_interface"] == INTERFACE
    assert metadata["promiscuous"] is False
    assert metadata["snaplen"] == 160
    assert (metadata["packets"], metadata["bytes"], metadata["end_reason"]) == (
        2, 200, "capture_stopped")


def test_quiet_flows_end_on_the_clock_while_capturing(make_live):
    sender = RecordingSender()
    collector, _ = make_live([(0.1, meta(0.1))], sender, idle_timeout_seconds=5)

    summary = collector.run(duration=60)

    assert summary.delivered == 1
    assert sender.payloads[0]["metadata"]["end_reason"] == "idle_timeout"


def test_status_is_logged_and_written_to_the_status_file(make_live, tmp_path, caplog):
    collector, _ = make_live([(0.5, meta(0.5))], status_interval_seconds=1)

    with caplog.at_level(logging.INFO, logger="adis.collectors.livecapture"):
        collector.run(duration=3)

    messages = [record.getMessage() for record in caplog.records]
    lines = [m for m in messages if m.startswith(("capturing", "stopped"))]
    assert lines[0].startswith("capturing: 0s/3s")
    assert lines[-1].startswith("stopped: 3s/3s")
    assert "flows delivered 1" in lines[-1]
    status = json.loads((tmp_path / "status.json").read_text(encoding="utf-8"))
    assert status["state"] == "stopped"
    assert status["delivered"] == 1
    assert status["capture"]["ip_packets"] == 1
    assert status["interface"] == INTERFACE


def test_ctrl_c_stops_gracefully_and_sends_open_flows(make_live):
    sender = RecordingSender()
    collector, source = make_live([(0.1, meta(0.1)), (0.5, KeyboardInterrupt())], sender)

    summary = collector.run(duration=60)

    assert summary.stop_reason == "interrupted"
    assert source.stopped
    assert summary.delivered == 1
    assert sender.payloads[0]["metadata"]["end_reason"] == "capture_stopped"


def test_max_packets_bounds_the_capture(make_live):
    collector, _ = make_live([(0.1 * n, meta(0.1 * n)) for n in range(1, 10)])

    summary = collector.run(duration=60, max_packets=3)

    assert summary.stop_reason == "max_packets"
    assert summary.capture.ip_packets == 3


def test_stop_event_ends_the_capture(make_live):
    collector, _ = make_live([])
    stop = threading.Event()
    stop.set()

    assert collector.run(duration=60, stop=stop).stop_reason == "stopped"


def test_capture_errors_stop_the_run_and_are_reported(make_live):
    collector, source = make_live([])
    source.error = "OSError: the network adapter was removed"

    summary = collector.run(duration=60)

    assert summary.stop_reason == "capture_error"
    assert summary.last_error == "OSError: the network adapter was removed"


def test_start_failure_is_raised_to_the_caller(make_live):
    collector, source = make_live([])
    source.fail_on_start = CaptureUnavailable("Npcap is not installed")

    with pytest.raises(CaptureUnavailable):
        collector.run(duration=5)


def test_gateway_outage_is_retried(make_live):
    sender = RecordingSender([RETRY, RETRY])
    collector, _ = make_live([(0.1, meta(0.1))], sender, idle_timeout_seconds=1)

    summary = collector.run(duration=30)

    assert summary.delivered == 1
    assert len(sender.payloads) == 3
    assert len({p["event_uid"] for p in sender.payloads}) == 1  # the same flow each time


def test_long_gateway_outage_stops_the_capture_and_reports_undelivered_flows(make_live):
    sender = RecordingSender(always=RETRY)
    collector, _ = make_live(
        [(0.1, meta(0.1))], sender, idle_timeout_seconds=1, give_up_after_seconds=3
    )

    summary = collector.run(duration=60)

    assert summary.stop_reason == "gateway_unavailable"
    assert (summary.delivered, summary.undelivered) == (0, 1)
    assert "kafka_unavailable" in summary.last_error


def test_pending_flow_overflow_is_counted(make_live):
    sender = RecordingSender(always=RETRY)
    packets = [(0.1, meta(0.1, sport=40000 + n)) for n in range(15)]
    collector, _ = make_live(packets, sender, idle_timeout_seconds=1, max_pending_flows=10)

    summary = collector.run(duration=3)

    assert summary.dropped_flows == 5
    assert summary.undelivered == 10


def test_allowed_networks_limit_what_is_reported(make_live):
    sender = RecordingSender()
    collector, _ = make_live(
        [(0.1, meta(0.1)), (0.2, meta(0.2, src="203.0.113.5", dst="198.51.100.20"))],
        sender,
        allowed_networks=["192.0.2.0/24"],
    )

    summary = collector.run(duration=5)

    assert (summary.delivered, summary.outside_allowed_networks) == (1, 1)
    assert sender.payloads[0]["source_ip"] == "192.0.2.10"


def test_rejected_flows_are_counted(make_live):
    rejected = DeliveryResult(Delivery.REJECTED, "HTTP 422 validation_error", 422)
    collector, _ = make_live([(0.1, meta(0.1))], RecordingSender([rejected]))

    summary = collector.run(duration=5)

    assert (summary.rejected, summary.delivered) == (1, 0)
