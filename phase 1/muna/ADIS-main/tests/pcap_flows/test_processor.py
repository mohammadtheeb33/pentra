"""PcapProcessor: capture file -> flows -> sender, with retries and network filtering."""

import pytest

from adis.collectors.gateway_client import Delivery, DeliveryResult
from adis.collectors.pcap.config import PcapConfig
from adis.collectors.pcap.processor import DeliveryAborted, PcapProcessor
from adis.common.schema import SecurityEvent

from .conftest import SENSOR

RETRY = DeliveryResult(Delivery.RETRY, "HTTP 503 kafka_unavailable", 503)


class RecordingSender:
    def __init__(self, outcomes=()):
        self.payloads = []
        self.outcomes = list(outcomes)

    def __call__(self, payload):
        SecurityEvent.model_validate(payload)
        self.payloads.append(payload)
        if self.outcomes:
            return self.outcomes.pop(0)
        offset = len(self.payloads) - 1
        kafka = {"topic": "network_flows", "partition": 0, "offset": offset}
        return DeliveryResult(Delivery.DELIVERED, "published to Kafka", 200, kafka)


class FakeTime:
    def __init__(self):
        self.now = 0.0
        self.sleeps = []

    def clock(self):
        return self.now

    def sleep(self, seconds):
        self.sleeps.append(seconds)
        self.now += seconds


def processor(sender, fake_time=None, **settings):
    fake_time = fake_time or FakeTime()
    return PcapProcessor(
        PcapConfig(**settings), sender, sensor=SENSOR, clock=fake_time.clock, sleep=fake_time.sleep
    )


def test_every_flow_of_the_fixture_is_delivered(capture):
    sender = RecordingSender()

    summary = processor(sender).process(capture)

    assert (summary.read.packets, summary.read.ip_packets) == (24, 21)
    assert (summary.read.non_ip, summary.read.malformed) == (1, 2)
    assert (summary.flows, summary.delivered, summary.rejected) == (13, 13, 0)
    assert dict(summary.topics) == {"network_flows": 13}
    assert summary.first_delivery["topic"] == "network_flows"
    assert summary.first_delivery["event_uid"] == sender.payloads[0]["event_uid"]


def test_aggregation_windows_are_configurable(pcap_file):
    sender = RecordingSender()

    summary = processor(sender, idle_timeout_seconds=200).process(pcap_file)

    assert summary.flows == 12  # the late UDP packet now joins its earlier flow
    udp = next(
        p
        for p in sender.payloads
        if p["source_ip"] == "192.0.2.10" and p["metadata"].get("destination_port") == 53
    )
    assert (udp["metadata"]["packets"], udp["metadata"]["duration_seconds"]) == (3, 99.0)


def test_allowed_networks_restrict_what_is_reported(pcap_file):
    sender = RecordingSender()

    summary = processor(sender, allowed_networks=["2001:db8::/32"]).process(pcap_file)

    assert summary.delivered == 3
    assert summary.outside_allowed_networks == 10
    assert all(p["metadata"]["ip_version"] == 6 for p in sender.payloads)


def test_temporary_gateway_failure_is_retried(pcap_file):
    sender = RecordingSender([RETRY, RETRY])
    fake_time = FakeTime()

    summary = processor(sender, fake_time, retry_initial_seconds=2).process(pcap_file)

    assert summary.delivered == 13
    assert fake_time.sleeps == [2, 4]
    assert sender.payloads[0]["event_uid"] == sender.payloads[2]["event_uid"]  # same flow


def test_persistent_failure_stops_the_run_with_a_summary(pcap_file):
    sender = RecordingSender([DeliveryResult(Delivery.DELIVERED, "ok")] + [RETRY] * 50)
    fake_time = FakeTime()

    with pytest.raises(DeliveryAborted) as aborted:
        processor(sender, fake_time, give_up_after_seconds=10).process(pcap_file)

    assert aborted.value.summary.delivered == 1
    assert "kafka_unavailable" in aborted.value.detail
    assert sum(fake_time.sleeps) == pytest.approx(10)


def test_rejected_flows_are_counted_and_skipped(pcap_file):
    rejected = DeliveryResult(Delivery.REJECTED, "HTTP 422 validation_error", 422)
    sender = RecordingSender([rejected])

    summary = processor(sender).process(pcap_file)

    assert (summary.rejected, summary.delivered) == (1, 12)
