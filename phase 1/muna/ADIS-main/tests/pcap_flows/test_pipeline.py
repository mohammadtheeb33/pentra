"""Fixture-based end-to-end test: safe PCAP fixture -> PCAP processor -> the real FastAPI app
(in-process) -> Kafka producer -> in-memory Kafka.

No real broker is involved; the README describes the live check with a real Kafka.
"""

from adis.collectors.pcap.config import PcapConfig
from adis.collectors.pcap.processor import PcapProcessor

from .conftest import SENSOR


def test_fixture_flows_reach_kafka_network_flows(capture, gateway_send, fake_kafka):
    processor = PcapProcessor(PcapConfig(), gateway_send(), sensor=SENSOR)

    summary = processor.process(capture)

    assert summary.delivered == 13
    assert {record.topic for record in fake_kafka.records} == {"network_flows"}
    stored = [record.json() for record in fake_kafka.records]
    assert {event["event_type"] for event in stored} == {"pcap_flow"}
    assert {event["metadata"]["flow_source"] for event in stored} == {"pcap_derived"}
    assert {record.header("adis-category") for record in fake_kafka.records} == {"network_flows"}
    tcp = next(e for e in stored if e["metadata"].get("destination_port") == 443)
    assert (tcp["source_ip"], tcp["metadata"]["packets"], tcp["metadata"]["bytes"]) == (
        "192.0.2.10",
        6,
        340,
    )
    assert summary.first_delivery["topic"] == "network_flows"
