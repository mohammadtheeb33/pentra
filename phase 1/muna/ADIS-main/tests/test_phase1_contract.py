"""Phase 1 contract across all collectors, using the safe fixtures.

Every collector's output goes through the real FastAPI app (in-process) and the Kafka producer
into the in-memory Kafka. Checks: shared schema, topic routing, duplicates, malformed events
and an unavailable Kafka. The live version of this flow is ``python -m adis.demo``.
"""

import asyncio
import re
from collections import Counter, defaultdict
from pathlib import Path
from types import SimpleNamespace

from aiokafka.errors import KafkaConnectionError
from aiokafka.structs import TopicPartition

from adis.collectors.gateway_client import Delivery
from adis.common.schema import NormalizedSecurityEvent
from adis.demo import read_back, report, send_fixture_events
from adis.gateway.examples import load_examples
from adis.kafka.records import HEADER_EVENT_UID
from adis.kafka.topics import TOPICS, topic_for

ROOT = Path(__file__).resolve().parents[1]
EXPECTED_TOPIC = {
    "system_logs": "system_logs",
    "auth_events": "auth_events",
    "user_behavior": "auth_events",
    "network_flows": "network_flows",
}


def test_every_collector_routes_to_its_topic(gateway_send, fake_kafka):
    records = send_fixture_events(gateway_send())

    assert all(r.result.outcome is Delivery.DELIVERED for r in records)
    assert Counter(r.stage for r in records) == {
        "Windows System/Application": 7,
        "Windows authentication": 10,
        "PCAP network flows": 13,
    }
    assert Counter(r.category for r in records) == {
        "system_logs": 7,
        "auth_events": 8,
        "user_behavior": 2,
        "network_flows": 13,
    }
    for record in records:
        assert record.kafka["topic"] == EXPECTED_TOPIC[record.category]
    assert {record.topic for record in fake_kafka.records} == set(TOPICS)
    assert len({record.event_uid for record in records}) == len(records)


def test_every_kafka_record_is_a_normalized_security_event(gateway_send, fake_kafka):
    send_fixture_events(gateway_send())

    for record in fake_kafka.records:
        event = NormalizedSecurityEvent.model_validate_json(record.value)
        assert topic_for(event.category) == record.topic
        assert record.header(HEADER_EVENT_UID) == str(event.event_uid)
        assert record.key == event.hostname.encode()
        assert event.timestamp.tzinfo is not None


def test_duplicates_are_accepted_and_recognisable_by_event_uid(gateway_send, fake_kafka):
    send = gateway_send()
    payload = {**load_examples("valid")["system_logs_service_installed"],
               "event_uid": "6f1c2a52-9a8e-4c1b-8a4e-2f0d8b7e5c31"}

    first, second = send(payload), send(payload)

    assert first.outcome is second.outcome is Delivery.DELIVERED
    assert first.kafka["offset"] != second.kafka["offset"]
    assert [r.header(HEADER_EVENT_UID) for r in fake_kafka.records] == [payload["event_uid"]] * 2


def test_malformed_events_never_reach_kafka(gateway_send, fake_kafka):
    send = gateway_send()
    valid = load_examples("valid")["auth_events_failed_logon"]
    malformed = [
        {**valid, "category": "authentication"},
        {key: value for key, value in valid.items() if key != "timestamp"},
        {**valid, "metadata": {"password": "not-a-real-secret"}},
        {**valid, "event_uid": "4625"},
        {**valid, "source_ip": "999.1.1.1"},
    ]

    results = [send(payload) for payload in malformed]

    assert {result.outcome for result in results} == {Delivery.REJECTED}
    assert {result.http_status for result in results} == {422}
    assert fake_kafka.records == []


def test_unavailable_kafka_means_retry_and_nothing_is_lost(gateway_send, fake_kafka):
    fake_kafka.start_errors = [KafkaConnectionError("Unable to bootstrap")] * 2
    send = gateway_send(kafka_reconnect_backoff_seconds=0)
    payload = load_examples("valid")["network_flows_tcp_flow"]

    outage = send(payload)
    recovered = send(payload)

    assert (outage.outcome, outage.http_status) == (Delivery.RETRY, 503)
    assert recovered.outcome is Delivery.DELIVERED
    assert len(fake_kafka.records) == 1


class RecordsConsumer:
    """Serves the in-memory Kafka records to adis.demo.read_back."""

    def __init__(self, records):
        self.records = records
        self.served = False

    def __call__(self, **config):
        return self

    async def start(self):
        return None

    async def stop(self):
        return None

    def assign(self, partitions):
        self.partitions = partitions

    def seek(self, partition, offset):
        return None

    async def getmany(self, timeout_ms=0):
        if self.served:
            return {}
        self.served = True
        batches = defaultdict(list)
        for record in self.records:
            message = SimpleNamespace(offset=record.offset, headers=record.headers)
            batches[TopicPartition(record.topic, 0)].append(message)
        return batches


def test_demo_reads_every_event_back_and_reports_it(gateway_send, fake_kafka):
    records = send_fixture_events(gateway_send())

    asyncio.run(read_back(records, "unused", consumer_factory=RecordsConsumer(fake_kafka.records)))

    assert all(record.verified for record in records)
    lines = report(records)
    assert lines[0].startswith("SAFE TEST FIXTURES")
    assert "  network_flows   sent  13, read back from Kafka  13" in lines
    assert "  auth_events     sent  10, read back from Kafka  10" in lines


def test_topic_names_agree_in_code_docker_and_native_kafka():
    deploy = ROOT / "deploy" / "kafka"
    compose = (deploy / "compose.yaml").read_text(encoding="utf-8")
    native = (deploy / "windows" / "kafka-native.ps1").read_text(encoding="utf-8")

    compose_topics = re.search(r"for topic in ([\w ]+); do", compose).group(1).split()
    native_topics = re.findall(r"'(\w+)'", re.search(r"\$topics = @\(([^)]*)\)", native).group(1))
    assert set(compose_topics) == set(native_topics) == set(TOPICS)
