"""End-to-end tests against a real Kafka broker: FastAPI -> Kafka topic -> consumer.

Opt in: start Kafka (docker compose -f deploy/kafka/compose.yaml up -d, or without Docker
deploy/kafka/windows/kafka-native.ps1 start), then run
    $env:ADIS_KAFKA_INTEGRATION = "1"; python -m pytest -m kafka
ADIS_KAFKA_BOOTSTRAP_SERVERS overrides the broker address (default localhost:9092).
"""

import asyncio
import json
import os

import pytest
from aiokafka import AIOKafkaConsumer
from aiokafka.structs import ConsumerRecord, TopicPartition
from fastapi.testclient import TestClient

from adis.common.config import Settings
from adis.gateway.examples import load_examples
from adis.gateway.main import create_app
from adis.kafka.records import HEADER_CATEGORY, HEADER_EVENT_UID

pytestmark = [
    pytest.mark.kafka,
    pytest.mark.skipif(
        os.environ.get("ADIS_KAFKA_INTEGRATION") != "1",
        reason="needs a running Kafka broker; set ADIS_KAFKA_INTEGRATION=1 to run",
    ),
]

BOOTSTRAP = os.environ.get("ADIS_KAFKA_BOOTSTRAP_SERVERS", "localhost:9092")
EXAMPLES = load_examples("valid")


def kafka_settings(**overrides) -> Settings:
    return Settings(
        _env_file=None, kafka_enabled=True, kafka_bootstrap_servers=BOOTSTRAP, **overrides
    )


async def read_record(topic: str, partition: int, offset: int) -> ConsumerRecord:
    consumer = AIOKafkaConsumer(
        bootstrap_servers=BOOTSTRAP, group_id=None, enable_auto_commit=False
    )
    await consumer.start()
    try:
        position = TopicPartition(topic, partition)
        consumer.assign([position])
        consumer.seek(position, offset)
        return await asyncio.wait_for(consumer.getone(), timeout=15)
    finally:
        await consumer.stop()


@pytest.mark.parametrize(
    ("example", "topic"),
    [
        ("system_logs_service_installed", "system_logs"),
        ("auth_events_failed_logon", "auth_events"),
        ("network_flows_tcp_flow", "network_flows"),
        ("user_behavior_process_created", "auth_events"),
    ],
)
def test_published_event_is_stored_in_its_topic(example, topic):
    with TestClient(create_app(kafka_settings())) as client:
        response = client.post("/api/security-event", json=EXAMPLES[example])

    assert response.status_code == 200, response.text
    body = response.json()
    assert body["status"] == "published"
    receipt = body["kafka"]
    assert receipt["topic"] == topic

    stored = asyncio.run(read_record(topic, receipt["partition"], receipt["offset"]))

    assert json.loads(stored.value) == body["event"]
    headers = {name: value.decode() for name, value in stored.headers}
    assert headers[HEADER_EVENT_UID] == body["event"]["event_uid"]
    assert headers[HEADER_CATEGORY] == EXAMPLES[example]["category"]


def test_readiness_sees_the_broker_and_topics():
    with TestClient(create_app(kafka_settings())) as client:
        response = client.get("/health/ready")

    assert response.status_code == 200, response.text
    assert response.json()["components"]["kafka"]["status"] == "ok"


def test_pcap_flows_are_stored_in_network_flows(app_sender):
    from pathlib import Path

    from adis.collectors.pcap.config import PcapConfig
    from adis.collectors.pcap.processor import PcapProcessor

    capture = Path(__file__).parents[1] / "pcap_flows" / "fixtures" / "lab_sample.pcapng"
    with TestClient(create_app(kafka_settings())) as client:
        processor = PcapProcessor(PcapConfig(), app_sender(client), sensor="adis-lab-sensor")
        summary = processor.process(capture)

    assert (summary.flows, summary.delivered) == (13, 13)
    assert dict(summary.topics) == {"network_flows": 13}
    first = summary.first_delivery
    stored = json.loads(
        asyncio.run(read_record("network_flows", first["partition"], first["offset"])).value
    )
    assert stored["event_uid"] == first["event_uid"]
    assert (stored["source"], stored["event_type"]) == ("pcap", "pcap_flow")
    assert stored["metadata"]["flow_source"] == "pcap_derived"


def test_unreachable_broker_returns_503():
    settings = Settings(
        _env_file=None,
        kafka_enabled=True,
        kafka_bootstrap_servers="127.0.0.1:1",
        kafka_connect_timeout_seconds=3,
    )
    with TestClient(create_app(settings)) as client:
        response = client.post("/api/security-event", json=EXAMPLES["auth_events_failed_logon"])

    assert response.status_code == 503
    assert response.json()["error"]["code"] == "kafka_unavailable"
