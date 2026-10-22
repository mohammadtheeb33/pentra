"""POST /api/security-event with Kafka publishing, against the in-memory FakeKafka."""

from datetime import UTC, datetime

import pytest
from aiokafka.errors import (
    KafkaConnectionError,
    KafkaTimeoutError,
    MessageSizeTooLargeError,
    UnknownTopicOrPartitionError,
)
from fastapi.testclient import TestClient

from adis.common.config import Settings
from adis.gateway.examples import load_examples
from adis.gateway.main import create_app
from adis.kafka.publisher import KafkaEventPublisher
from adis.kafka.records import HEADER_CATEGORY, HEADER_EVENT_UID

ENDPOINT = "/api/security-event"
EXAMPLES = load_examples("valid")
CLIENT_UID = "6f1c2a52-9a8e-4c1b-8a4e-2f0d8b7e5c31"


class TestPublished:
    def test_success_includes_the_broker_receipt(self, client, fake_kafka, valid_event):
        body = client.post(ENDPOINT, json=valid_event).json()

        assert body["status"] == "published"
        assert body["published"] is True
        assert body["message"] == (
            "Kafka acknowledged the event (acks=all) on topic 'auth_events', "
            "partition 0, offset 0."
        )
        receipt = body["kafka"]
        assert (receipt["topic"], receipt["partition"], receipt["offset"]) == ("auth_events", 0, 0)
        assert datetime.fromisoformat(receipt["timestamp"]) == datetime.fromtimestamp(
            fake_kafka.broker_timestamp_ms / 1000, tz=UTC
        )

    def test_kafka_record_is_the_normalized_event(self, client, fake_kafka, valid_event):
        body = client.post(ENDPOINT, json=valid_event).json()

        record = fake_kafka.records[0]
        assert record.json() == body["event"]
        assert record.key == body["event"]["hostname"].encode()
        assert record.header(HEADER_EVENT_UID) == body["event"]["event_uid"]
        assert record.header(HEADER_CATEGORY) == "auth_events"

    @pytest.mark.parametrize(
        ("example", "topic"),
        [
            ("system_logs_service_installed", "system_logs"),
            ("auth_events_failed_logon", "auth_events"),
            ("auth_events_ssh_login", "auth_events"),
            ("network_flows_tcp_flow", "network_flows"),
            ("user_behavior_process_created", "auth_events"),
        ],
    )
    def test_each_category_is_routed_to_its_topic(self, client, fake_kafka, example, topic):
        body = client.post(ENDPOINT, json=EXAMPLES[example]).json()

        assert body["kafka"]["topic"] == topic
        assert [record.topic for record in fake_kafka.records] == [topic]
        assert fake_kafka.records[0].header(HEADER_CATEGORY) == EXAMPLES[example]["category"]

    def test_offsets_increase_per_topic(self, client, valid_event):
        offsets = [client.post(ENDPOINT, json=valid_event).json()["kafka"]["offset"] for _ in "abc"]

        assert offsets == [0, 1, 2]

    def test_invalid_events_are_never_published(self, client, fake_kafka, valid_event):
        valid_event["category"] = "authentication"

        assert client.post(ENDPOINT, json=valid_event).status_code == 422
        assert fake_kafka.records == []

    def test_producer_is_stopped_when_the_app_shuts_down(self, fake_kafka, valid_event):
        settings = Settings(_env_file=None)
        publisher = KafkaEventPublisher(settings, producer_factory=fake_kafka.producer_factory)

        with TestClient(create_app(settings, publisher=publisher)) as client:
            client.post(ENDPOINT, json=valid_event)

        assert fake_kafka.producers[0].stopped


class TestKafkaFailures:
    def test_unreachable_kafka_returns_503_and_publishes_nothing(
        self, make_client, fake_kafka, valid_event
    ):
        fake_kafka.start_errors = [KafkaConnectionError("Unable to bootstrap")] * 3
        client = make_client(kafka_reconnect_backoff_seconds=0)
        valid_event["event_uid"] = CLIENT_UID

        response = client.post(ENDPOINT, json=valid_event)

        assert response.status_code == 503
        assert response.headers["retry-after"] == "5"
        body = response.json()
        assert body["status"] == "error"
        assert body["error"]["code"] == "kafka_unavailable"
        assert body["error"]["retryable"] is True
        assert body["error"]["event_uid"] == CLIENT_UID
        assert "Cannot connect to Kafka at localhost:9092" in body["error"]["message"]
        assert "The event was not written" in body["error"]["message"]
        assert fake_kafka.records == []

    def test_gateway_stays_up_and_reports_not_ready_while_kafka_is_down(
        self, make_client, fake_kafka
    ):
        fake_kafka.start_errors = [KafkaConnectionError("Unable to bootstrap")] * 3
        client = make_client(kafka_reconnect_backoff_seconds=0)

        assert client.get("/health").status_code == 200
        ready = client.get("/health/ready")
        assert ready.status_code == 503
        assert ready.json()["ready"] is False
        kafka = ready.json()["components"]["kafka"]
        assert kafka["status"] == "error"
        assert kafka["detail"].startswith("Cannot connect to Kafka at localhost:9092")
        assert "event" not in kafka["detail"]

    def test_publishing_resumes_when_kafka_comes_back(self, make_client, fake_kafka, valid_event):
        fake_kafka.start_errors = [KafkaConnectionError("Unable to bootstrap")]
        client = make_client(kafka_reconnect_backoff_seconds=0)  # startup attempt fails

        response = client.post(ENDPOINT, json=valid_event)

        assert response.status_code == 200
        assert response.json()["status"] == "published"

    def test_no_reconnect_storm_inside_the_backoff(self, make_client, fake_kafka, valid_event):
        fake_kafka.start_errors = [KafkaConnectionError("Unable to bootstrap")]
        client = make_client(kafka_reconnect_backoff_seconds=60)

        response = client.post(ENDPOINT, json=valid_event)

        assert response.status_code == 503
        assert "next connection attempt" in response.json()["error"]["message"]
        assert len(fake_kafka.producers) == 1

    def test_missing_acknowledgement_returns_504(self, make_client, fake_kafka, valid_event):
        fake_kafka.send_delay = 5
        client = make_client(kafka_publish_timeout_seconds=0.1)
        valid_event["event_uid"] = CLIENT_UID

        response = client.post(ENDPOINT, json=valid_event)

        assert response.status_code == 504
        error = response.json()["error"]
        assert error["code"] == "kafka_timeout"
        assert error["retryable"] is True
        assert error["event_uid"] == CLIENT_UID
        assert "may or may not have been written" in error["message"]

    @pytest.mark.parametrize(
        ("send_error", "status_code", "code", "retryable"),
        [
            (KafkaTimeoutError(), 504, "kafka_timeout", True),
            (KafkaConnectionError("reset"), 503, "kafka_unavailable", True),
            (UnknownTopicOrPartitionError(), 503, "kafka_topic_missing", True),
            (MessageSizeTooLargeError(), 502, "kafka_publish_failed", False),
        ],
    )
    def test_send_failures_map_to_meaningful_errors(
        self, client, fake_kafka, valid_event, send_error, status_code, code, retryable
    ):
        fake_kafka.send_error = send_error

        response = client.post(ENDPOINT, json=valid_event)

        assert response.status_code == status_code
        error = response.json()["error"]
        assert error["code"] == code
        assert error["retryable"] is retryable
        assert ("retry-after" in response.headers) is retryable
        assert fake_kafka.records == []

    def test_readiness_lists_missing_topics(self, client, fake_kafka):
        fake_kafka.existing_topics = {"system_logs", "auth_events"}

        response = client.get("/health/ready")

        assert response.status_code == 503
        assert "network_flows" in response.json()["components"]["kafka"]["detail"]


class TestValidationOnlyMode:
    def test_disabled_kafka_validates_without_publishing(self, valid_event):
        settings = Settings(_env_file=None, kafka_enabled=False)

        with TestClient(create_app(settings)) as client:
            body = client.post(ENDPOINT, json=valid_event).json()

        assert body["status"] == "validated_only"
        assert body["published"] is False
        assert body["kafka"] is None
        assert "NOT published to Kafka" in body["message"]
