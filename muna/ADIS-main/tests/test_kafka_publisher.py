"""Unit tests for KafkaEventPublisher, using the in-memory FakeKafka instead of a broker."""

import asyncio
import json
import logging
from typing import Any

import pytest
from aiokafka.errors import (
    KafkaConnectionError,
    KafkaTimeoutError,
    MessageSizeTooLargeError,
    UnknownTopicOrPartitionError,
)

from adis.common.config import Settings
from adis.common.normalize import normalize_event
from adis.common.schema import NormalizedSecurityEvent, SecurityEvent
from adis.gateway.examples import load_examples
from adis.kafka.publisher import KafkaEventPublisher, PublishError, PublishFailure
from adis.kafka.records import HEADER_CATEGORY, HEADER_EVENT_UID, HEADER_SCHEMA, SCHEMA_NAME


class FakeClock:
    def __init__(self, now: float = 1000.0) -> None:
        self.now = now

    def __call__(self) -> float:
        return self.now


def make_publisher(fake_kafka, clock: FakeClock | None = None, **overrides: Any):
    return KafkaEventPublisher(
        Settings(_env_file=None, **overrides),
        producer_factory=fake_kafka.producer_factory,
        clock=clock or FakeClock(),
    )


def event(example: str = "auth_events_failed_logon") -> NormalizedSecurityEvent:
    data = load_examples("valid")[example]
    return normalize_event(SecurityEvent.model_validate(data), Settings(_env_file=None))


def test_producer_waits_for_all_replicas_and_is_idempotent(fake_kafka):
    publisher = make_publisher(fake_kafka, kafka_bootstrap_servers="broker.test:9092")

    config = publisher.producer_config()

    assert config["acks"] == "all"
    assert config["enable_idempotence"] is True
    assert config["bootstrap_servers"] == "broker.test:9092"
    assert config["client_id"] == "adis-gateway"
    assert config["request_timeout_ms"] == 10_000


def test_publish_returns_the_broker_receipt(fake_kafka):
    publisher = make_publisher(fake_kafka)
    sent = event()

    receipt = asyncio.run(publisher.publish(sent))

    assert (receipt.topic, receipt.partition, receipt.offset) == ("auth_events", 0, 0)
    assert receipt.timestamp is not None
    assert receipt.timestamp.timestamp() * 1000 == fake_kafka.broker_timestamp_ms


def test_record_carries_the_normalized_event_key_and_headers(fake_kafka):
    sent = event()

    asyncio.run(make_publisher(fake_kafka).publish(sent))

    record = fake_kafka.records[0]
    assert record.json() == json.loads(sent.model_dump_json())
    assert record.key == b"win-lab-01.lab.local"
    assert record.header(HEADER_EVENT_UID) == str(sent.event_uid)
    assert record.header(HEADER_CATEGORY) == "auth_events"
    assert record.header(HEADER_SCHEMA) == SCHEMA_NAME
    assert record.header("content-type") == "application/json"


def test_user_behavior_goes_to_auth_events_but_keeps_its_category(fake_kafka):
    sent = event("user_behavior_process_created")

    receipt = asyncio.run(make_publisher(fake_kafka).publish(sent))

    assert receipt.topic == "auth_events"
    assert fake_kafka.records[0].json()["category"] == "user_behavior"
    assert fake_kafka.records[0].header(HEADER_CATEGORY) == "user_behavior"


def test_start_logs_but_does_not_raise_when_kafka_is_down(fake_kafka, caplog):
    fake_kafka.start_errors = [KafkaConnectionError("Unable to bootstrap from localhost:9092")]

    with caplog.at_level(logging.WARNING, logger="adis.kafka.publisher"):
        asyncio.run(make_publisher(fake_kafka).start())

    assert "Cannot connect to Kafka" in caplog.text
    assert fake_kafka.producers[0].stopped


@pytest.mark.parametrize(
    "error", [KafkaConnectionError("refused"), ConnectionRefusedError("refused"), OSError("x")]
)
def test_connection_failure_raises_unavailable(fake_kafka, error):
    fake_kafka.start_errors = [error]
    sent = event()

    with pytest.raises(PublishError) as raised:
        asyncio.run(make_publisher(fake_kafka).publish(sent))

    assert raised.value.failure is PublishFailure.UNAVAILABLE
    assert raised.value.event_uid == sent.event_uid
    assert raised.value.outcome_unknown is False
    assert fake_kafka.records == []


def test_connection_attempt_that_hangs_is_bounded(fake_kafka):
    fake_kafka.start_delay = 5

    with pytest.raises(PublishError) as raised:
        asyncio.run(make_publisher(fake_kafka, kafka_connect_timeout_seconds=0.1).publish(event()))

    assert raised.value.failure is PublishFailure.UNAVAILABLE


def test_reconnects_after_the_backoff(fake_kafka):
    clock = FakeClock()
    publisher = make_publisher(fake_kafka, clock, kafka_reconnect_backoff_seconds=2)
    fake_kafka.start_errors = [KafkaConnectionError("down")]

    async def scenario() -> None:
        await publisher.start()  # fails, next attempt allowed at t+2s
        clock.now += 1
        with pytest.raises(PublishError, match="next connection attempt is in 1.0s"):
            await publisher.publish(event())
        assert len(fake_kafka.producers) == 1  # no new connection attempt inside the backoff
        clock.now += 1.5
        receipt = await publisher.publish(event())
        assert receipt.topic == "auth_events"

    asyncio.run(scenario())
    assert len(fake_kafka.producers) == 2


@pytest.mark.parametrize(
    ("error", "failure", "outcome_unknown"),
    [
        (KafkaTimeoutError(), PublishFailure.TIMEOUT, True),
        (KafkaConnectionError("connection reset"), PublishFailure.UNAVAILABLE, True),
        (UnknownTopicOrPartitionError(), PublishFailure.TOPIC_MISSING, False),
        (MessageSizeTooLargeError(), PublishFailure.REJECTED, False),
    ],
)
def test_send_errors_are_classified(fake_kafka, error, failure, outcome_unknown):
    fake_kafka.send_error = error
    sent = event()

    with pytest.raises(PublishError) as raised:
        asyncio.run(make_publisher(fake_kafka).publish(sent))

    assert raised.value.failure is failure
    assert raised.value.outcome_unknown is outcome_unknown
    assert raised.value.event_uid == sent.event_uid


def test_missing_acknowledgement_times_out_as_outcome_unknown(fake_kafka):
    fake_kafka.send_delay = 5

    with pytest.raises(PublishError) as raised:
        asyncio.run(make_publisher(fake_kafka, kafka_publish_timeout_seconds=0.1).publish(event()))

    assert raised.value.failure is PublishFailure.TIMEOUT
    assert raised.value.outcome_unknown is True
    assert "may or may not have been written" in raised.value.message


def test_close_stops_the_producer_and_is_safe_to_repeat(fake_kafka):
    publisher = make_publisher(fake_kafka)

    async def scenario() -> None:
        await publisher.start()
        await publisher.close()
        await publisher.close()

    asyncio.run(scenario())
    assert fake_kafka.producers[0].stopped


def test_close_without_a_connection_does_nothing(fake_kafka):
    asyncio.run(make_publisher(fake_kafka).close())

    assert fake_kafka.producers == []


def test_check_reports_ok_when_all_topics_exist(fake_kafka):
    health = asyncio.run(make_publisher(fake_kafka).check())

    assert health.ok is True
    assert "system_logs, auth_events, network_flows" in health.detail


def test_check_lists_missing_topics(fake_kafka):
    fake_kafka.existing_topics = {"system_logs"}

    health = asyncio.run(make_publisher(fake_kafka).check())

    assert health.ok is False
    assert "auth_events, network_flows" in health.detail


def test_check_reports_unreachable_broker(fake_kafka):
    fake_kafka.start_errors = [KafkaConnectionError("down")]

    health = asyncio.run(make_publisher(fake_kafka).check())

    assert health.ok is False
    assert "Cannot connect to Kafka" in health.detail


def test_check_reports_failed_metadata_request(fake_kafka):
    fake_kafka.metadata_error = KafkaConnectionError("broker went away")

    health = asyncio.run(make_publisher(fake_kafka).check())

    assert health.ok is False
    assert "did not answer a metadata request" in health.detail
