"""Fixture-based end-to-end test: Security fixtures -> authentication collector -> the real
FastAPI app (in-process) -> Kafka producer -> in-memory Kafka.

No real Security log and no real broker are involved; this checks that every component fits
together. Live verification is described in the README.
"""

import json

from adis.collectors.checkpoint import CheckpointStore
from adis.collectors.windows_auth.config import AuthCollectorConfig
from adis.collectors.windows_auth.mapping import AuthEventMapper
from adis.collectors.windows_eventlog.collector import WindowsEventLogCollector
from adis.kafka.publisher import KafkaEventPublisher

from .conftest import LOCAL_COMPUTER, fixture_xml
from .test_winauth_collector import EXPECTED_EVENT_TYPES, FIXTURES_IN_LOG_ORDER


def build_collector(send, event_log, clock, tmp_path):
    config = AuthCollectorConfig(state_file=tmp_path / "auth_state.json")
    return WindowsEventLogCollector(
        config,
        event_log,
        send,
        CheckpointStore(config.state_file),
        mapper=AuthEventMapper(config, local_computer=LOCAL_COMPUTER),
        clock=clock,
    )


def test_security_fixtures_reach_kafka_auth_events(
    gateway_send, fake_kafka, event_log, clock, tmp_path
):
    collector = build_collector(gateway_send(), event_log, clock, tmp_path)
    collector.poll_once()
    for name in FIXTURES_IN_LOG_ORDER:
        event_log.add_raw("Security", fixture_xml(name))

    stats = collector.poll_once()

    assert stats.delivered == len(EXPECTED_EVENT_TYPES)
    assert {record.topic for record in fake_kafka.records} == {"auth_events"}
    stored = [record.json() for record in fake_kafka.records]
    assert [event["event_type"] for event in stored] == EXPECTED_EVENT_TYPES
    assert [record.header("adis-category") for record in fake_kafka.records].count(
        "user_behavior"
    ) == 2
    assert "FIXTURE-MISTYPED-PASSWORD" not in json.dumps(stored)
    assert all(event["hostname"] == "win-lab-01" for event in stored)


def test_kafka_outage_keeps_the_events_for_later(
    gateway_send, fake_kafka, event_log, clock, tmp_path
):
    from aiokafka.errors import KafkaConnectionError

    fake_kafka.start_errors = [KafkaConnectionError("Unable to bootstrap")] * 2
    send = gateway_send(kafka_reconnect_backoff_seconds=0)
    collector = build_collector(send, event_log, clock, tmp_path)
    collector.poll_once()
    event_log.add_raw("Security", fixture_xml("security_4625_wrong_password"))

    stats = collector.poll_once()

    assert stats.waiting_for_gateway
    assert fake_kafka.records == []
    assert collector.checkpoints["Security"] == 0
    clock.now += 10
    collector.poll_once()
    assert [record.json()["event_type"] for record in fake_kafka.records] == ["logon_failure"]


def test_the_publisher_used_is_the_real_kafka_publisher(make_client):
    assert isinstance(make_client().app.state.publisher, KafkaEventPublisher)
