"""Tests for the verification consumer (adis-consume), using a fake Kafka consumer."""

import asyncio
import json
from typing import Any

import pytest
from aiokafka.errors import KafkaConnectionError
from aiokafka.structs import ConsumerRecord, TopicPartition

from adis.kafka.consume import (
    EXIT_KAFKA_ERROR,
    EXIT_NOT_FOUND,
    EXIT_OK,
    build_parser,
    consume,
    format_record,
)
from adis.kafka.records import HEADER_EVENT_UID

UID_A = "6f1c2a52-9a8e-4c1b-8a4e-2f0d8b7e5c31"
UID_B = "0b7f3c6e-2d4a-4f8e-9c1b-5a6d7e8f9a0b"


def record(uid: str = UID_A, offset: int = 0, value: bytes | None = None) -> ConsumerRecord:
    payload = value if value is not None else json.dumps({"event_uid": uid}).encode()
    return ConsumerRecord(
        topic="auth_events",
        partition=1,
        offset=offset,
        timestamp=1_760_050_000_000,
        timestamp_type=0,
        key=b"win-lab-01",
        value=payload,
        checksum=None,
        serialized_key_size=10,
        serialized_value_size=len(payload),
        headers=((HEADER_EVENT_UID, uid.encode()),),
    )


class FakeConsumer:
    """Factory and consumer in one: records the configuration it was created with."""

    def __init__(self, records: list[ConsumerRecord], start_error: Exception | None = None):
        self.pending = list(records)
        self.start_error = start_error
        self.topics: tuple[str, ...] = ()
        self.config: dict[str, Any] = {}
        self.stopped = False

    def __call__(self, *topics: str, **config: Any) -> "FakeConsumer":
        self.topics, self.config = topics, config
        return self

    async def start(self) -> None:
        if self.start_error is not None:
            raise self.start_error

    async def stop(self) -> None:
        self.stopped = True

    async def getmany(self, timeout_ms: int = 0, max_records: int | None = None):
        if self.pending:
            batch, self.pending = self.pending, []
            return {TopicPartition("auth_events", 1): batch}
        await asyncio.sleep(0.01)
        return {}


def run(fake: FakeConsumer, *argv: str) -> tuple[int, list[str]]:
    args = build_parser().parse_args(["--bootstrap-servers", "kafka.test:9092", *argv])
    lines: list[str] = []
    code = asyncio.run(consume(args, consumer_factory=fake, out=lines.append))
    return code, lines


def test_record_is_printed_with_its_position_headers_and_json():
    text = format_record(record())

    assert "topic=auth_events partition=1 offset=0 key=win-lab-01" in text
    assert f"headers: {HEADER_EVENT_UID}={UID_A}" in text
    assert f'"event_uid": "{UID_A}"' in text


def test_non_json_value_is_printed_raw():
    assert "b'not json'" in format_record(record(value=b"not json"))


def test_reads_all_topics_without_a_group_or_commits():
    fake = FakeConsumer([record()])

    run(fake, "--max-messages", "1")

    assert fake.topics == ("system_logs", "auth_events", "network_flows")
    assert fake.config["group_id"] is None
    assert fake.config["enable_auto_commit"] is False
    assert fake.config["auto_offset_reset"] == "latest"
    assert fake.stopped


def test_from_beginning_starts_at_the_oldest_event():
    fake = FakeConsumer([record()])

    run(fake, "--from-beginning", "--topic", "auth_events", "--max-messages", "1")

    assert fake.topics == ("auth_events",)
    assert fake.config["auto_offset_reset"] == "earliest"


def test_event_uid_prints_only_the_matching_event():
    code, lines = run(
        FakeConsumer([record(UID_B, 0), record(UID_A, 1)]), "--event-uid", UID_A.upper()
    )

    assert code == EXIT_OK
    printed = [line for line in lines if line.startswith("---")]
    assert len(printed) == 1
    assert "offset=1" in printed[0]


def test_missing_event_uid_exits_with_not_found():
    code, lines = run(FakeConsumer([record(UID_B)]), "--event-uid", UID_A, "--idle-timeout", "0.05")

    assert code == EXIT_NOT_FOUND
    assert f"No event with event_uid {UID_A}" in lines[-1]


def test_idle_timeout_stops_the_consumer():
    code, lines = run(FakeConsumer([record()]), "--idle-timeout", "0.05")

    assert code == EXIT_OK
    assert "(1 shown)" in lines[-1]


def test_unreachable_kafka_exits_with_an_error():
    code, lines = run(FakeConsumer([], start_error=KafkaConnectionError("Unable to bootstrap")))

    assert code == EXIT_KAFKA_ERROR
    assert lines == [
        "Cannot connect to Kafka at kafka.test:9092: KafkaConnectionError: Unable to bootstrap"
    ]


@pytest.mark.parametrize("argv", [["--event-uid", "4625"], ["--topic", "user_behavior"]])
def test_invalid_arguments_are_rejected(argv):
    with pytest.raises(SystemExit):
        build_parser().parse_args(argv)
