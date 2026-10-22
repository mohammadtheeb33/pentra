"""adis-doctor, the consumer --summary mode and the ADIS_GATEWAY_URL override."""

import asyncio
import json
from argparse import Namespace
from pathlib import Path

from aiokafka.structs import ConsumerRecord, TopicPartition

from adis import diagnostics
from adis.collectors.cli import GATEWAY_URL_ENV, apply_overrides, gateway_url_override
from adis.collectors.windows_eventlog.config import CollectorConfig
from adis.kafka.consume import build_parser, consume
from adis.kafka.records import HEADER_EVENT_UID

ROOT = Path(__file__).resolve().parents[1]
UNREACHABLE = "http://127.0.0.1:1/api/security-event"


def test_required_packages_are_installed():
    assert {check.status for check in diagnostics.check_packages()} == {"OK"}


def test_shipped_configuration_files_are_valid():
    checks = diagnostics.check_configs(ROOT)

    assert len(checks) == 5
    assert {check.status for check in checks} == {"OK"}


def test_unreachable_gateway_is_a_warning_with_a_hint():
    (check,) = diagnostics.check_gateway(UNREACHABLE)

    assert check.status == "WARN"
    assert "not reachable" in check.detail
    assert "adis.gateway" in check.detail


def test_doctor_reports_warnings_without_failing(capsys):
    code = diagnostics.main(["--gateway-url", UNREACHABLE, "--bootstrap-servers", "127.0.0.1:1"])

    output = capsys.readouterr().out
    assert code == 0
    assert "[ OK ] Python" in output
    assert "[WARN] Kafka" in output
    assert "kafka-native.ps1 start" in output
    assert "failures." in output


def test_gateway_url_comes_from_the_flag_then_the_environment(monkeypatch):
    assert gateway_url_override(None) is None
    monkeypatch.setenv(GATEWAY_URL_ENV, "http://127.0.0.1:8010/api/security-event")

    assert gateway_url_override(None) == "http://127.0.0.1:8010/api/security-event"
    assert gateway_url_override("http://127.0.0.1:9000/x") == "http://127.0.0.1:9000/x"
    args = Namespace(gateway_url=None, state_file=None, backfill_minutes=None,
                     poll_interval=None, allow_validated_only=False)
    config = apply_overrides(CollectorConfig(), args)
    assert config.gateway_url == "http://127.0.0.1:8010/api/security-event"


def record(topic: str, offset: int, uid: str, category: str, source: str) -> ConsumerRecord:
    value = json.dumps({"category": category, "source": source}).encode()
    return ConsumerRecord(
        topic=topic, partition=0, offset=offset, timestamp=0, timestamp_type=0, key=None,
        value=value, checksum=None, serialized_key_size=0, serialized_value_size=len(value),
        headers=((HEADER_EVENT_UID, uid.encode()),),
    )


class OnceConsumer:
    def __init__(self, records):
        self.pending = list(records)
        self.config = {}

    def __call__(self, *topics, **config):
        self.config = config
        return self

    async def start(self):
        return None

    async def stop(self):
        return None

    async def getmany(self, timeout_ms=0, max_records=None):
        if self.pending:
            batch, self.pending = self.pending, []
            return {TopicPartition("system_logs", 0): batch}
        await asyncio.sleep(0.01)
        return {}


def test_consumer_summary_counts_records_and_duplicates():
    records = [
        record("system_logs", 0, "a", "system_logs", "windows_eventlog"),
        record("system_logs", 1, "a", "system_logs", "windows_eventlog"),
        record("system_logs", 2, "b", "system_logs", "windows_eventlog"),
        record("network_flows", 0, "c", "network_flows", "pcap"),
    ]
    consumer = OnceConsumer(records)
    args = build_parser().parse_args(["--bootstrap-servers", "kafka.test:9092", "--summary",
                                      "--idle-timeout", "0.05"])
    lines = []

    code = asyncio.run(consume(args, consumer_factory=consumer, out=lines.append))

    assert code == 0
    assert consumer.config["auto_offset_reset"] == "earliest"
    table = "\n".join(lines)
    assert "system_logs            3                   2           1" in table
    assert "network_flows          1                   1           0" in table
    assert "system_logs by category/source: system_logs/windows_eventlog=3" in table
