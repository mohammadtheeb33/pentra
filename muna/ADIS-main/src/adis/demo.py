"""Reproducible Phase 1 demonstration with SAFE TEST FIXTURES (synthetic lab data).

The fixture events go through the real collector code (parsers, mappings, flow aggregation),
the running FastAPI gateway and Kafka; each record is then read back from Kafka by topic,
partition and offset:

    Windows System/Application fixtures -> event log mapping -> FastAPI -> Kafka system_logs
    Windows Security fixtures -> authentication mapping + activity -> FastAPI -> Kafka auth_events
    PCAP fixture -> packet parser -> flow aggregator -> FastAPI -> Kafka network_flows

No real event log, Security log or network interface is read. Fixture events carry the made-up
host name WIN-LAB-01 or the sensor name adis-demo-sensor, so they are easy to tell apart from
real data. Running the demo again sends the same events again with the same event_uids.

    .\\.venv\\Scripts\\python.exe -m adis.demo --gateway-url http://127.0.0.1:8010/api/security-event
"""

import argparse
import asyncio
import sys
import time
from collections import defaultdict
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from adis.collectors.gateway_client import Delivery, DeliveryResult, GatewayClient
from adis.collectors.pcap.config import PcapConfig
from adis.collectors.pcap.processor import PcapProcessor
from adis.collectors.windows_auth.config import AuthCollectorConfig
from adis.collectors.windows_auth.mapping import AuthEventMapper
from adis.collectors.windows_eventlog.config import CollectorConfig
from adis.collectors.windows_eventlog.mapping import SystemLogMapper
from adis.collectors.windows_eventlog.parser import parse_event_xml
from adis.kafka.records import HEADER_EVENT_UID

REPO_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_FIXTURES = REPO_ROOT / "tests"
FIXTURE_COMPUTER = "WIN-LAB-01"
DEMO_SENSOR = "adis-demo-sensor"

Sender = Callable[[dict[str, Any]], DeliveryResult]


@dataclass
class DemoRecord:
    stage: str
    event_type: str
    category: str
    event_uid: str
    result: DeliveryResult
    verified: bool = False

    @property
    def kafka(self) -> dict[str, Any]:
        return self.result.kafka or {}


def send_fixture_events(send: Sender, fixtures: Path = DEFAULT_FIXTURES) -> list[DemoRecord]:
    """Send every fixture through its collector's mapping; return what happened to each."""
    records: list[DemoRecord] = []

    def deliver(stage: str) -> Sender:
        def send_and_record(payload: dict[str, Any]) -> DeliveryResult:
            # Labelled so that storage (PostgreSQL) keeps it apart from real telemetry.
            payload = {**payload, "metadata": {**payload["metadata"], "synthetic_test_data": True}}
            result = send(payload)
            records.append(
                DemoRecord(
                    stage,
                    payload["event_type"],
                    payload["category"],
                    payload["event_uid"],
                    result,
                )
            )
            return result

        return send_and_record

    xml_dir = fixtures / "windows_eventlog" / "fixtures"
    events = [
        parse_event_xml(path.read_text(encoding="utf-8")) for path in sorted(xml_dir.glob("*.xml"))
    ]
    events.sort(key=lambda event: (event.channel, event.record_id))

    system = SystemLogMapper(CollectorConfig())
    send_system = deliver("Windows System/Application")
    for event in events:
        if event.channel in system.channels and system.select(event.channel, event):
            for payload in system.to_payloads(event, None):
                send_system(payload)

    auth = AuthEventMapper(AuthCollectorConfig(), local_computer=FIXTURE_COMPUTER)
    send_auth = deliver("Windows authentication")
    for event in events:
        if event.channel == "Security" and auth.select("Security", event):
            for payload in auth.to_payloads(event, None):
                send_auth(payload)

    processor = PcapProcessor(
        PcapConfig(give_up_after_seconds=10), deliver("PCAP network flows"), sensor=DEMO_SENSOR
    )
    processor.process(fixtures / "pcap_flows" / "fixtures" / "lab_sample.pcapng")
    return records


async def read_back(
    records: Sequence[DemoRecord],
    bootstrap_servers: str,
    *,
    timeout: float = 20,
    consumer_factory: Callable[..., Any] | None = None,
) -> None:
    """Mark each record verified if Kafka returns its event_uid at the reported offset."""
    from aiokafka import AIOKafkaConsumer
    from aiokafka.structs import TopicPartition

    wanted: dict[tuple[str, int, int], DemoRecord] = {}
    for record in records:
        if record.result.outcome is Delivery.DELIVERED and record.kafka:
            k = record.kafka
            wanted[(str(k["topic"]), int(k["partition"]), int(k["offset"]))] = record
    if not wanted:
        return
    first_offsets: dict[tuple[str, int], int] = defaultdict(lambda: 1 << 62)
    for topic, partition, offset in wanted:
        first_offsets[(topic, partition)] = min(first_offsets[(topic, partition)], offset)

    factory = consumer_factory or AIOKafkaConsumer
    consumer = factory(bootstrap_servers=bootstrap_servers, group_id=None, enable_auto_commit=False)
    await consumer.start()
    try:
        partitions = [TopicPartition(topic, partition) for topic, partition in first_offsets]
        consumer.assign(partitions)
        for tp in partitions:
            consumer.seek(tp, first_offsets[(tp.topic, tp.partition)])
        deadline = time.monotonic() + timeout
        remaining = set(wanted)
        while remaining and time.monotonic() < deadline:
            batches = await consumer.getmany(timeout_ms=500)
            for tp, batch in batches.items():
                for message in batch:
                    key = (tp.topic, tp.partition, message.offset)
                    if key in remaining:
                        remaining.discard(key)
                        uid = dict(message.headers or ()).get(HEADER_EVENT_UID, b"").decode()
                        wanted[key].verified = uid == wanted[key].event_uid
    finally:
        await consumer.stop()


def report(records: Sequence[DemoRecord]) -> list[str]:
    lines = [
        "SAFE TEST FIXTURES (synthetic lab data: no real logs, accounts or traffic are read)",
        f"{'stage':<28}{'event_type':<28}{'category':<15}{'topic':<15}{'part/offset':>11}"
        "  in Kafka",
    ]
    for r in records:
        topic = r.kafka.get("topic", "-")
        offset = f"{r.kafka['partition']}/{r.kafka['offset']}" if r.kafka else "-"
        state = "yes" if r.verified else f"NO ({r.result.outcome.value}: {r.result.detail})"
        lines.append(
            f"{r.stage:<28}{r.event_type:<28}{r.category:<15}{topic:<15}{offset:>11}  {state}"
        )
    lines.append("")
    totals: dict[str, list[int]] = defaultdict(lambda: [0, 0])
    for r in records:
        topic = str(r.kafka.get("topic", "(not delivered)"))
        totals[topic][0] += 1
        totals[topic][1] += int(r.verified)
    for topic, (sent, verified) in sorted(totals.items()):
        lines.append(f"  {topic:<15} sent {sent:>3}, read back from Kafka {verified:>3}")
    return lines


def main(argv: Sequence[str] | None = None) -> int:
    from adis.collectors.cli import gateway_url_override
    from adis.common.config import Settings
    from adis.common.log import configure_logging
    from adis.diagnostics import check_gateway, default_gateway_url

    parser = argparse.ArgumentParser(
        prog="adis-demo", description="Phase 1 end-to-end demonstration with safe test fixtures."
    )
    parser.add_argument("--gateway-url", help="Gateway URL (or set ADIS_GATEWAY_URL).")
    parser.add_argument("--bootstrap-servers", help="Kafka address for reading back.")
    parser.add_argument("--fixtures", type=Path, default=DEFAULT_FIXTURES, help="tests folder.")
    args = parser.parse_args(argv)
    configure_logging("warning")
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(errors="backslashreplace")

    gateway_url = gateway_url_override(args.gateway_url) or default_gateway_url()
    bootstrap = args.bootstrap_servers or Settings().kafka_bootstrap_servers
    readiness = check_gateway(gateway_url)
    for check in readiness:
        print(check)
    if any(check.status != "OK" for check in readiness):
        print("The gateway must be running with Kafka connected; see adis-doctor.")
        return 2

    client = GatewayClient(gateway_url, timeout_seconds=15)
    records = send_fixture_events(client.send, args.fixtures)
    asyncio.run(read_back(records, bootstrap))
    print()
    for line in report(records):
        print(line)
    verified = sum(r.verified for r in records)
    print(f"\nRESULT: {verified} of {len(records)} events acknowledged by Kafka and read back.")
    return 0 if records and verified == len(records) else 1


if __name__ == "__main__":
    sys.exit(main())
