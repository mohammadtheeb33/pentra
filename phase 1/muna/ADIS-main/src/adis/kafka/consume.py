"""Verification consumer: print events from the ADIS Kafka topics without analysing them.

It joins no consumer group and commits no offsets, so running it never changes what any
other consumer will read.

    adis-consume --from-beginning
    adis-consume --topic auth_events --from-beginning --event-uid <uuid> --idle-timeout 10
"""

import argparse
import asyncio
import json
import sys
import time
from collections import Counter, defaultdict
from collections.abc import Callable, Sequence
from datetime import UTC, datetime
from typing import Any
from uuid import UUID

from aiokafka import AIOKafkaConsumer
from aiokafka.errors import KafkaError

from adis.common.config import get_settings
from adis.kafka.publisher import describe_error
from adis.kafka.records import HEADER_EVENT_UID
from adis.kafka.topics import TOPICS

EXIT_OK = 0
EXIT_NOT_FOUND = 1
EXIT_KAFKA_ERROR = 2


def _event_uid_arg(value: str) -> str:
    try:
        return str(UUID(value))
    except ValueError:
        raise argparse.ArgumentTypeError(f"not a UUID: {value!r}") from None


def _positive_int(value: str) -> int:
    number = int(value)
    if number < 1:
        raise argparse.ArgumentTypeError("must be at least 1")
    return number


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="adis-consume",
        description=(
            "Print events from the ADIS Kafka topics, for verification only. Nothing is "
            "analysed and no offsets are committed."
        ),
    )
    parser.add_argument(
        "--bootstrap-servers",
        help="Kafka address (default: ADIS_KAFKA_BOOTSTRAP_SERVERS, else localhost:9092).",
    )
    parser.add_argument(
        "--topic",
        action="append",
        choices=TOPICS,
        help="Topic to read; repeat for several. Default: all ADIS topics.",
    )
    parser.add_argument(
        "--from-beginning",
        action="store_true",
        help="Start at the oldest stored event instead of only new ones.",
    )
    parser.add_argument(
        "--event-uid",
        type=_event_uid_arg,
        help="Print only the event with this event_uid, then stop (exit code 1 if not found).",
    )
    parser.add_argument(
        "--max-messages", type=_positive_int, help="Stop after printing this many events."
    )
    parser.add_argument(
        "--idle-timeout",
        type=float,
        help="Stop after this many seconds without new events. Default: run until Ctrl+C.",
    )
    parser.add_argument(
        "--connect-timeout",
        type=float,
        default=10.0,
        help="Seconds to wait for Kafka when starting (default: 10).",
    )
    parser.add_argument(
        "--summary",
        action="store_true",
        help="Instead of printing events, count them per topic: records, distinct event_uids, "
        "duplicates, sources and categories. Reads from the beginning; stops after 5 s idle.",
    )
    return parser


class TopicSummary:
    """Counts per topic, for --summary. Only identifiers and labels are read, not contents."""

    def __init__(self) -> None:
        self.records: Counter[str] = Counter()
        self.uids: dict[str, Counter[str]] = defaultdict(Counter)
        self.labels: dict[str, Counter[str]] = defaultdict(Counter)

    def add(self, record: Any) -> None:
        topic = record.topic
        self.records[topic] += 1
        uid = _record_event_uid(record) or f"(no event_uid, offset {record.offset})"
        self.uids[topic][uid] += 1
        try:
            event = json.loads(record.value)
        except (TypeError, ValueError):
            self.labels[topic]["unreadable value"] += 1
            return
        if isinstance(event, dict):
            self.labels[topic][f"{event.get('category')}/{event.get('source')}"] += 1

    def lines(self, topics: Sequence[str]) -> list[str]:
        lines = [f"{'topic':<15}{'records':>9}{'distinct event_uid':>20}{'duplicates':>12}"]
        for topic in topics:
            counts = self.uids.get(topic, Counter())
            duplicates = sum(count - 1 for count in counts.values() if count > 1)
            lines.append(f"{topic:<15}{self.records[topic]:>9}{len(counts):>20}{duplicates:>12}")
        for topic in topics:
            if self.labels.get(topic):
                parts = ", ".join(f"{k}={v}" for k, v in sorted(self.labels[topic].items()))
                lines.append(f"  {topic} by category/source: {parts}")
        return lines


def format_record(record: Any) -> str:
    if record.timestamp is not None and record.timestamp >= 0:
        when = datetime.fromtimestamp(record.timestamp / 1000, tz=UTC).isoformat()
    else:
        when = "unknown"
    key = record.key.decode("utf-8", "replace") if record.key is not None else "-"
    headers = ", ".join(
        f"{name}={value.decode('utf-8', 'replace')}" for name, value in record.headers or ()
    )
    try:
        body = json.dumps(json.loads(record.value), indent=2, ensure_ascii=False)
    except (TypeError, ValueError):
        body = repr(record.value)
    return (
        f"--- topic={record.topic} partition={record.partition} offset={record.offset} "
        f"key={key} time={when}\n    headers: {headers or '-'}\n{body}"
    )


def _record_event_uid(record: Any) -> str | None:
    for name, value in record.headers or ():
        if name == HEADER_EVENT_UID:
            return value.decode("utf-8", "replace")
    return None


async def consume(
    args: argparse.Namespace,
    *,
    consumer_factory: Callable[..., Any] = AIOKafkaConsumer,
    out: Callable[[str], None] = print,
) -> int:
    servers = args.bootstrap_servers or get_settings().kafka_bootstrap_servers
    topics = args.topic or list(TOPICS)
    summary = TopicSummary() if args.summary else None
    if summary is not None:
        args.from_beginning = True
        if args.idle_timeout is None:
            args.idle_timeout = 5.0
    consumer = consumer_factory(
        *topics,
        bootstrap_servers=servers,
        group_id=None,
        enable_auto_commit=False,
        auto_offset_reset="earliest" if args.from_beginning else "latest",
        client_id="adis-verify-consumer",
    )
    try:
        await asyncio.wait_for(consumer.start(), timeout=args.connect_timeout)
    except (KafkaError, OSError, TimeoutError) as exc:
        out(f"Cannot connect to Kafka at {servers}: {describe_error(exc)}")
        try:
            await consumer.stop()
        except Exception:
            pass
        return EXIT_KAFKA_ERROR

    where = "from the beginning" if args.from_beginning else "new events only"
    if args.idle_timeout is None:
        stop = "Press Ctrl+C to stop."
    else:
        stop = f"Stops after {args.idle_timeout:g}s without new events."
    out(f"Reading {', '.join(topics)} from {servers} ({where}). {stop}")
    shown = 0
    last_activity = time.monotonic()
    try:
        while True:
            batches = await consumer.getmany(timeout_ms=1000, max_records=100)
            records = [record for batch in batches.values() for record in batch]
            if not records:
                idle = time.monotonic() - last_activity
                if args.idle_timeout is not None and idle >= args.idle_timeout:
                    break
                continue
            last_activity = time.monotonic()
            for record in records:
                if summary is not None:
                    summary.add(record)
                    continue
                if args.event_uid and _record_event_uid(record) != args.event_uid:
                    continue
                out(format_record(record))
                shown += 1
                if args.event_uid or (args.max_messages and shown >= args.max_messages):
                    return EXIT_OK
    finally:
        await consumer.stop()

    if summary is not None:
        for line in summary.lines(topics):
            out(line)
        return EXIT_OK
    if args.event_uid:
        out(f"No event with event_uid {args.event_uid} found in {', '.join(topics)}.")
        return EXIT_NOT_FOUND
    out(f"Stopped after {args.idle_timeout:g}s without new events ({shown} shown).")
    return EXIT_OK


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(errors="backslashreplace")
    try:
        return asyncio.run(consume(args))
    except KeyboardInterrupt:
        return EXIT_OK


if __name__ == "__main__":
    sys.exit(main())
