"""adis-db-writer: consume the ADIS Kafka topics and store the events in PostgreSQL.

    Kafka (system_logs, auth_events, network_flows)
      -> validation (NormalizedSecurityEvent) -> mapping -> deduplication -> PostgreSQL

Delivery guarantee (what is proven by the design and the tests, nothing more):

* A batch is written in ONE database transaction; Kafka offsets are committed only after that
  transaction committed. If the process stops in between, the batch is read again.
* Writes are idempotent: an event already stored (same event_uid and timestamp) is recorded as
  a duplicate and not stored again; a Kafka record already handled keeps its history row.
* Together: every event in Kafka is stored at least once and, thanks to the idempotent writes,
  appears once in the event tables. This is at-least-once delivery with deduplication, not
  end-to-end exactly-once (events that differ only in event_uid are different events).
* Invalid records are not retried forever: they are stored in processing_errors (safe details
  only) and their offset is committed. Nothing is skipped silently.
* If PostgreSQL is unreachable, the same batch is retried with backoff up to max_retries; then
  the writer stops WITHOUT committing, so the records stay in Kafka for the next start.
"""

import argparse
import asyncio
import json
import logging
import signal
import sys
import time
from collections import Counter
from collections.abc import Callable, Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from aiokafka import AIOKafkaConsumer, ConsumerRebalanceListener, TopicPartition
from aiokafka.errors import CommitFailedError, KafkaError
from aiokafka.structs import OffsetAndMetadata
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError, InterfaceError, OperationalError

from adis.common.config import Settings
from adis.common.log import configure_logging
from adis.db.engine import DatabaseNotConfigured, DbRole, create_db_engine
from adis.db.mapping import Pseudonymizer, hmac_accounts, plain_accounts
from adis.db.writer import BatchResult, BatchWriter, KafkaRecord
from adis.kafka.publisher import describe_error
from adis.kafka.topics import TOPICS

logger = logging.getLogger("adis.db.consumer")

EXIT_OK, EXIT_KAFKA, EXIT_DB_START, EXIT_DB_LOST = 0, 2, 3, 4
CONSUMER_GROUP = "adis-db-writer"


class DatabaseUnavailable(RuntimeError):
    """PostgreSQL stayed unreachable for max_retries attempts."""


def _unavailable(exc: BaseException) -> bool:
    return isinstance(exc, OperationalError | InterfaceError) or (
        isinstance(exc, DBAPIError) and exc.connection_invalidated
    )


class Metrics:
    def __init__(self) -> None:
        self.counts: Counter[str] = Counter()
        self.stored_by_table: Counter[str] = Counter()
        self.errors_by_category: Counter[str] = Counter()
        self.last_stored_event: datetime | None = None
        self.last_db_error: str | None = None
        self.started = datetime.now(UTC)

    def add(self, result: BatchResult, received: int) -> None:
        self.counts["records_received"] += received
        self.counts["batches"] += 1
        for status, count in result.statuses.items():
            self.counts[status] += count
        self.stored_by_table.update(result.stored_by_table)
        self.errors_by_category.update(result.errors_by_category)
        if result.newest_event and (
            self.last_stored_event is None or result.newest_event > self.last_stored_event
        ):
            self.last_stored_event = result.newest_event

    def line(self) -> str:
        c = self.counts
        return (
            f"received {c['records_received']}, stored {c['stored']}, duplicates "
            f"{c['duplicate']}, rejected {c['rejected']}, failed {c['failed']}, batches "
            f"{c['batches']}, database retries {c['db_retries']}, commit failures "
            f"{c['commit_failures']}"
        )

    def health_row(self, status: str) -> dict[str, Any]:
        c = self.counts
        return {
            "observed_at": datetime.now(UTC),
            "collector_name": "adis-db-writer",
            "collector_type": "database_consumer",
            "records_received": c["records_received"],
            "records_validated": c["records_received"] - c["rejected"],
            "records_published": c["stored"],
            "records_rejected": c["rejected"] + c["failed"],
            "records_dropped": 0,
            "last_successful_event_at": self.last_stored_event,
            "health_status": status,
            "error_summary": json.dumps(dict(self.errors_by_category), sort_keys=True)
            if self.errors_by_category
            else None,
            "details": {
                "duplicates": c["duplicate"],
                "batches": c["batches"],
                "database_retries": c["db_retries"],
                "commit_failures": c["commit_failures"],
                "stored_by_table": dict(self.stored_by_table),
                "running_since": self.started.isoformat(),
            },
        }


def collector_status_row(path: Path) -> dict[str, Any] | None:
    """A collector_health row from a collector's status file (e.g. adis-flow-collector)."""
    try:
        status = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    counters = status.get("counters") or {}
    if not isinstance(counters, dict):
        return None
    exporters = status.get("exporters") or []
    active = sum(1 for e in exporters if isinstance(e, dict) and e.get("state") == "active")
    goflow2 = (status.get("goflow2") or {}).get("totals", {}) if status.get("goflow2") else {}
    health = "healthy" if status.get("state") == "running" else "down"
    problems = goflow2.get("packets_dropped") or counters.get("rejected_by_gateway")
    if health == "healthy" and problems:
        health = "degraded"
    return {
        "observed_at": datetime.now(UTC),
        "collector_name": str(status.get("collector", path.stem))[:100],
        "collector_type": "flow_collector",
        "records_received": int(counters.get("lines_read", 0)),
        "records_validated": int(counters.get("records_accepted", 0)),
        "records_published": int(counters.get("published", 0)),
        "records_rejected": int(counters.get("records_invalid", 0))
        + int(counters.get("records_unauthorized", 0))
        + int(counters.get("rejected_by_gateway", 0)),
        "records_dropped": int(counters.get("dropped_by_adis", 0)),
        "last_successful_event_at": None,
        "health_status": health,
        "error_summary": None,
        "details": {
            "status_file": str(path),
            "status_updated": status.get("updated"),
            "exporters_active": active,
            "exporters_configured": len(exporters),
            "duplicates_skipped": counters.get("duplicates_skipped", 0),
            "undelivered_written": counters.get("undelivered_written", 0),
            "goflow2_packets_dropped": goflow2.get("packets_dropped", 0),
        },
    }


class StartPosition(ConsumerRebalanceListener):
    """Pin where a NEW consumer group starts, and commit it at once.

    Partitions that already have a committed offset are left alone. For the others the start is
    the end of the topic ("latest"), its beginning ("earliest") or the first record at or after
    a UTC time; that position is committed immediately, so a restart continues from it instead
    of jumping to "latest" again and skipping what arrived meanwhile.
    """

    def __init__(self, owner: "DbConsumer") -> None:
        self.owner = owner

    async def on_partitions_revoked(self, revoked: Any) -> None:
        return None

    async def on_partitions_assigned(self, assigned: Any) -> None:
        consumer, start_at = self.owner.kafka, self.owner.start_at
        fresh = [tp for tp in assigned if await consumer.committed(tp) is None]
        if not fresh:
            return
        if isinstance(start_at, datetime):
            found = await consumer.offsets_for_times(
                {tp: int(start_at.timestamp() * 1000) for tp in fresh}
            )
            ends = await consumer.end_offsets(fresh)
            for tp in fresh:
                offset = found.get(tp)
                consumer.seek(tp, offset.offset if offset is not None else ends[tp])
        positions = {tp: OffsetAndMetadata(await consumer.position(tp), "") for tp in fresh}
        await consumer.commit(positions)
        logger.info(
            "New consumer group position committed for %d partition(s), starting at %s.",
            len(fresh), start_at.isoformat() if isinstance(start_at, datetime) else start_at,
        )  # fmt: skip


class DbConsumer:
    def __init__(
        self,
        writer: BatchWriter,
        *,
        bootstrap_servers: str,
        topics: Sequence[str] = TOPICS,
        group_id: str = CONSUMER_GROUP,
        batch_size: int = 500,
        batch_wait_ms: int = 1000,
        max_retries: int = 6,
        retry_initial_seconds: float = 1.0,
        retry_max_seconds: float = 30.0,
        health_interval_seconds: float = 30.0,
        status_files: Sequence[Path] = (),
        start_at: str | datetime = "earliest",
        consumer_factory: Callable[..., Any] = AIOKafkaConsumer,
        sleep: Callable[[float], Any] = asyncio.sleep,
    ) -> None:
        self.writer = writer
        self.bootstrap_servers = bootstrap_servers
        self.topics = list(topics)
        self.group_id = group_id
        self.batch_size = batch_size
        self.batch_wait_ms = batch_wait_ms
        self.max_retries = max_retries
        self.retry_initial = retry_initial_seconds
        self.retry_max = retry_max_seconds
        self.health_interval = health_interval_seconds
        self.status_files = list(status_files)
        self.start_at = start_at
        self.consumer_factory = consumer_factory
        self.sleep = sleep
        self.metrics = Metrics()
        self.stop = asyncio.Event()
        self._next_health = 0.0
        self._status_seen: dict[Path, Any] = {}

    async def run(self, *, idle_timeout: float | None = None) -> int:
        reset = self.start_at if isinstance(self.start_at, str) else "latest"
        consumer = self.consumer_factory(
            bootstrap_servers=self.bootstrap_servers,
            group_id=self.group_id,
            enable_auto_commit=False,
            auto_offset_reset=reset,  # only used while the group has no committed offsets
            client_id="adis-db-writer",
        )
        self.kafka = consumer
        consumer.subscribe(self.topics, listener=StartPosition(self))
        try:
            await asyncio.wait_for(consumer.start(), timeout=15)
        except (KafkaError, OSError, TimeoutError) as exc:
            logger.error("Cannot connect to Kafka at %s: %s", self.bootstrap_servers,
                         describe_error(exc))
            return EXIT_KAFKA
        logger.info(
            "Consuming %s from %s as consumer group '%s'.",
            ", ".join(self.topics), self.bootstrap_servers, self.group_id,
        )  # fmt: skip
        code = EXIT_OK
        idle_since = time.monotonic()
        try:
            while not self.stop.is_set():
                batches = await consumer.getmany(
                    timeout_ms=self.batch_wait_ms, max_records=self.batch_size
                )
                records = [record for batch in batches.values() for record in batch]
                if records:
                    idle_since = time.monotonic()
                    try:
                        result = await self._write_with_retry(records)
                    except DatabaseUnavailable as exc:
                        logger.error(
                            "%s %d records were NOT stored; their offsets are not committed, so "
                            "they stay in Kafka and are processed on the next start.",
                            exc, len(records),
                        )  # fmt: skip
                        code = EXIT_DB_LOST
                        break
                    self.metrics.add(result, len(records))
                    await self._commit(consumer, batches)
                elif idle_timeout is not None and time.monotonic() - idle_since >= idle_timeout:
                    logger.info("No new records for %.0f s; stopping.", idle_timeout)
                    break
                await self._health("healthy")
        finally:
            await self._health("down" if code else "healthy", force=True)
            await consumer.stop()
            logger.info("Stopped. %s", self.metrics.line())
        return code

    async def _write_with_retry(self, records: Sequence[Any]) -> BatchResult:
        batch = [
            KafkaRecord(
                topic=r.topic,
                partition=r.partition,
                offset=r.offset,
                value=r.value,
                headers=tuple(r.headers or ()),
            )
            for r in records
        ]
        delay = self.retry_initial
        attempt = 0
        while True:
            try:
                return await asyncio.to_thread(self.writer.write, batch)
            except Exception as exc:  # noqa: BLE001 - only connection problems are retried
                if not _unavailable(exc):
                    raise
                attempt += 1
                self.metrics.counts["db_retries"] += 1
                self.metrics.last_db_error = type(getattr(exc, "orig", exc)).__name__
                if attempt > self.max_retries:
                    raise DatabaseUnavailable(
                        f"PostgreSQL unavailable after {self.max_retries} retries "
                        f"({self.metrics.last_db_error})."
                    ) from exc
                logger.warning(
                    "PostgreSQL unavailable (%s); retrying the batch of %d in %.0f s "
                    "(attempt %d of %d).",
                    self.metrics.last_db_error, len(batch), delay, attempt, self.max_retries,
                )  # fmt: skip
                await self.sleep(delay)
                delay = min(delay * 2, self.retry_max)

    async def _commit(self, consumer: Any, batches: dict[Any, list[Any]]) -> None:
        offsets = {
            TopicPartition(tp.topic, tp.partition): OffsetAndMetadata(batch[-1].offset + 1, "")
            for tp, batch in batches.items()
            if batch
        }
        try:
            await consumer.commit(offsets)
        except (CommitFailedError, KafkaError) as exc:
            # The rows are stored; the records will be read again and recorded as duplicates.
            self.metrics.counts["commit_failures"] += 1
            logger.warning("Offset commit failed (%s); records will be re-read.",
                           describe_error(exc))

    async def _health(self, status: str, *, force: bool = False) -> None:
        now = time.monotonic()
        if not force and now < self._next_health:
            return
        self._next_health = now + self.health_interval
        rows = [self.metrics.health_row(status)]
        for path in self.status_files:
            row = collector_status_row(path)
            if row and row["details"]["status_updated"] != self._status_seen.get(path):
                self._status_seen[path] = row["details"]["status_updated"]
                rows.append(row)
        logger.info("Status: %s", self.metrics.line())
        for row in rows:
            try:
                await asyncio.to_thread(self.writer.record_health, row)
            except Exception as exc:  # noqa: BLE001 - health rows must never stop ingestion
                logger.warning("Could not store a collector_health row (%s).",
                               type(exc).__name__)


def start_position(value: str) -> str | datetime:
    if value in ("earliest", "latest"):
        return value
    try:
        moment = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        raise argparse.ArgumentTypeError("use earliest, latest or a UTC time") from None
    if moment.tzinfo is None:
        raise argparse.ArgumentTypeError("the time needs a UTC offset, e.g. ...T08:00:00Z")
    return moment


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="adis-db-writer",
        description="Store events from the ADIS Kafka topics in PostgreSQL (adis_db).",
    )
    parser.add_argument("--bootstrap-servers", help="Kafka address (default: settings).")
    parser.add_argument("--topic", action="append", choices=TOPICS, help="Default: all three.")
    parser.add_argument("--group-id", default=CONSUMER_GROUP)
    parser.add_argument(
        "--start-at", type=start_position, default="earliest",
        help="Where a NEW consumer group starts: earliest = everything Kafka still keeps "
        "(default), latest = only records produced from now on, or a UTC time such as "
        "2026-10-11T08:00:00Z. The start is committed at once; ignored for partitions that "
        "already have committed offsets.",
    )  # fmt: skip
    parser.add_argument("--batch-size", type=int, default=500)
    parser.add_argument("--max-retries", type=int, default=6)
    parser.add_argument("--health-interval", type=float, default=30.0)
    parser.add_argument(
        "--idle-timeout", type=float,
        help="Stop after this many seconds without new records (default: run until Ctrl+C).",
    )  # fmt: skip
    parser.add_argument(
        "--collector-status-file", action="append", type=Path, default=[],
        help="Also record this collector status file in collector_health (repeatable), e.g. "
        ".adis/flow_collector_status.json.",
    )  # fmt: skip
    parser.add_argument(
        "--log-level", default="info", choices=["debug", "info", "warning", "error"]
    )
    return parser


def pseudonymizer(settings: Settings) -> Pseudonymizer:
    if settings.db_account_pseudonymization == "hmac":
        key = settings.db_pseudonymization_key
        if key is None or not key.get_secret_value():
            raise DatabaseNotConfigured(
                "ADIS_DB_ACCOUNT_PSEUDONYMIZATION=hmac needs ADIS_DB_PSEUDONYMIZATION_KEY."
            )
        return hmac_accounts(key.get_secret_value().encode())
    return plain_accounts


async def _main(args: argparse.Namespace, settings: Settings) -> int:
    try:
        engine = create_db_engine(
            settings, DbRole.INGEST, statement_timeout_ms=60_000, pool_size=2
        )
        with engine.connect() as connection:
            connection.execute(text("SELECT 1"))
            check_partitions(connection)
    except DatabaseNotConfigured as exc:
        logger.error("%s", exc)
        return EXIT_DB_START
    except (OperationalError, InterfaceError) as exc:
        logger.error("Cannot connect to PostgreSQL as adis_ingest (%s).",
                     type(getattr(exc, "orig", exc)).__name__)
        return EXIT_DB_START
    writer = BatchWriter(engine, pseudonymize=pseudonymizer(settings))
    consumer = DbConsumer(
        writer,
        bootstrap_servers=args.bootstrap_servers or settings.kafka_bootstrap_servers,
        topics=args.topic or TOPICS,
        group_id=args.group_id,
        batch_size=args.batch_size,
        max_retries=args.max_retries,
        health_interval_seconds=args.health_interval,
        status_files=args.collector_status_file,
        start_at=args.start_at,
    )
    loop = asyncio.get_running_loop()

    def request_stop(*_: Any) -> None:
        loop.call_soon_threadsafe(consumer.stop.set)
        logger.info("Stopping after the current batch...")

    signal.signal(signal.SIGINT, request_stop)
    try:
        return await consumer.run(idle_timeout=args.idle_timeout)
    finally:
        engine.dispose()


def check_partitions(connection: Any) -> None:
    """Warn when this month or next month has no partition yet (rows would go to default)."""
    missing = connection.execute(
        text(
            """
            SELECT parent || '_p' || to_char(month, 'YYYYMM')
            FROM unnest(ARRAY['network_flows', 'system_events', 'authentication_events',
                              'user_activity_events', 'collector_health']) AS parent,
                 unnest(ARRAY[date_trunc('month', now()),
                              date_trunc('month', now()) + interval '1 month']) AS month
            WHERE to_regclass('adis.' || parent || '_p' || to_char(month, 'YYYYMM')) IS NULL
            """
        )
    ).scalars().all()
    if missing:
        logger.warning(
            "Missing monthly partitions (%s): new rows go to the default partitions. Run "
            "'adis-db partitions' (as adis_migrator).",
            ", ".join(missing),
        )


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    configure_logging(args.log_level)
    return asyncio.run(_main(args, Settings()))


if __name__ == "__main__":
    sys.exit(main())
