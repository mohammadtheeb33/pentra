"""adis-db-writer loop: offsets are committed only after the database transaction succeeded."""

import asyncio
import json
from types import SimpleNamespace

import pytest
from aiokafka.errors import CommitFailedError, KafkaConnectionError
from aiokafka.structs import TopicPartition
from sqlalchemy import text
from sqlalchemy.exc import OperationalError

from adis.db.consumer import EXIT_DB_LOST, EXIT_KAFKA, EXIT_OK, DbConsumer
from adis.db.engine import DbRole
from adis.db.writer import BatchWriter

from .conftest import fixture_payloads, kafka_records

pytestmark = pytest.mark.postgres


def as_batches(records, size: int):
    """getmany() results: {TopicPartition: [records]} per call."""
    batches = []
    for start in range(0, len(records), size):
        batch: dict = {}
        for r in records[start:start + size]:
            message = SimpleNamespace(topic=r.topic, partition=r.partition, offset=r.offset,
                                      value=r.value, headers=list(r.headers))
            batch.setdefault(TopicPartition(r.topic, r.partition), []).append(message)
        batches.append(batch)
    return batches


class FakeConsumer:
    def __init__(self, batches, *, commit_errors=0, start_error=None):
        self.script = list(batches)
        self.commits: list[dict] = []
        self.commit_errors = commit_errors
        self.start_error = start_error
        self.config: dict = {}
        self.stopped = False

    def __call__(self, *topics, **config):
        self.topics, self.config = topics, config
        return self

    def subscribe(self, topics, listener=None):
        self.topics, self.listener = tuple(topics), listener

    async def start(self):
        if self.start_error:
            raise self.start_error

    async def stop(self):
        self.stopped = True

    async def getmany(self, timeout_ms=0, max_records=None):
        if self.script:
            return self.script.pop(0)
        await asyncio.sleep(0.01)
        return {}

    async def commit(self, offsets):
        if self.commit_errors:
            self.commit_errors -= 1
            raise CommitFailedError("rebalance in progress")
        self.commits.append({(tp.topic, tp.partition): om.offset for tp, om in offsets.items()})


class FlakyWriter:
    """Fails with a connection error ``failures`` times, then writes normally."""

    def __init__(self, writer: BatchWriter, failures: int):
        self.writer, self.failures, self.calls = writer, failures, 0

    def write(self, records):
        self.calls += 1
        if self.calls <= self.failures:
            raise OperationalError("INSERT", {}, ConnectionError("server closed the connection"))
        return self.writer.write(records)

    def record_health(self, row):
        return self.writer.record_health(row)


def consumer_for(writer, fake, **options) -> DbConsumer:
    defaults = {"bootstrap_servers": "kafka.test:9092", "health_interval_seconds": 3600,
                "consumer_factory": fake}
    return DbConsumer(writer, **(defaults | options))


def scalar(engine, sql):
    with engine.connect() as connection:
        return connection.execute(text(sql)).scalar()


def test_batches_are_stored_before_their_offsets_are_committed(clean):
    records = kafka_records(fixture_payloads()[:20])
    batches = as_batches(records, 8)
    expected_last = {
        (tp.topic, tp.partition): messages[-1].offset + 1 for tp, messages in batches[-1].items()
    }
    fake = FakeConsumer(batches)
    consumer = consumer_for(BatchWriter(clean[DbRole.INGEST]), fake)

    code = asyncio.run(consumer.run(idle_timeout=0.2))

    assert code == EXIT_OK and fake.stopped
    assert fake.config["group_id"] == "adis-db-writer"
    assert fake.config["enable_auto_commit"] is False
    assert fake.config["auto_offset_reset"] == "earliest"
    assert len(fake.commits) == 3
    assert fake.commits[-1] == expected_last  # next offset to read, per topic partition
    assert scalar(clean[DbRole.READONLY], "SELECT count(*) FROM adis.ingestion_history") == 20
    assert consumer.metrics.counts["stored"] == 20


def test_nothing_is_committed_while_the_database_is_down(clean):
    sleeps: list[float] = []

    async def no_wait(seconds):
        sleeps.append(seconds)

    writer = FlakyWriter(BatchWriter(clean[DbRole.INGEST]), failures=99)
    fake = FakeConsumer(as_batches(kafka_records(fixture_payloads()[:5]), 5))
    consumer = consumer_for(writer, fake, max_retries=3, sleep=no_wait)

    code = asyncio.run(consumer.run(idle_timeout=0.2))

    assert code == EXIT_DB_LOST
    assert fake.commits == []
    assert sleeps == [1.0, 2.0, 4.0]
    assert scalar(clean[DbRole.READONLY], "SELECT count(*) FROM adis.ingestion_history") == 0


def test_the_batch_is_stored_once_the_database_is_back(clean):
    async def no_wait(seconds):
        return None

    writer = FlakyWriter(BatchWriter(clean[DbRole.INGEST]), failures=2)
    records = kafka_records(fixture_payloads()[:5])
    fake = FakeConsumer(as_batches(records, 5))
    consumer = consumer_for(writer, fake, max_retries=3, sleep=no_wait)

    code = asyncio.run(consumer.run(idle_timeout=0.2))

    assert code == EXIT_OK
    assert consumer.metrics.counts["db_retries"] == 2
    assert fake.commits == [{(records[0].topic, 0): records[-1].offset + 1}]
    assert scalar(clean[DbRole.READONLY], "SELECT count(*) FROM adis.ingestion_history") == 5


def test_failed_commit_means_re_read_as_duplicates_not_loss(clean):
    records = kafka_records(fixture_payloads()[:4])
    batch = as_batches(records, 4)[0]
    fake = FakeConsumer([batch, batch], commit_errors=1)  # redelivered after the failed commit
    consumer = consumer_for(BatchWriter(clean[DbRole.INGEST]), fake)

    asyncio.run(consumer.run(idle_timeout=0.2))

    assert consumer.metrics.counts["commit_failures"] == 1
    assert consumer.metrics.counts["stored"] == 4
    assert consumer.metrics.counts["duplicate"] == 4  # the re-read batch is not stored again
    readonly = clean[DbRole.READONLY]
    assert scalar(readonly, "SELECT count(*) FROM adis.ingestion_history") == 4  # same offsets
    stored = scalar(readonly, "SELECT (SELECT count(*) FROM adis.system_events) + "
                    "(SELECT count(*) FROM adis.authentication_events)")
    assert stored == 4
    assert len(fake.commits) == 1


def test_stop_request_finishes_the_current_batch_and_commits_it(clean):
    records = kafka_records(fixture_payloads()[:10])
    fake = FakeConsumer(as_batches(records, 5))
    writer = BatchWriter(clean[DbRole.INGEST])
    consumer = consumer_for(writer, fake)

    class StopAfterFirst:
        def write(self, batch):
            result = writer.write(batch)
            consumer.stop.set()
            return result

        def record_health(self, row):
            writer.record_health(row)

    consumer.writer = StopAfterFirst()
    code = asyncio.run(consumer.run())

    assert code == EXIT_OK
    assert len(fake.commits) == 1
    assert scalar(clean[DbRole.READONLY], "SELECT count(*) FROM adis.ingestion_history") == 5


def test_health_rows_and_collector_status_files_are_recorded(clean, tmp_path):
    status = tmp_path / "flow_collector_status.json"
    status.write_text(json.dumps({
        "collector": "adis-flow-collector", "state": "running", "updated": "2026-10-11T10:00:00Z",
        "counters": {"lines_read": 22, "records_accepted": 18, "published": 18,
                     "records_unauthorized": 1, "duplicates_skipped": 3},
        "exporters": [{"state": "active"}] * 4, "goflow2": None,
    }), encoding="utf-8")  # fmt: skip
    fake = FakeConsumer(as_batches(kafka_records(fixture_payloads()[:3]), 3))
    consumer = consumer_for(BatchWriter(clean[DbRole.INGEST]), fake, health_interval_seconds=0,
                            status_files=[status])

    asyncio.run(consumer.run(idle_timeout=0.2))

    with clean[DbRole.READONLY].connect() as connection:
        rows = connection.execute(text(
            "SELECT collector_name, max(records_published), max(records_rejected), "
            "bool_or(health_status = 'healthy') FROM adis.collector_health GROUP BY 1 ORDER BY 1"
        )).all()
    assert [tuple(row) for row in rows] == [
        ("adis-db-writer", 3, 0, True),
        ("adis-flow-collector", 18, 1, True),
    ]


def test_unreachable_kafka_is_reported():
    fake = FakeConsumer([], start_error=KafkaConnectionError("Unable to bootstrap"))
    consumer = consumer_for(None, fake)

    assert asyncio.run(consumer.run(idle_timeout=0.1)) == EXIT_KAFKA
