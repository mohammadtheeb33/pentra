"""Write a batch of Kafka records to PostgreSQL in one transaction, idempotently.

For every record exactly one ingestion_history row says what happened:

    stored      the event was inserted
    duplicate   an event with the same event_uid and timestamp was already stored
    rejected    the record is not a valid ADIS event (bad JSON, schema, routing); see
                processing_errors (safe details only, never the payload)
    failed      the database refused the row (constraint or data error); see processing_errors

Database connection problems are not handled here: they propagate, the transaction is rolled
back, and the caller retries the same batch (nothing is committed to Kafka until it succeeds).
"""

import ipaddress
import json
import logging
import time
from collections import Counter
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any
from uuid import UUID

from pydantic import ValidationError
from sqlalchemy import (
    BigInteger,
    Boolean,
    Connection,
    DateTime,
    Engine,
    Integer,
    SmallInteger,
    Table,
    Text,
    func,
    select,
    text,
)
from sqlalchemy.dialects.postgresql import CIDR, INET, JSONB, MACADDR
from sqlalchemy.dialects.postgresql import UUID as PG_UUID
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.exc import DataError, IntegrityError, ProgrammingError

from adis.common.schema import NormalizedSecurityEvent
from adis.db import models
from adis.db.mapping import (
    ExporterKey,
    MappedEvent,
    MappingError,
    Pseudonymizer,
    SourceKey,
    map_event,
    plain_accounts,
)
from adis.kafka.records import HEADER_EVENT_UID

logger = logging.getLogger("adis.db.writer")

EVENT_TABLES = {
    "network_flows": (models.NetworkFlow.__table__, "uq_network_flows_event"),
    "system_events": (models.SystemEvent.__table__, "uq_system_events_event"),
    "authentication_events": (
        models.AuthenticationEvent.__table__, "uq_authentication_events_event",
    ),
    "user_activity_events": (
        models.UserActivityEvent.__table__, "uq_user_activity_events_event",
    ),
}  # fmt: skip
HISTORY = models.IngestionHistory.__table__
ERRORS = models.ProcessingError.__table__
SOURCES = models.CollectionSource.__table__
EXPORTERS = models.NetworkExporter.__table__
SEGMENTS = models.NetworkSegment.__table__
ASSETS = models.NetworkAsset.__table__
HEALTH = models.CollectorHealth.__table__
# PostgreSQL array element type for each column type used in bulk inserts (most specific first).
_ARRAY_TYPES = (
    (JSONB, "jsonb"), (PG_UUID, "uuid"), (INET, "inet"), (CIDR, "cidr"), (MACADDR, "macaddr"),
    (DateTime, "timestamptz"), (Boolean, "boolean"), (SmallInteger, "smallint"),
    (BigInteger, "bigint"), (Integer, "integer"), (Text, "text"),
)  # fmt: skip


def _array_type(table: Table, column: str) -> str:
    column_type = table.c[column].type
    for kind, name in _ARRAY_TYPES:
        if isinstance(column_type, kind):
            return name
    raise TypeError(f"no array type for {table.name}.{column} ({column_type})")


def bulk_insert(
    connection: Connection,
    table: Table,
    rows: Sequence[dict[str, Any]],
    *,
    constraint: str,
    returning: str,
) -> list[tuple[Any, ...]]:
    """INSERT ... SELECT * FROM unnest(<one array per column>) ON CONFLICT DO NOTHING.

    One bound parameter per column instead of per value: fast for large batches, and RETURNING
    lists only the rows actually inserted.
    """
    columns = list(rows[0])
    params: dict[str, list[Any]] = {}
    arrays = []
    for index, column in enumerate(columns):
        kind = _array_type(table, column)
        values = [row[column] for row in rows]
        if kind == "jsonb":
            values = [None if v is None else json.dumps(v, default=str) for v in values]
        elif kind in ("inet", "cidr", "macaddr"):
            values = [None if v is None else str(v) for v in values]
        params[f"p{index}"] = values
        arrays.append(f"CAST(:p{index} AS {kind}[])")
    quoted = ", ".join('"' + column + '"' for column in columns)
    statement = text(
        f"INSERT INTO {table.schema}.{table.name} ({quoted}) "
        f"SELECT * FROM unnest({', '.join(arrays)}) "
        f"ON CONFLICT ON CONSTRAINT {constraint} DO NOTHING RETURNING {returning}"
    )
    return [tuple(row) for row in connection.execute(statement, params)]


@dataclass(frozen=True)
class KafkaRecord:
    topic: str
    partition: int
    offset: int
    value: bytes | None
    headers: tuple[tuple[str, bytes], ...] = ()

    @property
    def header_uid(self) -> str | None:
        for name, value in self.headers:
            if name == HEADER_EVENT_UID:
                return value.decode("utf-8", "replace")
        return None


@dataclass
class _Item:
    record: KafkaRecord
    event: NormalizedSecurityEvent | None = None
    mapped: MappedEvent | None = None
    status: str = "pending"
    error_category: str | None = None
    error_details: dict[str, Any] = field(default_factory=dict)

    @property
    def event_uid(self) -> UUID | None:
        return self.event.event_uid if self.event else None


@dataclass
class BatchResult:
    statuses: Counter[str] = field(default_factory=Counter)
    stored_by_table: Counter[str] = field(default_factory=Counter)
    errors_by_category: Counter[str] = field(default_factory=Counter)
    newest_event: datetime | None = None

    def count(self, status: str) -> int:
        return self.statuses.get(status, 0)


def _safe_validation_details(exc: ValidationError) -> dict[str, Any]:
    """Which fields failed and why, never the submitted values."""
    problems = [
        {"field": ".".join(str(p) for p in err.get("loc", ())) or "body", "type": err.get("type")}
        for err in exc.errors(include_input=False)[:20]
    ]
    return {"problems": problems}


def _database_error_details(exc: Exception) -> dict[str, Any]:
    diag = getattr(getattr(exc, "orig", None), "diag", None)
    return {
        "exception": type(getattr(exc, "orig", exc)).__name__,
        "sqlstate": getattr(getattr(exc, "orig", None), "sqlstate", None),
        "constraint": getattr(diag, "constraint_name", None),
        "table": getattr(diag, "table_name", None),
        "column": getattr(diag, "column_name", None),
    }


class SegmentIndex:
    """Most specific configured segment for an address (cached, refreshed periodically)."""

    def __init__(self, ttl_seconds: float = 60, clock: Callable[[], float] = time.monotonic):
        self.ttl = ttl_seconds
        self.clock = clock
        self.loaded_at: float | None = None
        self.networks: list[tuple[Any, int]] = []

    def refresh(self, connection: Connection) -> None:
        if self.loaded_at is not None and self.clock() - self.loaded_at < self.ttl:
            return
        rows = connection.execute(select(SEGMENTS.c.id, SEGMENTS.c.subnet_cidr)).all()
        networks = [(ipaddress.ip_network(str(cidr)), segment_id) for segment_id, cidr in rows]
        self.networks = sorted(networks, key=lambda item: -item[0].prefixlen)
        self.loaded_at = self.clock()

    def lookup(self, address: str) -> int | None:
        ip = ipaddress.ip_address(address)
        for network, segment_id in self.networks:
            if ip.version == network.version and ip in network:
                return segment_id
        return None


class BatchWriter:
    def __init__(
        self,
        engine: Engine,
        *,
        pseudonymize: Pseudonymizer = plain_accounts,
        segment_index: SegmentIndex | None = None,
    ) -> None:
        self.engine = engine
        self.pseudonymize = pseudonymize
        self.segments = segment_index or SegmentIndex()

    # -- preparation (no database) ----------------------------------------------------

    def _prepare(self, record: KafkaRecord) -> _Item:
        item = _Item(record)
        if not record.value:
            return self._reject(item, "empty_message", {})
        try:
            item.event = NormalizedSecurityEvent.model_validate_json(record.value)
        except ValidationError as exc:
            if any(err.get("type") == "json_invalid" for err in exc.errors()):
                return self._reject(item, "invalid_json", {})
            return self._reject(item, "schema_validation", _safe_validation_details(exc))
        header_uid = record.header_uid
        if header_uid is not None and header_uid != str(item.event.event_uid):
            return self._reject(item, "event_uid_header_mismatch", {})
        try:
            item.mapped = map_event(item.event, topic=record.topic, pseudonymize=self.pseudonymize)
        except MappingError as exc:
            return self._reject(item, exc.category, {"reason": str(exc)[:200]})
        return item

    @staticmethod
    def _reject(item: _Item, category: str, details: dict[str, Any]) -> _Item:
        item.status = "rejected"
        item.error_category = category
        item.error_details = details
        return item

    # -- database ---------------------------------------------------------------------

    def write(self, records: Sequence[KafkaRecord], *, history: bool = True) -> BatchResult:
        """Store ``records`` in one transaction. Raises on connection problems.

        ``history=False`` (development seeding only) skips ingestion_history and
        processing_errors, because those records did not come from Kafka.
        """
        items = [self._prepare(record) for record in records]
        self._history = history
        try:
            with self.engine.begin() as connection:
                self._store(connection, items, isolate=False)
        except (IntegrityError, DataError, ProgrammingError) as exc:
            logger.warning(
                "Batch insert refused (%s); storing the %d records one by one to isolate it.",
                type(getattr(exc, "orig", exc)).__name__,
                len(items),
            )
            for item in items:
                if item.status != "rejected":
                    item.status = "pending"
            with self.engine.begin() as connection:
                self._store(connection, items, isolate=True)
        return self._result(items)

    def _store(self, connection: Connection, items: list[_Item], *, isolate: bool) -> None:
        pending = [item for item in items if item.status == "pending" and item.mapped]
        self.segments.refresh(connection)
        source_ids = self._sources(connection, pending)
        exporter_ids = self._exporters(connection, pending)
        asset_ids = self._assets(connection, pending)
        for item in pending:
            mapped = item.mapped
            assert mapped is not None
            table = EVENT_TABLES[mapped.table][0]
            if mapped.source and "source_id" in table.c:
                mapped.row["source_id"] = source_ids.get(mapped.source)
            if mapped.exporter:
                mapped.row["exporter_id"] = exporter_ids[mapped.exporter]
                mapped.row["source_segment_id"] = self.segments.lookup(mapped.row["source_ip"])
                mapped.row["destination_segment_id"] = self.segments.lookup(
                    mapped.row["destination_ip"]
                )
            if mapped.asset_hostname is not None:
                mapped.row["asset_id"] = asset_ids.get(mapped.asset_hostname.lower())

        by_table: dict[str, list[_Item]] = {}
        for item in pending:
            by_table.setdefault(item.mapped.table, []).append(item)  # type: ignore[union-attr]
        for table_name, table_items in by_table.items():
            if isolate:
                for item in table_items:
                    self._insert_isolated(connection, table_name, item)
            else:
                rows = [item.mapped.row for item in table_items]  # type: ignore[union-attr]
                stored = self._insert(connection, table_name, rows)
                for item in table_items:  # a repeat inside the batch is a duplicate too
                    item.status = "stored" if item.event_uid in stored else "duplicate"
                    stored.discard(item.event_uid)
        self._bookkeeping(connection, items, source_ids)

    def _insert(self, connection: Connection, table_name: str, rows: list[dict]) -> set[UUID]:
        table, constraint = EVENT_TABLES[table_name]
        inserted = bulk_insert(
            connection, table, rows, constraint=constraint, returning="event_uid"
        )
        return {row[0] for row in inserted}

    def _insert_isolated(self, connection: Connection, table_name: str, item: _Item) -> None:
        savepoint = connection.begin_nested()
        try:
            stored = self._insert(connection, table_name, [item.mapped.row])  # type: ignore[union-attr]
            savepoint.commit()
            item.status = "stored" if item.event_uid in stored else "duplicate"
        except (IntegrityError, DataError, ProgrammingError) as exc:
            savepoint.rollback()
            item.status = "failed"
            item.error_category = "database_rejected_row"
            item.error_details = _database_error_details(exc)

    def _sources(self, connection: Connection, items: list[_Item]) -> dict[SourceKey, int]:
        newest: dict[SourceKey, datetime] = {}
        for item in items:
            key = item.mapped.source  # type: ignore[union-attr]
            if key and item.event:
                newest[key] = max(newest.get(key, item.event.timestamp), item.event.timestamp)
        ids: dict[SourceKey, int] = {}
        for key, last_event in newest.items():
            statement = pg_insert(SOURCES).values(
                source_name=key.source_name,
                source_type=key.source_type,
                hostname=key.hostname,
                last_event_at=last_event,
                health_status="healthy",
                data_origin="synthetic" if key.synthetic else "observed",
            )
            statement = statement.on_conflict_do_update(
                index_elements=[SOURCES.c.source_name],
                set_={
                    "last_event_at": func.greatest(
                        SOURCES.c.last_event_at, statement.excluded.last_event_at
                    ),
                    "health_status": "healthy",
                },
            ).returning(SOURCES.c.id)
            ids[key] = connection.execute(statement).scalar_one()
        return ids

    def _exporters(self, connection: Connection, items: list[_Item]) -> dict[ExporterKey, int]:
        newest: dict[ExporterKey, datetime] = {}
        for item in items:
            key = item.mapped.exporter  # type: ignore[union-attr]
            if key and item.event:
                newest[key] = max(newest.get(key, item.event.timestamp), item.event.timestamp)
        ids: dict[ExporterKey, int] = {}
        for key, last_seen in newest.items():
            statement = pg_insert(EXPORTERS).values(
                exporter_name=key.exporter_name,
                exporter_ip=key.exporter_ip,
                exporter_type=key.exporter_type,
                exporter_identifier=key.exporter_identifier,
                protocol_version=key.protocol_version,
                observation_domain_id=key.observation_domain_id,
                monitored_interface=key.monitored_interface,
                last_seen=last_seen,
                operational_status="active",
                data_origin="synthetic" if key.synthetic else "observed",
            )
            statement = statement.on_conflict_do_update(
                constraint="uq_network_exporters_observation_point",
                set_={
                    "last_seen": func.greatest(EXPORTERS.c.last_seen, statement.excluded.last_seen),
                    "operational_status": "active",
                    "exporter_ip": func.coalesce(
                        statement.excluded.exporter_ip, EXPORTERS.c.exporter_ip
                    ),
                },
            ).returning(EXPORTERS.c.id)
            ids[key] = connection.execute(statement).scalar_one()
        return ids

    def _assets(self, connection: Connection, items: list[_Item]) -> dict[str, int]:
        names = {
            item.mapped.asset_hostname.lower()  # type: ignore[union-attr]
            for item in items
            if item.mapped and item.mapped.asset_hostname
        }
        if not names:
            return {}
        rows = connection.execute(
            select(func.lower(ASSETS.c.hostname), func.min(ASSETS.c.id))
            .where(func.lower(ASSETS.c.hostname).in_(names))
            .group_by(func.lower(ASSETS.c.hostname))
            .having(func.count() == 1)  # an ambiguous hostname links to no asset
        ).all()
        return {name: asset_id for name, asset_id in rows}

    def _bookkeeping(
        self, connection: Connection, items: list[_Item], source_ids: dict[SourceKey, int]
    ) -> None:
        if not getattr(self, "_history", True):
            return
        history = []
        errors = []
        for item in items:
            source_key = item.mapped.source if item.mapped else None
            source_id = source_ids.get(source_key) if source_key else None
            history.append(
                {
                    "source_id": source_id,
                    "kafka_topic": item.record.topic,
                    "kafka_partition": item.record.partition,
                    "kafka_offset": item.record.offset,
                    "event_uid": item.event_uid,
                    "event_category": item.event.category.value if item.event else None,
                    "processing_status": item.status,
                    "error_category": item.error_category,
                }
            )
            if item.status in ("rejected", "failed"):
                errors.append(
                    {
                        "source_id": source_id,
                        "event_uid": item.event_uid,
                        "error_category": item.error_category,
                        "safe_error_details": {
                            "kafka_topic": item.record.topic,
                            "kafka_partition": item.record.partition,
                            "kafka_offset": item.record.offset,
                            **item.error_details,
                        },
                    }
                )
        if not history:
            return
        # A replayed Kafka record keeps its first history row and error entry.
        new_positions = set(
            bulk_insert(
                connection,
                HISTORY,
                history,
                constraint="uq_ingestion_history_record",
                returning="kafka_topic, kafka_partition, kafka_offset",
            )
        )
        errors = [
            error
            for error in errors
            if (
                error["safe_error_details"]["kafka_topic"],
                error["safe_error_details"]["kafka_partition"],
                error["safe_error_details"]["kafka_offset"],
            )
            in new_positions
        ]
        if errors:
            connection.execute(pg_insert(ERRORS), errors)

    def _result(self, items: list[_Item]) -> BatchResult:
        result = BatchResult()
        for item in items:
            result.statuses[item.status] += 1
            if item.status == "stored":
                result.stored_by_table[item.mapped.table] += 1  # type: ignore[union-attr]
                if result.newest_event is None or item.event.timestamp > result.newest_event:  # type: ignore[union-attr]
                    result.newest_event = item.event.timestamp  # type: ignore[union-attr]
            if item.error_category:
                result.errors_by_category[item.error_category] += 1
        return result

    # -- health -----------------------------------------------------------------------

    def record_health(self, row: dict[str, Any]) -> None:
        with self.engine.begin() as connection:
            connection.execute(pg_insert(HEALTH).values(row))


def summarize_errors(result: BatchResult) -> str:
    return json.dumps(dict(result.errors_by_category), sort_keys=True)
