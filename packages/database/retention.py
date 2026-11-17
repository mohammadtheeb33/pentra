"""Retention of the high-volume detection tables (docs/PHASE2_DEVELOPMENT_PLAN.md Step 2.18-c).

A pass deletes old rows of ``anomaly_results``, then ``feature_vectors``, then
``security_events``, in batches of one transaction each. A row is deleted only when all of
these hold:

* it is older than its table's period (``received_at`` for events, ``created_at`` for the
  others), measured from the database clock;
* no row of any table refers to it. The references are the foreign keys found in the
  catalog when the pass starts, so a reference added by a later migration protects its
  rows without a change here. Anomaly results must also be published (``published_at``):
  pending results are the outbox;
* its network is not in an open detection cycle that still reads it:
  - in ``learning`` or ``shadow`` mode, every row since the network last entered
    ``learning`` (or since it was created) is kept, because training, shadow results and
    calibration read them;
  - while the active bundle's critical gate is not verified, every row since the latest
    TEST start is kept, because the gates read the whole TEST period.

Rows of no network (the lab scope) have no cycle. Threats, responses, clusters and immune
memory are never pruned here; they refer to their events and results, which therefore stay
(docs/DATA_MODEL.md, Retention; OD-38). A dry run counts the rows without deleting any.
"""

import json
import logging
import time
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any, Final
from uuid import UUID

from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

from packages.config import RetentionSettings
from packages.database.base import ADIS_SCHEMA
from packages.database.database import Database

logger = logging.getLogger(__name__)


class RetentionError(RuntimeError):
    """The pass cannot decide safely which rows are unreferenced."""


@dataclass(frozen=True, slots=True)
class Target:
    """One pruned table: its key, its time column and its period setting."""

    table: str
    time_column: str
    period: str
    """Attribute of :class:`~packages.config.RetentionSettings` holding the days."""
    condition: str = "TRUE"


TARGETS: Final[tuple[Target, ...]] = (
    Target("anomaly_results", "created_at", "retention_results_days", "t.published_at IS NOT NULL"),
    Target("feature_vectors", "created_at", "retention_vectors_days"),
    Target("security_events", "received_at", "retention_raw_events_days"),
)
"""Deletion order: results before the vectors and events they refer to."""


@dataclass(frozen=True, slots=True)
class Reference:
    """A single-column foreign key into a target: ``schema.table.column`` refers to ``key``."""

    schema: str
    table: str
    column: str
    key: str


@dataclass(slots=True)
class TableReport:
    """What one target lost (or would lose, in a dry run)."""

    table: str
    cutoff: datetime
    rows: int = 0
    batches: int = 0
    complete: bool = False
    references: list[str] = field(default_factory=list)

    def as_dict(self) -> dict[str, Any]:
        """JSON-ready."""
        return {
            "table": self.table,
            "cutoff": self.cutoff.isoformat(),
            "rows": self.rows,
            "batches": self.batches,
            "complete": self.complete,
            "references": self.references,
        }


_REFERENCES: Final = text(
    """
    SELECT ns.nspname AS ref_schema, cl.relname AS ref_table,
           a.attname AS ref_column, af.attname AS key_column,
           array_length(c.conkey, 1) AS width
    FROM pg_constraint c
    JOIN pg_class cl ON cl.oid = c.conrelid
    JOIN pg_namespace ns ON ns.oid = cl.relnamespace
    JOIN pg_attribute a ON a.attrelid = c.conrelid AND a.attnum = c.conkey[1]
    JOIN pg_attribute af ON af.attrelid = c.confrelid AND af.attnum = c.confkey[1]
    WHERE c.contype = 'f' AND c.confrelid = CAST(:target AS regclass)
    ORDER BY ns.nspname, cl.relname, a.attname
    """
)

_PROTECTED: Final = text(
    f"""
    SELECT p.id AS network_id,
           CASE WHEN p.detection_mode IN ('learning', 'shadow') THEN COALESCE(
               (SELECT max(e.created_at) FROM {ADIS_SCHEMA}.network_detection_events e
                WHERE e.network_id = p.id AND e.to_mode = 'learning'
                  AND e.from_mode IS DISTINCT FROM 'learning'),
               p.created_at)
           END AS cycle_since,
           (SELECT CAST(e.details ->> 'start' AS timestamptz)
            FROM {ADIS_SCHEMA}.network_detection_events e
            JOIN {ADIS_SCHEMA}.network_active_bundles b
              ON b.network_id = e.network_id AND b.bundle_id = e.bundle_id
            WHERE e.network_id = p.id AND e.action = 'test_started' AND NOT b.critical_verified
            ORDER BY e.created_at DESC LIMIT 1) AS test_since
    FROM {ADIS_SCHEMA}.network_profiles p
    """  # noqa: S608 - schema constant, no input
)


async def references(session: AsyncSession, target: Target) -> list[Reference]:
    """Every foreign key into ``target``, from the catalog.

    Raises:
        RetentionError: A composite foreign key (the pass compares single columns only).
    """
    rows = (await session.execute(_REFERENCES, {"target": f"{ADIS_SCHEMA}.{target.table}"})).all()
    found: list[Reference] = []
    for row in rows:
        if row.width != 1:
            raise RetentionError(
                f"composite foreign key {row.ref_schema}.{row.ref_table} into {target.table}"
            )
        found.append(Reference(row.ref_schema, row.ref_table, row.ref_column, row.key_column))
    return found


async def protected_since(session: AsyncSession) -> dict[UUID, datetime]:
    """Per network, the earliest time an open detection cycle still reads."""
    since: dict[UUID, datetime] = {}
    for row in (await session.execute(_PROTECTED)).all():
        bounds = [value for value in (row.cycle_since, row.test_since) if value is not None]
        if bounds:
            since[row.network_id] = min(bounds)
    return since


def _quote(name: str) -> str:
    if not name.replace("_", "").isalnum():
        raise RetentionError(f"unexpected identifier {name!r}")
    return f'"{name}"'


def predicate(target: Target, found: Sequence[Reference]) -> str:
    """The SQL condition selecting deletable rows of ``target`` (alias ``t``).

    Bind parameters: ``:cutoff`` and ``:protected`` (a JSON array of
    ``{"n": network_id, "s": since}``).
    """
    clauses = [
        f"t.{_quote(target.time_column)} < :cutoff",
        target.condition,
        "NOT EXISTS (SELECT 1 FROM jsonb_to_recordset(CAST(:protected AS jsonb)) "  # noqa: S608
        f"AS p(n uuid, s timestamptz) WHERE t.network_id = p.n AND t.{_quote(target.time_column)}"
        " >= p.s)",
    ]
    # Identifiers come from the catalog and constants, each checked by _quote; values are bound.
    clauses.extend(
        f"NOT EXISTS (SELECT 1 FROM {_quote(ref.schema)}.{_quote(ref.table)} r "  # noqa: S608
        f"WHERE r.{_quote(ref.column)} = t.{_quote(ref.key)})"
        for ref in found
    )
    return " AND ".join(clauses)


@dataclass(frozen=True, slots=True)
class RetentionPass:
    """One retention pass over :data:`TARGETS` (see the module docstring)."""

    database: Database
    settings: RetentionSettings
    clock: Any = time.monotonic

    async def run(self, *, dry_run: bool) -> dict[str, Any]:
        """Prune (or count) and report per table; stops at ``RETENTION_MAX_SECONDS``."""
        started = self.clock()
        async with self.database.session() as session:
            now: datetime = (await session.execute(text("SELECT now()"))).scalar_one()
            protected = await protected_since(session)
            plans = [(target, await references(session, target)) for target in TARGETS]
        payload = json.dumps([{"n": str(k), "s": v.isoformat()} for k, v in protected.items()])
        reports: list[TableReport] = []
        for target, found in plans:
            days = int(getattr(self.settings, target.period))
            report = TableReport(
                target.table,
                now - timedelta(days=days),
                references=[f"{ref.schema}.{ref.table}.{ref.column}" for ref in found],
            )
            reports.append(report)
            condition = predicate(target, found)
            values: Mapping[str, Any] = {"cutoff": report.cutoff, "protected": payload}
            table = f"{ADIS_SCHEMA}.{_quote(target.table)}"
            if dry_run:
                async with self.database.session() as session:
                    report.rows = int(
                        (
                            await session.execute(
                                text(f"SELECT count(*) FROM {table} t WHERE {condition}"),  # noqa: S608
                                values,
                            )
                        ).scalar_one()
                    )
                report.complete = True
                continue
            delete = text(
                f"DELETE FROM {table} WHERE id IN (SELECT t.id FROM {table} t "  # noqa: S608
                f"WHERE {condition} LIMIT :batch FOR UPDATE OF t SKIP LOCKED)"
            )
            while self.clock() - started < self.settings.retention_max_seconds:
                async with self.database.transaction() as session:
                    outcome = await session.execute(
                        delete, {**values, "batch": self.settings.retention_batch_rows}
                    )
                deleted = int(getattr(outcome, "rowcount", 0) or 0)
                report.rows += deleted
                report.batches += 1
                if not deleted or deleted < self.settings.retention_batch_rows:
                    report.complete = True
                    break
            if not report.complete:
                break  # out of time; later tables would only find rows still referenced
        result = {
            "dry_run": dry_run,
            "now": now.isoformat(),
            "protected": {str(k): v.isoformat() for k, v in sorted(protected.items())},
            "tables": [report.as_dict() for report in reports],
            "complete": all(report.complete for report in reports) and len(reports) == len(TARGETS),
            "seconds": round(self.clock() - started, 3),
        }
        logger.info(
            "retention pass finished",
            extra={
                "action": "retention_dry_run" if dry_run else "retention_run",
                "latency_ms": round(result["seconds"] * 1000, 1),
            },
        )
        return result
