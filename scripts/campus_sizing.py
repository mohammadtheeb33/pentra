"""Measure one day of a network's telemetry and decide whether the disk can hold it.

docs/PHASE2_DEVELOPMENT_PLAN.md Step 2.17-6 / 2.18. Run after the first 24 hours of
collection. It reads, from the database:

* the network's events received in the last ``--hours`` (default 24): the count, the mean
  rate and the busiest minute;
* the stored bytes per event: the total size (tables, indexes, TOAST) of the tables an
  event fans out to (``security_events``, ``feature_vectors``, ``anomaly_results`` and
  their links), divided by the number of stored events.

and projects the space the retention periods need::

    events_per_day * bytes_per_event * RETENTION_RAW_EVENTS_DAYS

The decision is ``ok`` when that is at most ``--share`` (default 0.6) of ``--disk-bytes``,
else ``reduce_retention_or_grow_disk``. It prints one JSON document and changes nothing.

Usage::

    python scripts/campus_sizing.py --network-id UUID --disk-bytes 1000000000000
"""

import argparse
import asyncio
import json
import logging
import sys
from collections.abc import Sequence
from dataclasses import asdict, dataclass
from typing import Any, Final
from uuid import UUID

from sqlalchemy import text
from sqlalchemy.exc import SQLAlchemyError

from packages.config import (
    AppSettings,
    ConfigurationError,
    DatabaseSettings,
    RetentionSettings,
    load_settings,
)
from packages.database import Database
from packages.observability import configure_logging

logger = logging.getLogger("adis.campus_sizing")

TABLES: Final = (
    "security_events",
    "feature_vectors",
    "anomaly_results",
    "detection_activity_members",
    "threat_events",
)
"""Tables whose size grows with the number of events."""


class SizingSettings(AppSettings, DatabaseSettings, RetentionSettings):
    """Database access and the retention periods the projection uses."""


@dataclass(frozen=True, slots=True)
class Measurement:
    """One window of a network's telemetry."""

    hours: float
    events: int
    peak_events_per_minute: int
    stored_bytes: int
    stored_events: int


@dataclass(frozen=True, slots=True)
class Projection:
    """What the retention periods need, against the disk."""

    events_per_day: float
    mean_events_per_second: float
    peak_events_per_second: float
    bytes_per_event: float
    retained_days: int
    projected_bytes: float
    budget_bytes: float
    decision: str


def project(
    measured: Measurement, *, retained_days: int, disk_bytes: int, share: float
) -> Projection:
    """Project the space ``retained_days`` of this telemetry needs and decide.

    Raises:
        ValueError: Nothing was measured (no events, or no stored events to size).
    """
    if measured.hours <= 0 or measured.events <= 0:
        raise ValueError("no events in the measured window")
    if measured.stored_events <= 0:
        raise ValueError("no stored events to measure the bytes per event")
    per_day = measured.events * 24 / measured.hours
    per_event = measured.stored_bytes / measured.stored_events
    projected = per_day * per_event * retained_days
    budget = disk_bytes * share
    return Projection(
        events_per_day=round(per_day, 1),
        mean_events_per_second=round(per_day / 86_400, 3),
        peak_events_per_second=round(measured.peak_events_per_minute / 60, 3),
        bytes_per_event=round(per_event, 1),
        retained_days=retained_days,
        projected_bytes=round(projected),
        budget_bytes=round(budget),
        decision="ok" if projected <= budget else "reduce_retention_or_grow_disk",
    )


async def measure(database: Database, network_id: UUID, hours: float) -> Measurement:
    """Count the window's events and size the stored tables (read-only)."""
    async with database.session() as session:
        window = (
            await session.execute(
                text(
                    """
                    SELECT count(*) AS events, COALESCE(max(per_minute), 0) AS peak
                    FROM (
                        SELECT count(*) OVER (PARTITION BY date_trunc('minute', received_at))
                               AS per_minute
                        FROM adis.security_events
                        WHERE network_id = :n
                          AND received_at >= now() - make_interval(secs => :s)
                    ) minutes
                    """
                ),
                {"n": network_id, "s": hours * 3_600},
            )
        ).one()
        sizes: int = (
            await session.execute(
                text(
                    "SELECT COALESCE(sum(pg_total_relation_size(c.oid)), 0) FROM pg_class c "
                    "JOIN pg_namespace n ON n.oid = c.relnamespace "
                    "WHERE n.nspname = 'adis' AND c.relkind = 'r' AND c.relname = ANY(:t)"
                ),
                {"t": list(TABLES)},
            )
        ).scalar_one()
        stored: int = (
            await session.execute(text("SELECT count(*) FROM adis.security_events"))
        ).scalar_one()
    return Measurement(hours, int(window.events), int(window.peak), int(sizes), int(stored))


def main(argv: Sequence[str] | None = None) -> int:
    """Parse arguments, measure, print the projection; returns a process exit code."""
    parser = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
    parser.add_argument("--network-id", type=UUID, required=True)
    parser.add_argument("--disk-bytes", type=int, required=True)
    parser.add_argument("--hours", type=float, default=24.0)
    parser.add_argument("--share", type=float, default=0.6)
    args = parser.parse_args(argv)
    if not 0 < args.share <= 1 or args.disk_bytes <= 0 or args.hours <= 0:
        parser.error("--share must be in (0, 1]; --disk-bytes and --hours positive")
    try:
        settings = load_settings(SizingSettings)
        configure_logging(settings)
        report = asyncio.run(_run(settings, args))
    except (ConfigurationError, ValueError, OSError, SQLAlchemyError) as error:
        logger.error(
            "campus sizing failed",
            extra={"action": "campus_sizing_failed", "error_type": type(error).__name__},
        )
        sys.stderr.write(f"{type(error).__name__}: {error}\n")
        return 2
    sys.stdout.write(json.dumps(report, indent=2) + "\n")
    return 0


async def _run(settings: SizingSettings, args: argparse.Namespace) -> dict[str, Any]:
    async with Database.from_settings(settings, application_name=settings.app_name) as database:
        measured = await measure(database, args.network_id, args.hours)
    projection = project(
        measured,
        retained_days=settings.retention_raw_events_days,
        disk_bytes=args.disk_bytes,
        share=args.share,
    )
    return {"measured": asdict(measured), "projection": asdict(projection)}


if __name__ == "__main__":
    sys.exit(main())
