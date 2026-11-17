"""Recompute stored feature vectors of one feature set from ``security_events``.

docs/PHASE2_DEVELOPMENT_PLAN.md Step 2.10-d. The collection period of a network may have
run under an earlier feature set; this writes the vectors of ``--feature-set`` for every
event received in ``[--since, --until)``, as the feature generator would have:

* per ``(network, host)`` scope (``security_events.network_id``; NULL is the lab), the
  scope's stored events are replayed in receipt order through the same exact rolling
  state (no limit, so every vector is complete), with the history before ``--since``
  that the windows reach;
* vector ids derive from ``(feature set, event_id)`` and inserts skip existing rows, so a
  rerun writes nothing twice; a stored vector that differs from its recomputation is
  counted as a conflict and kept;
* nothing is published to Kafka: these vectors are for training, calibration and
  evaluation, not for a second live detection.

Usage::

    python scripts/backfill_feature_vectors.py --feature-set 4.0
        --since 2026-11-13T00:00:00Z --until 2026-11-20T00:00:00Z [--network-id UUID|lab]
"""

import argparse
import asyncio
import logging
import sys
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import datetime, timedelta
from uuid import UUID

from sqlalchemy import select
from sqlalchemy.exc import SQLAlchemyError

from packages.config import AppSettings, ConfigurationError, DatabaseSettings, load_settings
from packages.database import Database
from packages.database.models import SecurityEventRecord
from packages.database.repositories import (
    LAB_SCOPE,
    EventCursor,
    FeatureVectorRepository,
    NetworkScope,
    SecurityEventRepository,
)
from packages.events.canonical import AnyCanonicalEvent, CanonicalEventError
from packages.features import (
    FEATURE_SET_VERSIONS,
    MAX_AGGREGATION_WINDOW,
    EventFeatureVector,
    EventRecord,
    HostFeatureState,
    ObservationPoint,
)
from packages.observability import configure_logging

logger = logging.getLogger("adis.backfill")
PAGE = 1_000
WRITE_BATCH = 500


class BackfillSettings(AppSettings, DatabaseSettings):
    """The backfill reads events and writes vectors: the database only."""


@dataclass(slots=True)
class Totals:
    """What one run did."""

    scopes: int = 0
    events: int = 0
    inserted: int = 0
    existing: int = 0
    conflicts: int = 0


def _aware(value: str) -> datetime:
    moment = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if moment.tzinfo is None:
        raise argparse.ArgumentTypeError("timestamps need a time zone (for example Z)")
    return moment


def _scope(value: str) -> NetworkScope:
    return LAB_SCOPE if value == "lab" else NetworkScope(UUID(value))


async def _scopes(
    database: Database, since: datetime, until: datetime, only: NetworkScope | None
) -> list[tuple[UUID | None, str]]:
    statement = (
        select(SecurityEventRecord.network_id, SecurityEventRecord.host_id)
        .distinct()
        .where(
            SecurityEventRecord.received_at >= since,
            SecurityEventRecord.received_at < until,
            SecurityEventRecord.host_id.is_not(None),
        )
    )
    if only is not None:
        statement = statement.where(only.condition(SecurityEventRecord.network_id))
    async with database.session() as session:
        rows = (await session.execute(statement)).all()
    scopes: list[tuple[UUID | None, str]] = [(row[0], str(row[1])) for row in rows]
    return sorted(scopes, key=lambda scope: (str(scope[0]), scope[1]))


async def _history(
    database: Database, scope: NetworkScope, host_id: str, since: datetime, until: datetime
) -> list[AnyCanonicalEvent]:
    """The scope's events from ``since`` (event time), received before ``until``."""
    events: list[AnyCanonicalEvent] = []
    after: EventCursor | None = None
    async with database.session() as session:
        repository = SecurityEventRepository(session)
        while True:
            page = await repository.find_host_history(
                host_id,
                since=since,
                received_until=until - timedelta(microseconds=1),
                limit=PAGE,
                after=after,
                scope=scope,
            )
            for row in page:
                try:
                    events.append(row.to_canonical())
                except CanonicalEventError:
                    continue  # not a canonical event of the current schema: no features
            if len(page) < PAGE:
                return events
            after = EventCursor.after_record(page[-1])


def recompute(
    events: Sequence[AnyCanonicalEvent],
    *,
    host_id: str,
    since: datetime,
    until: datetime,
    feature_set_version: str,
) -> list[EventFeatureVector]:
    """Vectors of the events received in ``[since, until)``, in receipt order (exact)."""
    state = HostFeatureState(
        host_id,
        complete_since=since - MAX_AGGREGATION_WINDOW,
        feature_set_version=feature_set_version,
    )
    vectors = []
    for event in sorted(events, key=lambda e: (e.received_at, e.event_id)):
        state.add(EventRecord.of(event))
        if since <= event.received_at < until and event.host_id == host_id:
            vector = state.vector(ObservationPoint.for_event(event))
            vectors.append(EventFeatureVector.from_vector(event.event_id, vector))
    return vectors


async def backfill(
    database: Database,
    *,
    feature_set_version: str,
    since: datetime,
    until: datetime,
    only: NetworkScope | None = None,
) -> Totals:
    """Write the vectors of every scope with events received in ``[since, until)``."""
    totals = Totals()
    for network_id, host_id in await _scopes(database, since, until, only):
        scope = NetworkScope(network_id)
        events = await _history(
            database, scope, host_id, since - MAX_AGGREGATION_WINDOW - timedelta(minutes=5), until
        )
        vectors = recompute(
            events,
            host_id=host_id,
            since=since,
            until=until,
            feature_set_version=feature_set_version,
        )
        totals.scopes += 1
        totals.events += len(vectors)
        for start in range(0, len(vectors), WRITE_BATCH):
            batch = vectors[start : start + WRITE_BATCH]
            async with database.transaction() as session:
                repository = FeatureVectorRepository(session)
                result = await repository.store_vectors(
                    batch, {vector.id: network_id for vector in batch}
                )
                stored = await repository.find_features(result.existing)
            by_id = {vector.id: vector for vector in batch}
            totals.inserted += len(result.inserted)
            totals.existing += len(result.existing)
            totals.conflicts += sum(
                1 for vector_id, features in stored.items() if features != by_id[vector_id].features
            )
        logger.info(
            "scope backfilled",
            extra={
                "action": "feature_backfill_scope",
                "host_id": host_id,
                "network_id": None if network_id is None else str(network_id),
                "vectors": len(vectors),
            },
        )
    return totals


def main(argv: Sequence[str] | None = None) -> int:
    """Parse arguments and run; returns a process exit code."""
    parser = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
    parser.add_argument("--feature-set", required=True, choices=FEATURE_SET_VERSIONS)
    parser.add_argument("--since", type=_aware, required=True)
    parser.add_argument("--until", type=_aware, required=True)
    parser.add_argument("--network-id", type=_scope, default=None, help="a network UUID or lab")
    args = parser.parse_args(argv)
    if not args.since < args.until:
        parser.error("--since must be before --until")
    try:
        settings = load_settings(BackfillSettings)
        configure_logging(settings)
        totals = asyncio.run(_run(settings, args))
    except (ConfigurationError, ValueError, OSError, SQLAlchemyError) as error:
        logger.error(
            "feature backfill failed",
            extra={"action": "feature_backfill_failed", "error_type": type(error).__name__},
        )
        return 2
    logger.info(
        "feature backfill finished", extra={"action": "feature_backfill_done", **vars(totals)}
    )
    return 0


async def _run(settings: BackfillSettings, args: argparse.Namespace) -> Totals:
    async with Database.from_settings(settings, application_name=settings.app_name) as database:
        return await backfill(
            database,
            feature_set_version=args.feature_set,
            since=args.since,
            until=args.until,
            only=args.network_id,
        )


if __name__ == "__main__":
    sys.exit(main())
