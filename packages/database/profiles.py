"""Daily entity profiles: the build job and the snapshots the feature generator reads.

docs/PHASE2_UNIVERSITY_PLAN.md Step 2.20-d, :mod:`packages.features.profiles`. A
``build_profiles`` job builds one network's profiles of one closed day from
``security_events`` (each flow oriented and seen by its internal endpoints, as the feature
generator sees it), stores them in ``entity_daily_profiles`` and records the day in
``profile_snapshots``. The snapshot of a day is the union of the daily profiles of its 14
days; it is ready for vectors known from its ``built_at``.

A built day is never rebuilt: vectors computed since read it, and a later rebuild would
make them irreproducible. Only an entity-scoped network has profiles.
"""

import logging
from collections.abc import AsyncIterator, Sequence
from datetime import date, datetime
from typing import Any, Final
from uuid import UUID

from sqlalchemy import and_, delete, func, or_, select
from sqlalchemy.dialects.postgresql import insert

from packages.database.database import Database
from packages.database.models import (
    EntityDailyProfileRecord,
    NetworkProfileRecord,
    ProfileSnapshotRecord,
    SecurityEventRecord,
)
from packages.events.canonical import CanonicalEventError
from packages.features.entity import EntityScope
from packages.features.profiles import (
    ONE_DAY,
    PROFILE_RECEIPT_GRACE,
    DailyProfile,
    DailyProfileBuilder,
    ProfileSnapshot,
    combine,
    day_start,
    profiles_checksum,
    snapshot_days,
)
from packages.features.windows import flow_records

logger = logging.getLogger(__name__)

PAGE_SIZE: Final = 5_000
INSERT_BATCH: Final = 500


class ProfileError(RuntimeError):
    """The day cannot be built: not an entity-scoped network, or already built."""


def closed_day(now: datetime) -> date:
    """The latest day whose profile can be built at ``now`` (its receipt grace is over)."""
    return (now - PROFILE_RECEIPT_GRACE).date() - ONE_DAY


class ProfileStore:
    """Builds daily profiles and reads snapshots (one database per instance)."""

    def __init__(self, database: Database, *, page_size: int = PAGE_SIZE) -> None:
        self._database = database
        self._page_size = page_size

    async def _scope(self, network_id: UUID) -> EntityScope:
        async with self._database.session() as session:
            profile = await session.get(NetworkProfileRecord, network_id)
        if profile is None:
            raise ProfileError("network not found")
        if profile.scope_mode != "entity":
            raise ProfileError("the network is not detected per entity; it has no profiles")
        return EntityScope.of(profile.cidrs)

    async def build_day(self, network_id: UUID, day: date) -> dict[str, Any]:
        """Build and store the network's profiles of ``day``; returns a summary.

        Raises:
            ProfileError: Not an entity-scoped network, or the day is already built.
        """
        scope = await self._scope(network_id)
        async with self._database.session() as session:
            built = await session.get(ProfileSnapshotRecord, (network_id, day))
        if built is not None:
            raise ProfileError(f"the profiles of {day.isoformat()} are already built")
        builder = DailyProfileBuilder(day)
        records = skipped = 0
        start = day_start(day)
        async for row in self._events(network_id, start, start + ONE_DAY + PROFILE_RECEIPT_GRACE):
            try:
                event = row.to_canonical()
            except CanonicalEventError:
                skipped += 1
                continue
            for entity, record in flow_records(event, scope):
                records += builder.add(entity, record)
        profiles = builder.build()
        checksum = profiles_checksum(profiles.values())
        covered = await self._store(network_id, day, list(profiles.values()), checksum)
        summary = {
            "network_id": str(network_id),
            "day": day.isoformat(),
            "entities": len(profiles),
            "records": records,
            "skipped_rows": skipped,
            "days_covered": covered,
            "checksum": checksum,
        }
        logger.info("daily entity profiles built", extra={"action": "profiles_built", **summary})
        return summary

    async def _events(
        self, network_id: UUID, start: datetime, received_before: datetime
    ) -> AsyncIterator[SecurityEventRecord]:
        """The network's stored events of the day, in pages keyed on ``(timestamp, id)``."""
        after: tuple[datetime, UUID] | None = None
        while True:
            statement = (
                select(SecurityEventRecord)
                .where(
                    SecurityEventRecord.network_id == network_id,
                    SecurityEventRecord.timestamp >= start,
                    SecurityEventRecord.received_at >= start,
                    SecurityEventRecord.received_at < received_before,
                )
                .order_by(SecurityEventRecord.timestamp, SecurityEventRecord.id)
                .limit(self._page_size)
            )
            if after is not None:
                statement = statement.where(
                    or_(
                        SecurityEventRecord.timestamp > after[0],
                        and_(
                            SecurityEventRecord.timestamp == after[0],
                            SecurityEventRecord.id > after[1],
                        ),
                    )
                )
            async with self._database.session() as session:
                page = list((await session.scalars(statement)).all())
            for row in page:
                yield row
            if len(page) < self._page_size:
                return
            after = (page[-1].timestamp, page[-1].id)

    async def _store(
        self, network_id: UUID, day: date, profiles: Sequence[DailyProfile], checksum: str
    ) -> int:
        """Write the day's profiles and its snapshot row in one transaction; days covered."""
        days = snapshot_days(day)
        async with self._database.transaction() as session:
            await session.execute(
                delete(EntityDailyProfileRecord).where(
                    EntityDailyProfileRecord.network_id == network_id,
                    EntityDailyProfileRecord.day == day,
                )
            )
            rows = [
                {
                    "network_id": network_id,
                    "entity": item.entity,
                    "day": day,
                    "profile": item.to_json(),
                }
                for item in profiles
            ]
            for offset in range(0, len(rows), INSERT_BATCH):
                await session.execute(
                    insert(EntityDailyProfileRecord), rows[offset : offset + INSERT_BATCH]
                )
            earlier = await session.scalar(
                select(func.count()).where(
                    ProfileSnapshotRecord.network_id == network_id,
                    ProfileSnapshotRecord.day.in_(days[:-1]),
                )
            )
            covered = int(earlier or 0) + 1
            await session.execute(
                insert(ProfileSnapshotRecord).values(
                    network_id=network_id,
                    day=day,
                    entities=len(profiles),
                    days_covered=covered,
                    checksum=checksum,
                )
            )
        return covered

    async def snapshot(self, network_id: UUID, day: date) -> ProfileSnapshot | None:
        """The snapshot of ``day``; None while the day is not built."""
        async with self._database.session() as session:
            marker = await session.get(ProfileSnapshotRecord, (network_id, day))
            if marker is None:
                return None
            rows = await session.execute(
                select(
                    EntityDailyProfileRecord.entity,
                    EntityDailyProfileRecord.day,
                    EntityDailyProfileRecord.profile,
                ).where(
                    EntityDailyProfileRecord.network_id == network_id,
                    EntityDailyProfileRecord.day.in_(snapshot_days(day)),
                )
            )
            dailies = [DailyProfile.from_json(entity, at, profile) for entity, at, profile in rows]
        return combine(dailies, day=day, built_at=marker.built_at, days_covered=marker.days_covered)

    async def built(self, network_id: UUID, day: date) -> bool:
        """Whether ``day`` is built for the network."""
        async with self._database.session() as session:
            return await session.get(ProfileSnapshotRecord, (network_id, day)) is not None
