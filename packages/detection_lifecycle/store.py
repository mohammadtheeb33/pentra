"""Database reads of a network's detection lifecycle (Step 2.12), one network per call.

Results are read through their vector (event time ``window_end``) and its event (source
address for the incident entity). Large periods are aggregated in SQL: hourly counts of
vectors per level for the share bounds, and only alerting rows for incident counting.
A level is read from the stored ``v6`` decision: ``full`` is the full path's level (what
the bundle decides, measured in shadow and enforcing alike), ``published`` what the
operator saw.
"""

from collections import Counter
from dataclasses import dataclass
from datetime import UTC, date, datetime, timedelta
from typing import Any, Final, Literal
from typing import cast as typed
from uuid import UUID

from sqlalchemy import ColumnElement, Integer, String, cast, func, select
from sqlalchemy.ext.asyncio import AsyncSession

from packages.database.models import (
    AnomalyResultRecord,
    FeatureVectorRecord,
    NetworkActiveBundleRecord,
    NetworkDetectionEventRecord,
    SecurityEventRecord,
    ThreatRecord,
)
from packages.detection_lifecycle.clean import Period, Slot
from packages.fusion.incidents import entity_of
from packages.fusion.levels import DetectionLevel

LevelPath = Literal["full", "published"]
ALERT_LEVELS: Final[tuple[DetectionLevel, ...]] = ("medium", "high", "critical")
_ALERTING: Final[dict[str, DetectionLevel]] = {level: level for level in ALERT_LEVELS}
CONFIRMED_THREAT_STATUSES = ("contained", "resolved")
"""Threat statuses an analyst sets for a real threat (handled or closed)."""


@dataclass(frozen=True, slots=True)
class HourBlock:
    """One event-time hour of a network's results: vectors and those at each level."""

    hour: datetime
    vectors: int
    medium: int
    high: int
    critical: int

    def at_least(self, level: str) -> int:
        """Vectors at or above ``level`` (medium, high or critical)."""
        count: int = getattr(self, level)
        return count


def _level(path: LevelPath) -> ColumnElement[str]:
    payload = AnomalyResultRecord.payload
    if path == "full":
        return typed(ColumnElement[str], payload["decision"]["full_level"].astext)
    return typed(ColumnElement[str], payload["detection_level"].astext)


def _scope(
    network_id: UUID, bundle_id: UUID | None, since: datetime, until: datetime
) -> list[ColumnElement[bool]]:
    conditions = [
        AnomalyResultRecord.network_id == network_id,
        FeatureVectorRecord.window_end >= since,
        FeatureVectorRecord.window_end < until,
    ]
    if bundle_id is not None:
        conditions.append(
            AnomalyResultRecord.payload["decision"]["bundle_id"].astext == str(bundle_id)
        )
    return conditions


async def data_range(session: AsyncSession, network_id: UUID, feature_set: str) -> dict[str, Any]:
    """The network's complete and incomplete vectors of ``feature_set`` and their span."""
    vector = FeatureVectorRecord
    complete = vector.state_complete.is_(True)
    row = (
        await session.execute(
            select(
                func.count().filter(complete),
                func.count().filter(vector.state_complete.is_(False)),
                func.min(vector.window_end).filter(complete),
                func.max(vector.window_end).filter(complete),
            ).where(vector.network_id == network_id, vector.feature_schema_version == feature_set)
        )
    ).one()
    return {
        "complete": int(row[0] or 0),
        "incomplete": int(row[1] or 0),
        "first": row[2],
        "last": row[3],
    }


async def incomplete_slots(
    session: AsyncSession, network_id: UUID, since: datetime, until: datetime, feature_set: str
) -> dict[Slot, int]:
    """Incomplete vectors of ``[since, until)`` per (weekday, hour, host), in UTC."""
    vector = FeatureVectorRecord
    utc = func.timezone("UTC", vector.window_end)
    weekday = cast(func.extract("isodow", utc), Integer) - 1
    hour = cast(func.extract("hour", utc), Integer)
    rows = await session.execute(
        select(weekday, hour, vector.host_id, func.count())
        .where(
            vector.network_id == network_id,
            vector.feature_schema_version == feature_set,
            vector.state_complete.is_(False),
            vector.window_end >= since,
            vector.window_end < until,
        )
        .group_by(weekday, hour, vector.host_id)
    )
    return {(int(day), int(at), str(host)): int(count) for day, at, host, count in rows}


async def confirmed_threats(
    session: AsyncSession,
    network_id: UUID,
    since: datetime,
    until: datetime,
    margin: timedelta,
) -> list[Period]:
    """Real threats of the network's hosts, widened by ``margin`` after their last event.

    The network is the threat's first event's network.
    """
    rows = await session.execute(
        select(
            ThreatRecord.id, ThreatRecord.host_id, ThreatRecord.first_seen, ThreatRecord.last_seen
        )
        .join(SecurityEventRecord, SecurityEventRecord.event_id == ThreatRecord.first_event_id)
        .where(
            SecurityEventRecord.network_id == network_id,
            ThreatRecord.status.in_(CONFIRMED_THREAT_STATUSES),
            ThreatRecord.last_seen >= since - margin,
            ThreatRecord.first_seen < until,
        )
        .order_by(ThreatRecord.first_seen, ThreatRecord.id)
    )
    return [
        Period(since=first, until=last + margin, host_id=host, label=str(identity))
        for identity, host, first, last in rows
    ]


async def review_list(
    session: AsyncSession, network_id: UUID, since: datetime, until: datetime, *, limit: int = 20
) -> list[dict[str, Any]]:
    """The hours and hosts earlier detectors scored highest: shown for review, never excluded."""
    hour = func.date_trunc("hour", func.timezone("UTC", FeatureVectorRecord.window_end))
    rows = await session.execute(
        select(
            hour,
            FeatureVectorRecord.host_id,
            func.max(AnomalyResultRecord.final_score),
            func.count(),
        )
        .join(FeatureVectorRecord, FeatureVectorRecord.id == AnomalyResultRecord.feature_vector_id)
        .where(*_scope(network_id, None, since, until))
        .group_by(hour, FeatureVectorRecord.host_id)
        .order_by(func.max(AnomalyResultRecord.final_score).desc(), hour)
        .limit(limit)
    )
    return [
        {
            "hour": at.replace(tzinfo=UTC).isoformat(),
            "host_id": host,
            "max_score": float(score),
            "results": int(count),
        }
        for at, host, score, count in rows
    ]


async def hourly_levels(
    session: AsyncSession,
    network_id: UUID,
    since: datetime,
    until: datetime,
    *,
    bundle_id: UUID | None,
    path: LevelPath,
) -> list[HourBlock]:
    """Event-time hours of results and how many reached each alerting level."""
    hour = func.date_trunc("hour", func.timezone("UTC", FeatureVectorRecord.window_end))
    level = _level(path)
    rows = await session.execute(
        select(
            hour,
            func.count(),
            func.count().filter(level.in_(ALERT_LEVELS)),
            func.count().filter(level.in_(ALERT_LEVELS[1:])),
            func.count().filter(level == "critical"),
        )
        .join(FeatureVectorRecord, FeatureVectorRecord.id == AnomalyResultRecord.feature_vector_id)
        .where(*_scope(network_id, bundle_id, since, until))
        .group_by(hour)
        .order_by(hour)
    )
    return [
        HourBlock(
            hour=at.replace(tzinfo=UTC),
            vectors=int(vectors),
            medium=int(medium),
            high=int(high),
            critical=int(critical),
        )
        for at, vectors, medium, high, critical in rows
    ]


async def alerting(
    session: AsyncSession,
    network_id: UUID,
    since: datetime,
    until: datetime,
    *,
    bundle_id: UUID | None,
    path: LevelPath,
) -> list[tuple[datetime, str, DetectionLevel]]:
    """``(window_end, entity, level)`` of results at ``medium`` or above, in event order.

    The entity is fusion's: an entity window's address (Step 2.23: its anchor event's
    source may be the external peer), else the event's source or host.
    """
    level = _level(path)
    rows = await session.execute(
        select(
            FeatureVectorRecord.window_end,
            SecurityEventRecord.src_ip,
            FeatureVectorRecord.host_id,
            level,
            FeatureVectorRecord.window_trigger,
        )
        .select_from(AnomalyResultRecord)
        .join(FeatureVectorRecord, FeatureVectorRecord.id == AnomalyResultRecord.feature_vector_id)
        .join(SecurityEventRecord, SecurityEventRecord.event_id == FeatureVectorRecord.event_id)
        .where(*_scope(network_id, bundle_id, since, until), level.in_(ALERT_LEVELS))
        .order_by(FeatureVectorRecord.window_end, FeatureVectorRecord.id)
    )
    return [
        (
            at,
            host
            if trigger is not None
            else entity_of(None if source is None else str(source), host),
            _ALERTING[value],
        )
        for at, source, host, value, trigger in rows
    ]


async def fusion_versions(
    session: AsyncSession,
    network_id: UUID,
    since: datetime,
    until: datetime,
    *,
    bundle_id: UUID | None,
) -> dict[str, int]:
    """How many results of each fusion version the period holds."""
    rows = await session.execute(
        select(AnomalyResultRecord.fusion_version, func.count())
        .join(FeatureVectorRecord, FeatureVectorRecord.id == AnomalyResultRecord.feature_vector_id)
        .where(*_scope(network_id, bundle_id, since, until))
        .group_by(AnomalyResultRecord.fusion_version)
    )
    return {str(version): int(count) for version, count in rows}


async def contributions(
    session: AsyncSession, network_id: UUID, bundle_id: UUID, since: datetime, until: datetime
) -> dict[UUID, tuple[str | None, dict[str, Any], str, dict[str, Any] | None]]:
    """Per complete vector: its source, detector contributions, fusion version and known view."""
    rows = await session.execute(
        select(
            FeatureVectorRecord.id,
            SecurityEventRecord.src_ip,
            AnomalyResultRecord.payload["detector_results"],
            AnomalyResultRecord.fusion_version,
            AnomalyResultRecord.payload["known"],
        )
        .select_from(AnomalyResultRecord)
        .join(FeatureVectorRecord, FeatureVectorRecord.id == AnomalyResultRecord.feature_vector_id)
        .join(SecurityEventRecord, SecurityEventRecord.event_id == FeatureVectorRecord.event_id)
        .where(
            *_scope(network_id, bundle_id, since, until),
            FeatureVectorRecord.state_complete.is_(True),
        )
    )
    return {
        identity: (
            None if source is None else str(source),
            dict(results),
            str(version),
            None if known is None else dict(known),
        )
        for identity, source, results, version, known in rows
    }


async def journal(
    session: AsyncSession, network_id: UUID, *, actions: tuple[str, ...] | None = None
) -> list[NetworkDetectionEventRecord]:
    """The network's detection journal, oldest first."""
    statement = select(NetworkDetectionEventRecord).where(
        NetworkDetectionEventRecord.network_id == network_id
    )
    if actions is not None:
        statement = statement.where(NetworkDetectionEventRecord.action.in_(actions))
    rows = await session.scalars(
        statement.order_by(NetworkDetectionEventRecord.created_at, NetworkDetectionEventRecord.id)
    )
    return list(rows)


async def activation(session: AsyncSession, network_id: UUID) -> NetworkActiveBundleRecord | None:
    """The network's active bundle row (bundle, activation time, critical gate)."""
    return await session.get(NetworkActiveBundleRecord, network_id)


async def false_positive_verdicts(
    session: AsyncSession, network_id: UUID, since: datetime, until: datetime
) -> dict[date, int]:
    """Threats of the network an analyst marked ``false_positive``, per UTC day last seen."""
    day = cast(func.date(func.timezone("UTC", ThreatRecord.last_seen)), String)
    rows = await session.execute(
        select(day, func.count())
        .join(SecurityEventRecord, SecurityEventRecord.event_id == ThreatRecord.first_event_id)
        .where(
            SecurityEventRecord.network_id == network_id,
            ThreatRecord.status == "false_positive",
            ThreatRecord.last_seen >= since,
            ThreatRecord.last_seen < until,
        )
        .group_by(day)
    )
    return {date.fromisoformat(str(at)): int(count) for at, count in rows}


def daily(values: list[tuple[datetime, int]], start: datetime, days: int) -> list[int]:
    """Counts per day since ``start`` (``days`` entries) from ``(moment, count)`` pairs."""
    counts: Counter[int] = Counter()
    for moment, count in values:
        index = int((moment - start) / timedelta(days=1))
        if 0 <= index < days:
            counts[index] += count
    return [counts[index] for index in range(days)]
