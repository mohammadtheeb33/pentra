"""Threats and their security event membership. Repositories never commit.

A threat's host, ``first_seen``, ``last_seen`` and ``event_count`` are derived from its
stored events, never supplied: the host is the first event's, the times are the event
times (``min(timestamp, received_at)``, the same clamp the features use, so a forged
future timestamp cannot stretch a threat), and the count is the number of linked events.
Adding events locks the threat row first, so additions to one threat serialize; the
aggregates are updated relative to the links actually inserted, so the count always
equals the number of links.
"""

from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from datetime import datetime
from typing import Any
from uuid import UUID

from sqlalchemy import ColumnElement, Select, func, select, tuple_, update
from sqlalchemy.dialects.postgresql import insert

from packages.database.ids import uuid7
from packages.database.models import (
    ClusterRecord,
    SecurityEventRecord,
    ThreatEventRecord,
    ThreatRecord,
)
from packages.database.repositories.security_events import DEFAULT_QUERY_LIMIT, MAX_QUERY_LIMIT
from packages.database.repository import Repository
from packages.threats import (
    MAX_EVENTS_PER_REQUEST,
    PageCursor,
    Threat,
    ThreatCreate,
    ThreatEventNotFoundError,
    ThreatIntegrityError,
    ThreatNotFoundError,
    ThreatSeverity,
    ThreatStatus,
    ThreatUpdate,
)


@dataclass(frozen=True, slots=True)
class ThreatEventsAdded:
    """Outcome of linking events, in request order.

    Attributes:
        added: Events linked by this call.
        already_linked: Events that already belonged to the threat.
    """

    added: tuple[UUID, ...]
    already_linked: tuple[UUID, ...]


def snapshot(row: ThreatRecord) -> Threat:
    """The validated contract of a stored threat."""
    return Threat(
        id=row.id,
        first_event_id=row.first_event_id,
        host_id=row.host_id,
        threat_type=row.threat_type,
        status=ThreatStatus(row.status),
        severity=ThreatSeverity(row.severity),
        anomaly_score=row.anomaly_score,
        confidence=row.confidence,
        first_seen=row.first_seen,
        last_seen=row.last_seen,
        event_count=row.event_count,
        cluster_id=row.cluster_id,
        known_threat=row.known_threat,
        metadata=row.metadata_json,
        created_at=row.created_at,
        updated_at=row.updated_at,
    )


def threat_cursor(threat: Threat) -> PageCursor:
    """The cursor positioned after ``threat`` (the last of a page of threats)."""
    return PageCursor(at=threat.last_seen, id=threat.id)


def event_cursor(event: SecurityEventRecord) -> PageCursor:
    """The cursor positioned after ``event`` (the last of a page of a threat's events)."""
    return PageCursor(at=event.timestamp, id=event.id)


def _event_time() -> ColumnElement[datetime]:
    return func.least(SecurityEventRecord.timestamp, SecurityEventRecord.received_at)


def _check_limit(limit: int) -> None:
    if not 1 <= limit <= MAX_QUERY_LIMIT:
        raise ValueError(f"limit must be between 1 and {MAX_QUERY_LIMIT}")


_COLUMNS = {"metadata": "metadata_json"}


class ThreatRepository(Repository[ThreatRecord]):
    """Create, read, update and grow threats inside the caller's transaction."""

    model = ThreatRecord

    async def create(self, request: ThreatCreate) -> Threat:
        """Open a threat from its first stored event, and link that event.

        Raises:
            ThreatEventNotFoundError: The first event is not stored.
            ThreatIntegrityError: The first event is not attributed to a host, or the
                cluster does not exist.
        """
        request = ThreatCreate.model_validate(request.model_dump())
        await self._require_cluster(request.cluster_id)
        source = (
            await self.session.execute(
                select(SecurityEventRecord.host_id, _event_time()).where(
                    SecurityEventRecord.event_id == request.first_event_id
                )
            )
        ).one_or_none()
        if source is None:
            raise ThreatEventNotFoundError("the first event of the threat is not stored")
        host_id, seen = source
        if host_id is None:
            raise ThreatIntegrityError("the first event of a threat must name its host")
        threat_id = uuid7()
        await self.session.execute(
            insert(ThreatRecord).values(
                id=threat_id,
                first_event_id=request.first_event_id,
                host_id=host_id,
                threat_type=request.threat_type,
                status=ThreatStatus.OPEN.value,
                severity=request.severity.value,
                anomaly_score=request.anomaly_score,
                confidence=request.confidence,
                first_seen=seen,
                last_seen=seen,
                event_count=1,
                cluster_id=request.cluster_id,
                known_threat=request.known_threat,
                metadata_json=request.metadata,
            )
        )
        await self.session.execute(
            insert(ThreatEventRecord).values(threat_id=threat_id, event_id=request.first_event_id)
        )
        return await self._require(threat_id)

    async def find(self, threat_id: UUID) -> Threat | None:
        """The threat with ``threat_id``, if any."""
        row = await self.session.scalar(self._fresh(ThreatRecord.id == threat_id))
        return None if row is None else snapshot(row)

    async def list_threats(
        self,
        *,
        statuses: Iterable[ThreatStatus] | None = None,
        host_id: str | None = None,
        known_threat: bool | None = None,
        limit: int = DEFAULT_QUERY_LIMIT,
        after: PageCursor | None = None,
    ) -> list[Threat]:
        """Threats, most recently seen first, optionally filtered.

        Pass ``after=threat_cursor(page[-1])`` to read the next page.
        """
        _check_limit(limit)
        statement = select(ThreatRecord)
        if statuses is not None:
            wanted = sorted({ThreatStatus(status).value for status in statuses})
            if not wanted:
                return []
            statement = statement.where(ThreatRecord.status.in_(wanted))
        if host_id is not None:
            statement = statement.where(ThreatRecord.host_id == host_id)
        if known_threat is not None:
            statement = statement.where(ThreatRecord.known_threat.is_(known_threat))
        if after is not None:
            statement = statement.where(
                tuple_(ThreatRecord.last_seen, ThreatRecord.id) < tuple_(after.at, after.id)
            )
        statement = statement.order_by(ThreatRecord.last_seen.desc(), ThreatRecord.id.desc())
        rows = await self.session.scalars(
            statement.limit(limit).execution_options(populate_existing=True)
        )
        return [snapshot(row) for row in rows]

    async def add_events(self, threat_id: UUID, event_ids: Sequence[UUID]) -> ThreatEventsAdded:
        """Link stored events to the threat and extend its aggregates.

        Events already linked are reported, not duplicated. Either every event is
        linked or, when one is not stored, nothing is.

        Raises:
            ThreatNotFoundError: No threat has ``threat_id``.
            ThreatEventNotFoundError: At least one event is not stored.
            ValueError: No events, or more than ``MAX_EVENTS_PER_REQUEST``.
        """
        wanted = tuple(dict.fromkeys(event_ids))
        if not 1 <= len(wanted) <= MAX_EVENTS_PER_REQUEST:
            raise ValueError(f"link between 1 and {MAX_EVENTS_PER_REQUEST} events at a time")
        locked = await self.session.scalar(
            select(ThreatRecord.id).where(ThreatRecord.id == threat_id).with_for_update()
        )
        if locked is None:
            raise ThreatNotFoundError("no such threat")
        stored = await self.session.execute(
            select(SecurityEventRecord.event_id, _event_time()).where(
                SecurityEventRecord.event_id.in_(wanted)
            )
        )
        times: dict[UUID, datetime] = {row[0]: row[1] for row in stored.all()}
        missing = sum(event_id not in times for event_id in wanted)
        if missing:
            raise ThreatEventNotFoundError(f"{missing} of the events to link are not stored")
        inserted = set(
            await self.session.scalars(
                insert(ThreatEventRecord)
                .values([{"threat_id": threat_id, "event_id": event_id} for event_id in wanted])
                .on_conflict_do_nothing()
                .returning(ThreatEventRecord.event_id)
            )
        )
        if inserted:
            new_times = [times[event_id] for event_id in inserted]
            await self.session.execute(
                update(ThreatRecord)
                .where(ThreatRecord.id == threat_id)
                .values(
                    event_count=ThreatRecord.event_count + len(inserted),
                    first_seen=func.least(ThreatRecord.first_seen, min(new_times)),
                    last_seen=func.greatest(ThreatRecord.last_seen, max(new_times)),
                )
            )
        return ThreatEventsAdded(
            added=tuple(event_id for event_id in wanted if event_id in inserted),
            already_linked=tuple(event_id for event_id in wanted if event_id not in inserted),
        )

    async def events(
        self,
        threat_id: UUID,
        *,
        limit: int = DEFAULT_QUERY_LIMIT,
        after: PageCursor | None = None,
    ) -> list[SecurityEventRecord]:
        """The threat's security events, oldest first.

        Pass ``after=event_cursor(page[-1])`` to read the next page.

        Raises:
            ThreatNotFoundError: No threat has ``threat_id``.
        """
        _check_limit(limit)
        await self._require(threat_id)
        statement = (
            select(SecurityEventRecord)
            .join(ThreatEventRecord, ThreatEventRecord.event_id == SecurityEventRecord.event_id)
            .where(ThreatEventRecord.threat_id == threat_id)
        )
        if after is not None:
            statement = statement.where(
                tuple_(SecurityEventRecord.timestamp, SecurityEventRecord.id)
                > tuple_(after.at, after.id)
            )
        statement = statement.order_by(
            SecurityEventRecord.timestamp.asc(), SecurityEventRecord.id.asc()
        ).limit(limit)
        return list(await self.session.scalars(statement))

    async def threats_for_event(
        self, event_id: UUID, *, limit: int = DEFAULT_QUERY_LIMIT
    ) -> list[Threat]:
        """Every threat containing the security event ``event_id``, most recent first."""
        _check_limit(limit)
        rows = await self.session.scalars(
            select(ThreatRecord)
            .join(ThreatEventRecord, ThreatEventRecord.threat_id == ThreatRecord.id)
            .where(ThreatEventRecord.event_id == event_id)
            .order_by(ThreatRecord.last_seen.desc(), ThreatRecord.id.desc())
            .limit(limit)
            .execution_options(populate_existing=True)
        )
        return [snapshot(row) for row in rows]

    async def update_status(self, threat_id: UUID, status: ThreatStatus) -> Threat:
        """Move the threat to ``status``.

        Raises:
            ThreatNotFoundError: No threat has ``threat_id``.
        """
        return await self._update(threat_id, {"status": ThreatStatus(status).value})

    async def update(self, threat_id: UUID, changes: ThreatUpdate) -> Threat:
        """Apply the fields sent in ``changes``.

        Raises:
            ThreatNotFoundError: No threat has ``threat_id``.
            ThreatIntegrityError: The new cluster does not exist.
        """
        checked = ThreatUpdate.model_validate(changes.model_dump(exclude_unset=True))
        if "cluster_id" in checked.model_fields_set:
            await self._require_cluster(checked.cluster_id)
        values: dict[str, Any] = {}
        for name, value in checked.changes().items():
            values[_COLUMNS.get(name, name)] = getattr(value, "value", value)
        return await self._update(threat_id, values)

    async def _update(self, threat_id: UUID, values: dict[str, Any]) -> Threat:
        written = await self.session.scalar(
            update(ThreatRecord)
            .where(ThreatRecord.id == threat_id)
            .values(**values)
            .returning(ThreatRecord.id)
        )
        if written is None:
            raise ThreatNotFoundError("no such threat")
        return await self._require(threat_id)

    async def _require_cluster(self, cluster_id: UUID | None) -> None:
        if cluster_id is not None and await self.session.get(ClusterRecord, cluster_id) is None:
            raise ThreatIntegrityError("the cluster does not exist")

    async def _require(self, threat_id: UUID) -> Threat:
        threat = await self.find(threat_id)
        if threat is None:
            raise ThreatNotFoundError("no such threat")
        return threat

    @staticmethod
    def _fresh(condition: ColumnElement[bool]) -> Select[ThreatRecord]:
        return select(ThreatRecord).where(condition).execution_options(populate_existing=True)
