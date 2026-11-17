"""Detection context entries and sensor gaps in PostgreSQL (Step 2.21-e, 2.21-f).

:class:`ContextStore` executes the ``manage_context_entry`` control job and serves fusion
the entries of a network; :class:`SensorHealth` opens and closes ``SILENT`` gaps of the
entity-scoped networks whose sensor stopped delivering. Both only run inside the control
worker or fusion, each in its own transactions.
"""

import logging
from datetime import UTC, datetime, timedelta
from ipaddress import ip_address
from typing import Any, Final, cast
from uuid import UUID, uuid4

from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError

from packages.control.contracts import ContextEntryParams
from packages.database.database import Database
from packages.database.models import (
    DetectionContextEntryRecord,
    NetworkProfileRecord,
    SecurityEventRecord,
    SensorGapRecord,
)
from packages.features.entity import EntityScope
from packages.fusion.context import MAX_CONTEXT_DAYS, ContextEntry, TargetScope
from packages.fusion.incidents import BehaviorClass

logger = logging.getLogger(__name__)

MAX_ENTRIES: Final = 2_000
"""Entries of one network fusion reads at most (expired over a day ago are not read)."""
RECENTLY_EXPIRED: Final = timedelta(days=1)
"""Late windows are still decided under entries that expired since."""


class ContextError(RuntimeError):
    """The request cannot be applied; the message says why (no input is quoted)."""


def entry_of(row: DetectionContextEntryRecord) -> ContextEntry:
    """The pure entry of a stored row."""
    return ContextEntry(
        id=row.id,
        entity=row.entity,
        evidence_class=cast(BehaviorClass, row.evidence_class),
        target_scope=cast(TargetScope, row.target_scope),
        created_at=row.created_at,
        expires_at=row.expires_at,
        revoked_at=row.revoked_at,
    )


class ContextStore:
    """Applies context requests and reads a network's entries."""

    def __init__(self, database: Database) -> None:
        self._database = database

    async def apply(
        self,
        params: ContextEntryParams,
        *,
        actor: str,
        reason: str,
        now: datetime | None = None,
    ) -> dict[str, Any]:
        """Create, extend or revoke one entry; returns what changed.

        `reason` is the request's written justification, stored with a new entry.

        Raises:
            ContextError: Unknown network or entry, an entity outside the network's ranges,
                an expiry outside 180 days of creation, or a revoked entry.
        """
        moment = now or datetime.now(UTC)
        async with self._database.transaction() as session:
            profile = await session.get(NetworkProfileRecord, params.network_id)
            if profile is None or profile.status != "active":
                raise ContextError("network not found or archived")
            if params.action == "create":
                if params.entity is None or params.expires_at is None:  # pragma: no cover
                    raise ContextError("incomplete request")
                if profile.scope_mode != "entity":
                    raise ContextError("context entries need a network detected per entity")
                try:
                    address = ip_address(params.entity.removeprefix("ip:"))
                except ValueError:
                    raise ContextError("the entity is not an address") from None
                if not EntityScope.of(profile.cidrs).internal(address):
                    raise ContextError("the entity is outside the network's ranges")
                if not moment < params.expires_at <= moment + timedelta(days=MAX_CONTEXT_DAYS):
                    raise ContextError("an entry expires within 180 days of its creation")
                row = DetectionContextEntryRecord(
                    id=uuid4(),
                    network_id=params.network_id,
                    entity=f"ip:{address}",
                    evidence_class=params.evidence_class,
                    target_scope=params.target_scope,
                    owner=params.owner,
                    reason=reason,
                    created_by=actor,
                    created_at=moment,
                    expires_at=params.expires_at,
                )
                session.add(row)
                await session.flush()
                return {"entry_id": str(row.id), "action": "create", "entity": row.entity}
            row_or_none = await session.get(
                DetectionContextEntryRecord, params.entry_id, with_for_update=True
            )
            if row_or_none is None or row_or_none.network_id != params.network_id:
                raise ContextError("entry not found in this network")
            row = row_or_none
            if row.revoked_at is not None:
                raise ContextError("the entry is revoked")
            if params.action == "extend":
                expires = params.expires_at
                if expires is None or not (
                    moment < expires <= row.created_at + timedelta(days=MAX_CONTEXT_DAYS)
                ):
                    raise ContextError("an entry expires within 180 days of its creation")
                previous = row.expires_at
                row.expires_at = expires
                await session.flush()
                return {
                    "entry_id": str(row.id),
                    "action": "extend",
                    "previous_expires_at": previous.isoformat(),
                    "expires_at": expires.isoformat(),
                }
            row.revoked_at = moment
            row.revoked_by = actor
            await session.flush()
            return {"entry_id": str(row.id), "action": "revoke", "revoked_at": moment.isoformat()}

    async def entries(self, network_id: UUID, *, now: datetime | None = None) -> list[ContextEntry]:
        """The network's entries that are active or expired within the last day."""
        since = (now or datetime.now(UTC)) - RECENTLY_EXPIRED
        async with self._database.read_only() as session:
            rows = (
                await session.scalars(
                    select(DetectionContextEntryRecord)
                    .where(
                        DetectionContextEntryRecord.network_id == network_id,
                        DetectionContextEntryRecord.expires_at > since,
                    )
                    .order_by(DetectionContextEntryRecord.created_at)
                    .limit(MAX_ENTRIES)
                )
            ).all()
        return [entry_of(row) for row in rows]


class SensorHealth:
    """Opens a ``SILENT`` gap when an entity-scoped network's sensor stops, closes it after.

    A network whose sensor never delivered has no gap (it has not started). The silence is
    measured on event time (the newest event's ``timestamp``, read through the
    ``(network_id, timestamp)`` index); a flow exporter's active timeout delays it by up to
    a minute, well below the threshold.
    """

    def __init__(self, database: Database, *, silent_seconds: float) -> None:
        if silent_seconds <= 0:
            raise ValueError("silent_seconds must be positive")
        self._database = database
        self._silent = timedelta(seconds=silent_seconds)

    async def check(self, now: datetime | None = None) -> dict[str, list[str]]:
        """One pass over every active entity-scoped network: gaps opened and closed."""
        moment = now or datetime.now(UTC)
        opened: list[str] = []
        closed: list[str] = []
        async with self._database.transaction() as session:
            networks = list(
                await session.scalars(
                    select(NetworkProfileRecord.id).where(
                        NetworkProfileRecord.scope_mode == "entity",
                        NetworkProfileRecord.status == "active",
                    )
                )
            )
            for network_id in networks:
                latest = await session.scalar(
                    select(func.max(SecurityEventRecord.timestamp)).where(
                        SecurityEventRecord.network_id == network_id
                    )
                )
                if latest is None:
                    continue
                gap = await session.scalar(
                    select(SensorGapRecord).where(
                        SensorGapRecord.network_id == network_id,
                        SensorGapRecord.reason == "SILENT",
                        SensorGapRecord.ended_at.is_(None),
                    )
                )
                silent = moment - latest > self._silent
                if silent and gap is None:
                    session.add(
                        SensorGapRecord(
                            id=uuid4(),
                            network_id=network_id,
                            reason="SILENT",
                            started_at=latest,
                            details={"detected_at": moment.isoformat()},
                        )
                    )
                    opened.append(str(network_id))
                    logger.warning(
                        "network sensor silent: detection capability reduced",
                        extra={
                            "action": "detection_capability_reduced",
                            "reason": "SILENT",
                            "network_id": str(network_id),
                            "silent_seconds": round((moment - latest).total_seconds()),
                        },
                    )
                elif not silent and gap is not None:
                    resumed = await session.scalar(
                        select(func.min(SecurityEventRecord.timestamp)).where(
                            SecurityEventRecord.network_id == network_id,
                            SecurityEventRecord.timestamp > gap.started_at,
                        )
                    )
                    gap.ended_at = max(gap.started_at, resumed or latest)
                    closed.append(str(network_id))
                    logger.info(
                        "network sensor delivering again",
                        extra={
                            "action": "detection_capability_restored",
                            "reason": "SILENT",
                            "network_id": str(network_id),
                        },
                    )
            try:
                await session.flush()
            except IntegrityError:  # another worker opened it first: theirs stands
                raise ContextError("a concurrent sensor check opened the same gap") from None
        return {"opened": opened, "closed": closed}
