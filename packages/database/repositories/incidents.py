"""Applying the incident plan of packages/fusion/incidents.py inside fusion's transaction.

Idempotent by construction: nothing is counted (an incident's results are its activities'
members), spans only widen (``first_seen`` down, ``last_seen`` and ``max_level`` up), and
membership is a primary key, so a replayed save changes nothing. Concurrent workers on
one ``(network, entity)`` are serialized by a transaction-scoped advisory lock; the
partial unique indexes are the independent guard.
"""

import hashlib
from dataclasses import dataclass
from datetime import datetime
from uuid import UUID

from sqlalchemy import select, text
from sqlalchemy.dialects.postgresql import insert

from packages.database.models import (
    DetectionActivityMemberRecord,
    DetectionActivityRecord,
    DetectionIncidentRecord,
)
from packages.database.repositories.network_scope import NetworkScope
from packages.database.repository import Repository
from packages.fusion.incidents import BehaviorClass, IncidentPolicy, OpenSpan, plan
from packages.fusion.levels import DETECTION_LEVELS, DetectionLevel


@dataclass(frozen=True, slots=True)
class IncidentInput:
    """What one alerting result contributes."""

    network_id: UUID | None
    entity: str
    observed_at: datetime
    level: DetectionLevel
    classes: tuple[BehaviorClass, ...]
    anomaly_result_id: UUID


def _higher(first: str, second: str) -> str:
    """The more severe of two stored levels."""
    order: list[str] = list(DETECTION_LEVELS)
    return first if order.index(first) >= order.index(second) else second


class IncidentRepository(Repository[DetectionIncidentRecord]):
    """Incidents, activities and their members."""

    model = DetectionIncidentRecord

    async def _lock(self, network_id: UUID | None, entity: str) -> None:
        digest = hashlib.sha256(f"adis/incidents/{network_id}/{entity}".encode()).digest()
        lock_id = int.from_bytes(digest[:8], byteorder="big", signed=True)
        await self.session.execute(text("SELECT pg_advisory_xact_lock(:id)"), {"id": lock_id})

    async def apply(self, item: IncidentInput, policy: IncidentPolicy) -> UUID:
        """Join or open the incident and an activity per class; returns the incident id."""
        await self._lock(item.network_id, item.entity)
        current = await self.session.scalar(
            select(DetectionIncidentRecord)
            .where(
                NetworkScope(item.network_id).condition(DetectionIncidentRecord.network_id),
                DetectionIncidentRecord.entity == item.entity,
                DetectionIncidentRecord.status == "open",
            )
            .with_for_update()
        )
        step = plan(
            None
            if current is None
            else OpenSpan(current.id, current.first_seen, current.last_seen),
            item.observed_at,
            gap=policy.merge_gap,
            max_duration=policy.max_duration,
            network_id=item.network_id,
            entity=item.entity,
        )
        if current is not None and step.close == current.id:
            await self._close_incident(current, step.close_reason or "gap")
            current = None
        if current is None:
            await self.session.execute(
                insert(DetectionIncidentRecord)
                .values(
                    id=step.id,
                    network_id=item.network_id,
                    entity=item.entity,
                    status="open",
                    first_seen=step.first_seen,
                    last_seen=item.observed_at,
                    max_level=item.level,
                    previous_id=step.previous_id,
                )
                .on_conflict_do_nothing()
            )
            current = await self.session.get(DetectionIncidentRecord, step.id, with_for_update=True)
            if current is None:  # pragma: no cover - the insert or its twin exists
                raise RuntimeError("incident row vanished inside its own transaction")
        current.first_seen = min(current.first_seen, item.observed_at)
        current.last_seen = max(current.last_seen, item.observed_at)
        current.max_level = _higher(current.max_level, item.level)
        for behavior in item.classes:
            await self._join_activity(current.id, behavior, item, policy)
        await self.session.flush()
        return current.id

    async def _join_activity(
        self,
        incident_id: UUID,
        behavior: BehaviorClass,
        item: IncidentInput,
        policy: IncidentPolicy,
    ) -> None:
        current = await self.session.scalar(
            select(DetectionActivityRecord)
            .where(
                DetectionActivityRecord.incident_id == incident_id,
                DetectionActivityRecord.behavior_class == behavior,
                DetectionActivityRecord.status == "open",
            )
            .with_for_update()
        )
        step = plan(
            None
            if current is None
            else OpenSpan(current.id, current.first_seen, current.last_seen),
            item.observed_at,
            gap=policy.activity_merge_gap,
            max_duration=policy.max_duration,
            network_id=item.network_id,
            entity=item.entity,
            kind=f"{incident_id}/{behavior}",
        )
        if current is not None and step.close == current.id:
            current.status, current.closed_reason = "closed", step.close_reason or "gap"
            await self.session.flush()
            current = None
        if current is None:
            await self.session.execute(
                insert(DetectionActivityRecord)
                .values(
                    id=step.id,
                    incident_id=incident_id,
                    behavior_class=behavior,
                    status="open",
                    first_seen=step.first_seen,
                    last_seen=item.observed_at,
                    max_level=item.level,
                    previous_id=step.previous_id,
                )
                .on_conflict_do_nothing()
            )
            current = await self.session.get(DetectionActivityRecord, step.id, with_for_update=True)
            if current is None:  # pragma: no cover
                raise RuntimeError("activity row vanished inside its own transaction")
        current.first_seen = min(current.first_seen, item.observed_at)
        current.last_seen = max(current.last_seen, item.observed_at)
        current.max_level = _higher(current.max_level, item.level)
        await self.session.execute(
            insert(DetectionActivityMemberRecord)
            .values(activity_id=current.id, anomaly_result_id=item.anomaly_result_id)
            .on_conflict_do_nothing()
        )

    async def _close_incident(self, incident: DetectionIncidentRecord, reason: str) -> None:
        incident.status, incident.closed_reason = "closed", reason
        activities = (
            await self.session.scalars(
                select(DetectionActivityRecord).where(
                    DetectionActivityRecord.incident_id == incident.id,
                    DetectionActivityRecord.status == "open",
                )
            )
        ).all()
        for activity in activities:
            activity.status, activity.closed_reason = "closed", reason
        await self.session.flush()
