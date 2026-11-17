"""The console's view of a network's detection lifecycle and incidents (Step 2.15).

* ``GET /networks/{id}/detection``: the mode, the active bundle and its members, the
  journal, the current TEST attempt and its last gate evaluation, the data collected and its
  weekday-hour coverage, and each step of the lifecycle as met or not, with why. Changes are
  control jobs (``POST /control/jobs``), never made here.
* ``GET /networks/{id}/incidents`` and ``GET /incidents/{id}``: incidents of ``weighted-mean-v6``
  results with their activities and member results.
* ``POST /incidents/{id}/verdict``: an analyst's verdict (``malicious`` or ``benign``) labels
  the incident's events for the known-threat layer (``event_labels``, source ``analyst``, the
  ``confirmed`` grade); an event already labelled keeps its label. Audited.

One read-only session per request (the Supabase session pool is shared with the pipeline).
"""

from datetime import timedelta
from typing import Annotated, Any, Literal
from uuid import UUID

from fastapi import APIRouter, HTTPException, Query, Request
from pydantic import BaseModel, Field
from sqlalchemy import Integer, cast, func, select
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.ext.asyncio import AsyncSession

from apps.operator_api.app import Space, User, _state
from apps.operator_api.control import _iso, _network
from packages.config import DetectionLifecycleSettings
from packages.control.repository import ControlRepository
from packages.database.models import (
    BUNDLE_MEMBERS,
    AnomalyResultRecord,
    DetectionActivityMemberRecord,
    DetectionActivityRecord,
    DetectionIncidentRecord,
    DetectorBundleRecord,
    EventLabelRecord,
    FeatureVectorRecord,
    ModelVersionRecord,
    NetworkActiveBundleRecord,
    NetworkDetectionEventRecord,
    SecurityEventRecord,
)
from packages.security.authorization import AuthorizationError, authorize

router = APIRouter(prefix="/api/v1/operator", tags=["detection"])
MAX_MEMBERS = 500


class VerdictBody(BaseModel):
    """An analyst's verdict on an incident and why."""

    verdict: Literal["malicious", "benign"]
    reason: str = Field(min_length=10, max_length=1000)


def _event(row: NetworkDetectionEventRecord) -> dict[str, Any]:
    return {
        "action": row.action,
        "from_mode": row.from_mode,
        "to_mode": row.to_mode,
        "bundle_id": None if row.bundle_id is None else str(row.bundle_id),
        "actor": row.actor,
        "reason": row.reason,
        "details": row.details,
        "at": _iso(row.created_at),
    }


async def _members(session: AsyncSession, bundle: DetectorBundleRecord) -> list[dict[str, Any]]:
    ids = {
        family: getattr(bundle, column)
        for column, family in BUNDLE_MEMBERS
        if getattr(bundle, column) is not None
    }
    rows = {
        row.id: row
        for row in await session.scalars(
            select(ModelVersionRecord).where(ModelVersionRecord.id.in_(list(ids.values())))
        )
    }
    return [
        {
            "family": family,
            "model_name": rows[version].model_name,
            "version": rows[version].version,
            "status": rows[version].status,
            "feature_set": rows[version].feature_schema_version,
            "known_eligible": rows[version].metadata_json.get("known_eligible"),
        }
        for family, version in ids.items()
        if version in rows
    ]


def _steps(state: dict[str, Any], settings: DetectionLifecycleSettings) -> list[dict[str, Any]]:
    """Each lifecycle condition, in order, met or not, with the reason."""
    needed = (
        settings.detection_train_days
        + settings.detection_validation_days
        + settings.detection_holdout_days
        + 2 * settings.detection_embargo_seconds / 86_400
    )
    data, bundle, attempt = state["data"], state["bundle"], state["test"]
    verdicts = (attempt or {}).get("verdicts") or {}
    return [
        {
            "key": "data_collected",
            "met": data["days"] >= needed,
            "detail": {"days": round(data["days"], 1), "needed": round(needed, 1)},
        },
        {
            "key": "week_covered",
            "met": data["covered_slots"] == 168,
            "detail": {"covered": data["covered_slots"], "needed": 168},
        },
        {"key": "bundle_active", "met": bundle is not None, "detail": {}},
        {"key": "shadow", "met": state["mode"] in ("shadow", "enforcing"), "detail": {}},
        {
            "key": "calibrated",
            "met": bool(bundle and bundle["calibrated"]),
            "detail": {},
        },
        {"key": "test_started", "met": attempt is not None, "detail": {}},
        {
            "key": "gates_passed",
            "met": verdicts.get("medium") == "passed" and verdicts.get("high") == "passed",
            "detail": {"verdicts": verdicts},
        },
        {"key": "enforcing", "met": state["mode"] == "enforcing", "detail": {}},
        {
            "key": "critical_verified",
            "met": bool(bundle and bundle["critical_verified"]),
            "detail": {},
        },
    ]


@router.get("/networks/{network_id}/detection")
async def detection_state(
    request: Request, user: User, space: Space, network_id: UUID
) -> dict[str, Any]:
    """Where the network stands in learning, shadow and enforcing, and what comes next."""
    async with _state(request).database.read_only() as session:
        profile = await _network(session, network_id, space)
        active = await session.get(NetworkActiveBundleRecord, network_id)
        bundle_row = (
            None if active is None else await session.get(DetectorBundleRecord, active.bundle_id)
        )
        journal = list(
            await session.scalars(
                select(NetworkDetectionEventRecord)
                .where(NetworkDetectionEventRecord.network_id == network_id)
                .order_by(NetworkDetectionEventRecord.created_at.desc())
                .limit(40)
            )
        )
        vector = FeatureVectorRecord
        span = (
            await session.execute(
                select(
                    func.count().filter(vector.state_complete.is_(True)),
                    func.count().filter(vector.state_complete.is_(False)),
                    func.min(vector.window_end),
                    func.max(vector.window_end),
                ).where(vector.network_id == network_id)
            )
        ).one()
        utc = func.timezone("UTC", vector.window_end)
        weekday = cast(func.extract("isodow", utc), Integer) - 1
        hour = cast(func.extract("hour", utc), Integer)
        slots = (
            await session.execute(
                select(weekday, hour, func.count())
                .where(vector.network_id == network_id, vector.state_complete.is_(True))
                .group_by(weekday, hour)
            )
        ).all()
        members = [] if bundle_row is None else await _members(session, bundle_row)
    bundle = None
    if active is not None and bundle_row is not None:
        bundle = {
            "id": str(bundle_row.id),
            "activated_at": _iso(active.activated_at),
            "critical_verified": active.critical_verified,
            "calibrated": bundle_row.calibration_version_id is not None,
            "members": members,
        }
    attempt = None
    started = next(
        (
            event
            for event in journal
            if event.action == "test_started"
            and bundle is not None
            and str(event.bundle_id) == bundle["id"]
        ),
        None,
    )
    if started is not None:
        number = started.details.get("attempt")
        evaluated = next(
            (
                event
                for event in journal
                if event.action == "gates_evaluated"
                and event.details.get("attempt") == number
                and event.bundle_id == started.bundle_id
            ),
            None,
        )
        attempt = {
            "attempt": number,
            "start": started.details.get("start"),
            "plan": started.details.get("plan"),
            "evaluated_at": None if evaluated is None else _iso(evaluated.created_at),
            "verdicts": None if evaluated is None else evaluated.details.get("verdicts"),
            "gates": None if evaluated is None else evaluated.details.get("gates"),
        }
    complete, incomplete, first, last = span
    days = 0.0 if first is None or last is None else (last - first) / timedelta(days=1)
    grid = [[0] * 24 for _ in range(7)]
    for day, at, count in slots:
        grid[int(day)][int(at)] = int(count)
    state: dict[str, Any] = {
        "network_id": str(network_id),
        "network": profile.name,
        "mode": profile.detection_mode,
        "bundle": bundle,
        "test": attempt,
        "data": {
            "complete": int(complete or 0),
            "incomplete": int(incomplete or 0),
            "first": _iso(first),
            "last": _iso(last),
            "days": days,
            "coverage": grid,
            "covered_slots": sum(1 for row in grid for value in row if value),
        },
        "journal": [_event(event) for event in journal],
    }
    state["steps"] = _steps(state, DetectionLifecycleSettings())
    return state


def _incident_view(
    row: DetectionIncidentRecord, activities: list[DetectionActivityRecord]
) -> dict[str, Any]:
    return {
        "id": str(row.id),
        "network_id": None if row.network_id is None else str(row.network_id),
        "entity": row.entity,
        "status": row.status,
        "first_seen": _iso(row.first_seen),
        "last_seen": _iso(row.last_seen),
        "max_level": row.max_level,
        "closed_reason": row.closed_reason,
        "previous_id": None if row.previous_id is None else str(row.previous_id),
        "activities": [
            {
                "id": str(activity.id),
                "behavior_class": activity.behavior_class,
                "status": activity.status,
                "first_seen": _iso(activity.first_seen),
                "last_seen": _iso(activity.last_seen),
                "max_level": activity.max_level,
            }
            for activity in activities
        ],
    }


@router.get("/networks/{network_id}/incidents")
async def incidents(
    request: Request,
    user: User,
    space: Space,
    network_id: UUID,
    status: Annotated[Literal["open", "closed"] | None, Query()] = None,
    page: Annotated[int, Query(ge=1, le=10_000)] = 1,
    size: Annotated[int, Query(ge=1, le=100)] = 25,
) -> dict[str, Any]:
    """The network's incidents, newest first, with their activities."""
    async with _state(request).database.read_only() as session:
        await _network(session, network_id, space)
        where = [DetectionIncidentRecord.network_id == network_id]
        if status is not None:
            where.append(DetectionIncidentRecord.status == status)
        total = int(
            await session.scalar(
                select(func.count()).select_from(DetectionIncidentRecord).where(*where)
            )
            or 0
        )
        rows = list(
            await session.scalars(
                select(DetectionIncidentRecord)
                .where(*where)
                .order_by(DetectionIncidentRecord.last_seen.desc(), DetectionIncidentRecord.id)
                .offset((page - 1) * size)
                .limit(size)
            )
        )
        activities = (
            list(
                await session.scalars(
                    select(DetectionActivityRecord)
                    .where(DetectionActivityRecord.incident_id.in_([row.id for row in rows]))
                    .order_by(DetectionActivityRecord.first_seen)
                )
            )
            if rows
            else []
        )
    by_incident: dict[UUID, list[DetectionActivityRecord]] = {}
    for activity in activities:
        by_incident.setdefault(activity.incident_id, []).append(activity)
    return {
        "items": [_incident_view(row, by_incident.get(row.id, [])) for row in rows],
        "total": total,
        "page": page,
        "size": size,
        "has_more": page * size < total,
    }


async def _incident(
    session: AsyncSession,
    incident_id: UUID,
    space: Any,  # noqa: ANN401 - WorkspaceContext
) -> DetectionIncidentRecord:
    row = await session.get(DetectionIncidentRecord, incident_id)
    if row is None or row.network_id is None:
        raise HTTPException(status_code=404, detail="Incident not found")
    await _network(session, row.network_id, space)
    return row


async def _member_events(session: AsyncSession, incident_id: UUID) -> list[Any]:
    return list(
        (
            await session.execute(
                select(
                    AnomalyResultRecord.id,
                    AnomalyResultRecord.event_id,
                    AnomalyResultRecord.host_id,
                    AnomalyResultRecord.final_score,
                    AnomalyResultRecord.detection_level,
                    AnomalyResultRecord.reason_codes,
                    FeatureVectorRecord.window_end,
                    SecurityEventRecord.src_ip,
                    DetectionActivityRecord.behavior_class,
                )
                .join(
                    DetectionActivityMemberRecord,
                    DetectionActivityMemberRecord.anomaly_result_id == AnomalyResultRecord.id,
                )
                .join(
                    DetectionActivityRecord,
                    DetectionActivityRecord.id == DetectionActivityMemberRecord.activity_id,
                )
                .join(
                    FeatureVectorRecord,
                    FeatureVectorRecord.id == AnomalyResultRecord.feature_vector_id,
                )
                .join(
                    SecurityEventRecord,
                    SecurityEventRecord.event_id == AnomalyResultRecord.event_id,
                )
                .where(DetectionActivityRecord.incident_id == incident_id)
                .order_by(FeatureVectorRecord.window_end)
                .limit(MAX_MEMBERS)
            )
        ).all()
    )


@router.get("/incidents/{incident_id}")
async def incident_detail(
    request: Request, user: User, space: Space, incident_id: UUID
) -> dict[str, Any]:
    """One incident, its activities and the results it holds (the first 500)."""
    async with _state(request).database.read_only() as session:
        row = await _incident(session, incident_id, space)
        activities = list(
            await session.scalars(
                select(DetectionActivityRecord)
                .where(DetectionActivityRecord.incident_id == incident_id)
                .order_by(DetectionActivityRecord.first_seen)
            )
        )
        members = await _member_events(session, incident_id)
        labelled: dict[Any, str] = (
            dict(
                (
                    await session.execute(
                        select(EventLabelRecord.event_id, EventLabelRecord.label).where(
                            EventLabelRecord.event_id.in_([member[1] for member in members])
                        )
                    )
                ).all()
            )
            if members
            else {}
        )
    return _incident_view(row, activities) | {
        "results": [
            {
                "anomaly_result_id": str(member[0]),
                "event_id": str(member[1]),
                "host_id": member[2],
                "final_score": member[3],
                "detection_level": member[4],
                "reason_codes": member[5],
                "observed_at": _iso(member[6]),
                "source_ip": None if member[7] is None else str(member[7]),
                "behavior_class": member[8],
                "label": labelled.get(member[1]),
            }
            for member in members
        ],
        "results_truncated": len(members) == MAX_MEMBERS,
    }


@router.post("/incidents/{incident_id}/verdict")
async def incident_verdict(
    request: Request, user: User, space: Space, incident_id: UUID, body: VerdictBody
) -> dict[str, Any]:
    """Label the incident's events with an analyst's verdict (confirmed labels, audited)."""
    try:
        authorize(user, "detections:label")
    except AuthorizationError as error:
        raise HTTPException(status_code=403, detail="Only analysts may label incidents") from error
    async with _state(request).database.transaction() as session:
        row = await _incident(session, incident_id, space)
        members = await _member_events(session, incident_id)
        events = {member[1]: member[2] for member in members}
        written = (
            set(
                await session.scalars(
                    insert(EventLabelRecord)
                    .values(
                        [
                            {
                                "event_id": event_id,
                                "host_id": host_id,
                                "label": body.verdict,
                                "scenario": "analyst_incident",
                                "source": "analyst",
                                "source_ref": f"incident:{incident_id}",
                                "labelled_by": user.actor_id,
                            }
                            for event_id, host_id in events.items()
                        ]
                    )
                    .on_conflict_do_nothing()
                    .returning(EventLabelRecord.event_id)
                )
            )
            if events
            else set()
        )
        network = row.network_id
        if network is None:  # pragma: no cover - refused by _incident
            raise HTTPException(status_code=404, detail="Incident not found")
        await ControlRepository(session).audit(
            event_type="network.incident_labelled",
            actor_id=user.actor_id,
            resource_type="network",
            resource_id=network,
            after_state={"incident_id": str(incident_id), "verdict": body.verdict},
            metadata={
                "reason": body.reason,
                "labelled": len(written),
                "already_labelled": len(events) - len(written),
            },
        )
    return {
        "incident_id": str(incident_id),
        "verdict": body.verdict,
        "labelled": len(written),
        "already_labelled": len(events) - len(written),
        "events": len(events),
    }
