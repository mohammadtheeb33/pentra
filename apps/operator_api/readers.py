"""Bounded, redacted projections from the authoritative ADIS tables."""

import math
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from itertools import islice
from typing import Any
from uuid import UUID

from sqlalchemy import Select, func, literal_column, select
from sqlalchemy.ext.asyncio import AsyncSession

from packages.database.models import (
    AgentRecord,
    AnomalyResultRecord,
    AuditLogRecord,
    ModelVersionRecord,
    PolicyDecisionRecord,
    ResponseActionRecord,
    SecurityEventRecord,
    ThreatAnomalyRecord,
    ThreatEventRecord,
    ThreatRecord,
)


def iso(value: datetime | None) -> str | None:
    """Render a UTC instant without hiding its timezone."""
    return value.astimezone(UTC).isoformat().replace("+00:00", "Z") if value else None


def event(row: SecurityEventRecord) -> dict[str, Any]:
    """The safe, indexed event projection. Raw payload metadata stays server-side."""
    return {
        "id": str(row.event_id),
        "timestamp": iso(row.timestamp),
        "event_type": row.event_type,
        "source_type": row.source_type,
        "source_name": row.source_name,
        "host_id": row.host_id,
        "agent_id": str(row.agent_id) if row.agent_id else None,
        "severity": row.severity_hint,
        "src_ip": str(row.src_ip) if row.src_ip else None,
        "dst_ip": str(row.dst_ip) if row.dst_ip else None,
        "protocol": row.protocol,
    }


def threat(row: ThreatRecord) -> dict[str, Any]:
    """Threat assessment from the stored domain record."""
    return {
        "id": str(row.id),
        "first_event_id": str(row.first_event_id),
        "host_id": row.host_id,
        "threat_type": row.threat_type,
        "status": row.status,
        "severity": row.severity,
        "anomaly_score": row.anomaly_score,
        "confidence": row.confidence,
        "first_seen": iso(row.first_seen),
        "last_seen": iso(row.last_seen),
        "event_count": row.event_count,
        "cluster_id": str(row.cluster_id) if row.cluster_id else None,
        "known_threat": row.known_threat,
    }


def anomaly(row: AnomalyResultRecord) -> dict[str, Any]:
    """Final fusion result and separately labelled detector components."""
    return {
        "id": str(row.id),
        "event_id": str(row.event_id),
        "feature_vector_id": str(row.feature_vector_id),
        "host_id": row.host_id,
        "if_score": row.if_score,
        "ae_score": row.ae_score,
        "stat_score": row.stat_score,
        "final_score": row.final_score,
        "detection_level": row.detection_level,
        "fusion_version": row.fusion_version,
        "feature_schema_version": row.feature_schema_version,
        "model_versions": row.model_versions,
        "degraded": row.degraded,
        "missing_detectors": row.missing_detectors,
        "reason_codes": row.reason_codes,
        "created_at": iso(row.created_at),
    }


def decision(row: PolicyDecisionRecord) -> dict[str, Any]:
    """A recommendation, never presented as an execution."""
    return {
        "id": str(row.id),
        "anomaly_result_id": str(row.anomaly_result_id),
        "policy_type": row.policy_type,
        "role": row.role,
        "policy_version": row.policy_version,
        "model_version_id": str(row.model_version_id) if row.model_version_id else None,
        "decision": row.decision,
        "execution": row.execution,
        "reason_codes": row.reason_codes,
        "constraint_violations": row.constraint_violations,
        "created_at": iso(row.created_at),
    }


def response(row: ResponseActionRecord) -> dict[str, Any]:
    """Response lifecycle without arbitrary plan/adapter metadata."""
    verification = _safe_verification(row.verification_result)
    rollback = _safe_verification(row.rollback_result)
    return {
        "id": str(row.id),
        "threat_id": str(row.threat_id) if row.threat_id else None,
        "decision_id": str(row.decision_id),
        "action_type": row.action_type,
        "impact": row.impact,
        "target_type": row.target_type,
        "target_id": row.target_id,
        "status": row.status,
        "status_reason": row.status_reason,
        "approval_mode": row.approval_mode,
        "dry_run": row.dry_run,
        "lab_mode": row.lab_mode,
        "requested_by": row.requested_by,
        "approved_by": row.approved_by,
        "approved_at": iso(row.approved_at),
        "expires_at": iso(row.expires_at),
        "rollback_requested_by": row.rollback_requested_by,
        "rollback_requested_at": iso(row.rollback_requested_at),
        "started_at": iso(row.started_at),
        "completed_at": iso(row.completed_at),
        "created_at": iso(row.created_at),
        "verification_result": verification,
        "rollback_result": rollback,
    }


def _safe_verification(document: dict[str, Any] | None) -> dict[str, Any] | None:
    """Keep outcome fields, omitting raw observed lab state and arbitrary metadata."""
    if document is None:
        return None
    safe: dict[str, Any] = {}
    effects = document.get("effects")
    if isinstance(effects, list):
        safe["effects"] = [
            {key: effect[key] for key in ("effect", "outcome", "reason") if key in effect}
            for effect in effects
            if isinstance(effect, dict)
        ][:20]
    nested = document.get("verification")
    if isinstance(nested, dict):
        safe["verification"] = {
            key: nested[key] for key in ("effect", "outcome", "reason") if key in nested
        }
    for key in ("removed", "status_reason"):
        if isinstance(document.get(key), bool | str):
            safe[key] = document[key]
    return safe


def model(row: ModelVersionRecord) -> dict[str, Any]:
    """Measured model metadata; never expose the private artifact path or bucket."""
    return {
        "id": str(row.id),
        "model_type": row.model_type,
        "model_name": row.model_name,
        "version": row.version,
        "status": row.status,
        "is_active": row.is_active,
        "feature_schema_version": row.feature_schema_version,
        "metrics": measured_metrics(row.metrics),
        "validated_at": iso(row.validated_at),
        "created_at": iso(row.created_at),
    }


_MEASURE_NAMES = frozenset(
    {
        "accuracy",
        "precision",
        "recall",
        "f1",
        "fpr",
        "roc_auc",
        "pr_auc",
        "false_positive_rate",
        "success_rate",
        "mean_reward",
        "mse",
        "mae",
        "loss",
    }
)


def measured_metrics(document: dict[str, Any] | None) -> dict[str, float]:
    """Expose only bounded numeric measurements, not arbitrary registry JSON."""
    measured: dict[str, float] = {}

    def visit(value: dict[str, Any], path: tuple[str, ...]) -> None:
        if len(path) > 3 or len(measured) >= 20:
            return
        for key, item in islice(value.items(), 50):
            if not isinstance(key, str) or len(key) > 64 or not key.replace("_", "").isalnum():
                continue
            if (
                key in _MEASURE_NAMES
                and isinstance(item, int | float)
                and not isinstance(item, bool)
            ):
                try:
                    number = float(item)
                except OverflowError:
                    continue
                if math.isfinite(number):
                    measured[".".join((*path, key))] = number
            elif isinstance(item, dict):
                visit(item, (*path, key))
            if len(measured) >= 20:
                break

    if isinstance(document, dict):
        visit(document, ())
    return measured


def agent(row: AgentRecord) -> dict[str, Any]:
    """Registered agent with persisted status and last contact."""
    return {
        "id": str(row.id),
        "name": row.name,
        "hostname": row.hostname,
        "os_type": row.os_type.value,
        "version": row.agent_version,
        "status": row.status.value,
        "first_seen": iso(row.first_seen),
        "last_seen": iso(row.last_seen),
    }


def audit(row: AuditLogRecord) -> dict[str, Any]:
    """Safe audit columns only. JSON states and metadata can contain secrets."""
    return {
        "id": str(row.id),
        "timestamp": iso(row.occurred_at),
        "actor": row.actor_id,
        "action": row.event_type,
        "resource_type": row.resource_type,
        "resource_id": row.resource_id,
        "threat_id": str(row.threat_id) if row.threat_id else None,
        "response_id": str(row.response_id) if row.response_id else None,
        "trace_id": row.trace_id,
    }


async def page[RecordT](
    session: AsyncSession,
    statement: Select[RecordT],
    *,
    page_number: int,
    page_size: int,
    projector: Callable[[RecordT], dict[str, Any]],
) -> dict[str, Any]:
    """Return a bounded database page, with a next-page signal."""
    rows = list(
        (
            await session.execute(
                statement.limit(page_size + 1).offset((page_number - 1) * page_size)
            )
        ).scalars()
    )
    return {
        "items": [projector(row) for row in rows[:page_size]],
        "page": page_number,
        "size": page_size,
        "has_more": len(rows) > page_size,
    }


async def threat_detail(session: AsyncSession, threat_id: UUID) -> dict[str, Any] | None:
    """Bounded, ordered lineage of one threat and its Phase 2-4 records."""
    row = await session.get(ThreatRecord, threat_id)
    if row is None:
        return None
    events = list(
        (
            await session.execute(
                select(SecurityEventRecord)
                .join(ThreatEventRecord, ThreatEventRecord.event_id == SecurityEventRecord.event_id)
                .where(ThreatEventRecord.threat_id == threat_id)
                .order_by(SecurityEventRecord.timestamp.desc())
                .limit(100)
            )
        ).scalars()
    )
    anomalies = list(
        (
            await session.execute(
                select(AnomalyResultRecord)
                .join(
                    ThreatAnomalyRecord,
                    ThreatAnomalyRecord.anomaly_result_id == AnomalyResultRecord.id,
                )
                .where(ThreatAnomalyRecord.threat_id == threat_id)
                .order_by(AnomalyResultRecord.created_at.desc())
                .limit(100)
            )
        ).scalars()
    )
    decisions = list(
        (
            await session.execute(
                select(PolicyDecisionRecord)
                .where(PolicyDecisionRecord.threat_id == threat_id)
                .order_by(PolicyDecisionRecord.created_at.desc())
                .limit(100)
            )
        ).scalars()
    )
    responses = list(
        (
            await session.execute(
                select(ResponseActionRecord)
                .where(ResponseActionRecord.threat_id == threat_id)
                .order_by(ResponseActionRecord.created_at.desc())
                .limit(100)
            )
        ).scalars()
    )
    return {
        **threat(row),
        "events": [event(item) for item in events],
        "anomalies": [anomaly(item) for item in anomalies],
        "decisions": [decision(item) for item in decisions],
        "responses": [response(item) for item in responses],
        "lineage_limit": 100,
        "lineage_truncated": any(
            len(group) == 100 for group in (events, anomalies, decisions, responses)
        ),
        "memory": None,
    }


async def overview(session: AsyncSession, hours: int) -> dict[str, Any]:
    """Aggregate a bounded time window in PostgreSQL, never in the browser."""
    since = datetime.now(UTC) - timedelta(hours=hours)
    event_total = await session.scalar(
        select(func.count())
        .select_from(SecurityEventRecord)
        .where(SecurityEventRecord.timestamp >= since)
    )
    threat_rows = (
        await session.execute(
            select(ThreatRecord.severity, func.count())
            .where(ThreatRecord.last_seen >= since)
            .group_by(ThreatRecord.severity)
        )
    ).all()
    open_count = await session.scalar(
        select(func.count())
        .select_from(ThreatRecord)
        .where(ThreatRecord.status.in_(["open", "investigating"]), ThreatRecord.last_seen >= since)
    )
    mean_score = await session.scalar(
        select(func.avg(AnomalyResultRecord.final_score)).where(
            AnomalyResultRecord.created_at >= since
        )
    )
    response_rows = (
        await session.execute(
            select(ResponseActionRecord.status, func.count())
            .where(ResponseActionRecord.created_at >= since)
            .group_by(ResponseActionRecord.status)
        )
    ).all()
    hour_bucket = func.date_trunc(literal_column("'hour'"), SecurityEventRecord.timestamp)
    event_buckets = (
        await session.execute(
            select(hour_bucket, func.count())
            .where(SecurityEventRecord.timestamp >= since)
            .group_by(hour_bucket)
            .order_by(hour_bucket)
            .limit(721)
        )
    ).all()
    return {
        "range_hours": hours,
        "events": int(event_total or 0),
        "open_threats": int(open_count or 0),
        "mean_final_anomaly_score": float(mean_score) if mean_score is not None else None,
        "severity": {key: int(count) for key, count in threat_rows},
        "response_outcomes": {key: int(count) for key, count in response_rows},
        "event_trend": [{"at": iso(at), "count": int(count)} for at, count in event_buckets],
        "unavailable_metrics": [
            "events_per_second",
            "false_positive_ratio",
            "mttd",
            "mttr",
            "known_threat_ratio",
            "response_success_rate",
            "detector_health",
        ],
    }
