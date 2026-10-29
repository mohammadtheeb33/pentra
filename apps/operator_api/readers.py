"""Bounded, redacted projections from the authoritative ADIS tables."""

import math
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from itertools import islice
from typing import Any
from uuid import UUID

from sqlalchemy import (
    JSON,
    ScalarSelect,
    Select,
    SQLColumnExpression,
    and_,
    func,
    literal_column,
    select,
)
from sqlalchemy.dialects.postgresql import aggregate_order_by
from sqlalchemy.ext.asyncio import AsyncSession

from packages.database.models import (
    AgentRecord,
    AnomalyResultRecord,
    AuditLogRecord,
    ImmuneMemoryRecord,
    ModelVersionRecord,
    PolicyDecisionRecord,
    ResponseActionRecord,
    SecurityEventRecord,
    ThreatAnomalyRecord,
    ThreatEventRecord,
    ThreatRecord,
)
from packages.workspaces import WorkspaceContext
from packages.workspaces import scope as in_space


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
        # Unlabelled detector measurements recorded at training time (score distribution
        # on the held-out split and the share the chosen threshold flags).
        "count",
        "score_mean",
        "score_p95",
        "threshold",
        "reconstruction_threshold",
        "predicted_anomaly_ratio",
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


def memory_aggregate(row: ImmuneMemoryRecord) -> dict[str, Any]:
    """Phase 5 memory counts per behavior fingerprint; free-form metadata is omitted."""
    actions = {
        name: {
            "samples": getattr(row, f"{name}_samples"),
            "successes": getattr(row, f"{name}_successes"),
        }
        for name in ("rate_limit", "deploy_honeypot", "block", "isolate")
    }
    return {
        "id": str(row.id),
        "fingerprint_type": row.fingerprint_type,
        "fingerprint_version": row.fingerprint_version,
        "fingerprint": row.fingerprint,
        "first_seen": iso(row.first_seen),
        "last_seen": iso(row.last_seen),
        "encounter_count": row.encounter_count,
        "verified_threat_count": row.verified_threat_count,
        "false_positive_count": row.false_positive_count,
        "response_sample_count": row.response_sample_count,
        "actions": actions,
        "best_action": row.best_action,
        "best_action_rule": row.best_action_rule,
        "revision": row.revision,
        "updated_at": iso(row.updated_at),
    }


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


async def threat_detail(
    session: AsyncSession, threat_id: UUID, workspace: WorkspaceContext
) -> dict[str, Any] | None:
    """Bounded, ordered lineage of one threat of the workspace and its Phase 2-4 records."""
    row = await session.scalar(
        select(ThreatRecord).where(ThreatRecord.id == threat_id, in_space.threats(workspace))
    )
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


async def overview(
    session: AsyncSession, hours: int, workspace: WorkspaceContext
) -> dict[str, Any]:
    """Aggregate a bounded time window of one workspace in PostgreSQL, never in the browser.

    Every aggregate is a scalar subquery of one statement: one round trip on one pooled
    connection. Hosted session poolers cap clients for the whole pipeline, so the console
    must not fan out over several connections.
    """
    since = datetime.now(UTC) - timedelta(hours=hours)
    events_here = in_space.events(workspace)
    in_events = and_(SecurityEventRecord.timestamp >= since, events_here)
    in_anomalies = and_(
        AnomalyResultRecord.created_at >= since,
        in_space.by_event(workspace, AnomalyResultRecord.event_id),
    )
    threats_here = in_space.threats(workspace)
    detection = AnomalyResultRecord
    row = (
        await session.execute(
            select(
                _scalar(select(func.count()).select_from(SecurityEventRecord).where(in_events)),
                _scalar(select(func.max(SecurityEventRecord.timestamp)).where(events_here)),
                _hourly(SecurityEventRecord.timestamp, in_events),
                _counts(ThreatRecord.severity, and_(ThreatRecord.last_seen >= since, threats_here)),
                _scalar(
                    select(func.count())
                    .select_from(ThreatRecord)
                    .where(
                        ThreatRecord.status.in_(["open", "investigating"]),
                        ThreatRecord.last_seen >= since,
                        threats_here,
                    )
                ),
                _counts(
                    ResponseActionRecord.status,
                    and_(ResponseActionRecord.created_at >= since, in_space.responses(workspace)),
                ),
                _scalar(select(func.count()).select_from(detection).where(in_anomalies)),
                _scalar(
                    select(func.count())
                    .select_from(detection)
                    .where(in_anomalies, detection.degraded.is_(True))
                ),
                _scalar(select(func.avg(detection.if_score)).where(in_anomalies)),
                _scalar(select(func.avg(detection.ae_score)).where(in_anomalies)),
                _scalar(select(func.avg(detection.stat_score)).where(in_anomalies)),
                _scalar(select(func.avg(detection.final_score)).where(in_anomalies)),
                _scalar(select(func.max(detection.created_at)).where(in_anomalies)),
                _counts(detection.detection_level, in_anomalies),
                _hourly(detection.created_at, in_anomalies, score=detection.final_score),
                _top_hosts(in_anomalies),
            )
        )
    ).one()
    (
        events,
        latest_event,
        event_trend,
        severity,
        open_threats,
        responses,
        anomalies,
        degraded,
        if_mean,
        ae_mean,
        stat_mean,
        final_mean,
        latest_anomaly,
        levels,
        anomaly_trend,
        hosts,
    ) = row
    return {
        "range_hours": hours,
        "events": int(events or 0),
        "open_threats": int(open_threats or 0),
        "mean_final_anomaly_score": _mean(final_mean),
        "severity": _count_map(severity),
        "response_outcomes": _count_map(responses),
        "event_trend": [
            {"at": _json_instant(item[0]), "count": int(item[1])} for item in event_trend or []
        ],
        "anomalies": int(anomalies or 0),
        "degraded_anomalies": int(degraded or 0),
        # Results written before dynamic levels (fusion before weighted-mean-v3) have none.
        "detection_levels": {
            ("unleveled" if key == _NO_KEY else key): count
            for key, count in _count_map(levels).items()
        },
        "detector_means": {
            "isolation_forest": _mean(if_mean),
            "autoencoder": _mean(ae_mean),
            "statistical": _mean(stat_mean),
            "final": _mean(final_mean),
        },
        "anomaly_trend": [
            {
                "at": _json_instant(item[0]),
                "count": int(item[1]),
                "mean_score": float(item[2]),
                "max_score": float(item[3]),
            }
            for item in anomaly_trend or []
        ],
        "top_hosts": [
            {
                "host_id": item[0],
                "anomalies": int(item[1]),
                "max_score": float(item[2]),
                "last_at": _json_instant(item[3]),
            }
            for item in hosts or []
        ],
        "latest_event_at": iso(latest_event),
        "latest_anomaly_at": iso(latest_anomaly),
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


_NO_KEY = "(none)"
"""JSON object keys cannot be NULL; a NULL group (no detection level) is keyed by this."""


def _scalar(statement: Select[Any]) -> ScalarSelect[Any]:
    return statement.scalar_subquery()


def _counts(
    column: SQLColumnExpression[Any], where: SQLColumnExpression[bool]
) -> ScalarSelect[Any]:
    """``{group: count}`` for one column in the window, as a JSON object (or NULL)."""
    groups = (
        select(func.coalesce(column, _NO_KEY).label("key"), func.count().label("n"))
        .where(where)
        .group_by(column)
        .subquery()
    )
    return select(func.json_object_agg(groups.c.key, groups.c.n, type_=JSON)).scalar_subquery()


def _hourly(
    at: SQLColumnExpression[datetime],
    where: SQLColumnExpression[bool],
    *,
    score: SQLColumnExpression[float] | None = None,
) -> ScalarSelect[Any]:
    """Ordered ``[[hour, count(, mean, max)]]`` buckets, at most 721 (30 days)."""
    bucket = func.date_trunc(literal_column("'hour'"), at)
    columns = [bucket.label("at"), func.count().label("n")]
    if score is not None:
        columns += [func.avg(score).label("mean"), func.max(score).label("peak")]
    buckets = select(*columns).where(where).group_by(bucket).order_by(bucket).limit(721).subquery()
    values = [buckets.c.at, buckets.c.n]
    if score is not None:
        values += [buckets.c.mean, buckets.c.peak]
    ordered = aggregate_order_by(func.json_build_array(*values), buckets.c.at)
    return select(func.json_agg(ordered, type_=JSON)).scalar_subquery()


def _top_hosts(where: SQLColumnExpression[bool]) -> ScalarSelect[Any]:
    """The five hosts with the most stored detections in the window."""
    record = AnomalyResultRecord
    count = func.count()
    hosts = (
        select(
            record.host_id.label("host"),
            count.label("n"),
            func.max(record.final_score).label("peak"),
            func.max(record.created_at).label("last_at"),
        )
        .where(where)
        .group_by(record.host_id)
        .order_by(count.desc(), record.host_id)
        .limit(5)
        .subquery()
    )
    row = func.json_build_array(hosts.c.host, hosts.c.n, hosts.c.peak, hosts.c.last_at)
    ordered = aggregate_order_by(row, hosts.c.n.desc(), hosts.c.host)
    return select(func.json_agg(ordered, type_=JSON)).scalar_subquery()


def _count_map(document: dict[str, Any] | None) -> dict[str, int]:
    return {str(key): int(value) for key, value in (document or {}).items()}


def _json_instant(value: str) -> str | None:
    """A PostgreSQL JSON timestamp (in the session time zone) as a UTC ISO string."""
    return iso(datetime.fromisoformat(value))


def _mean(value: float | None) -> float | None:
    return float(value) if value is not None else None
