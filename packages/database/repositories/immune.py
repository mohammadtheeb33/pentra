"""Persistence of the Phase 3 runtime: anomaly-threat links and policy decisions.

Every write is idempotent. An anomaly links to at most one threat
(``threat_anomalies`` is keyed by the anomaly), and a decision is unique per anomaly,
policy type and policy version: inserts use ``ON CONFLICT DO NOTHING`` and return the
existing row. :meth:`ImmuneRepository.lock_host` takes a transaction-scoped advisory
lock per host. The runtime holds it while deciding whether an anomaly opens or joins a
threat, so two workers processing anomalies of the same host (or the same anomaly twice)
serialize instead of opening duplicate threats.
"""

from collections.abc import Sequence
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any, Final
from uuid import UUID, uuid5

from sqlalchemy import ColumnElement, and_, func, or_, select, text
from sqlalchemy.dialects.postgresql import insert

from packages.database.models import (
    AnomalyResultRecord,
    ExecutionEligibilityRecord,
    FeatureVectorRecord,
    PolicyDecisionRecord,
    SecurityEventRecord,
    ThreatAnomalyRecord,
    ThreatRecord,
)
from packages.database.repository import Repository
from packages.features.entity import entity_address

DECISION_NAMESPACE: Final = UUID("5d0f6c1e-2a47-4f9b-8c3d-7e1a9b2c4d60")
DETECTING: Final = ("alert", "rate_limit", "deploy_honeypot", "block", "isolate")
JOINABLE_STATUSES: Final = ("open", "investigating")
MAX_HISTORY: Final = 10_000


def decision_id(anomaly_result_id: UUID, policy_type: str, policy_version: str) -> UUID:
    """The deterministic identity of one policy's decision on one anomaly."""
    return uuid5(DECISION_NAMESPACE, f"{anomaly_result_id}/{policy_type}/{policy_version}")


@dataclass(frozen=True, slots=True)
class StoredAnomaly:
    """The authoritative stored result and the feature vector it scored."""

    id: UUID
    feature_vector_id: UUID
    event_id: UUID
    host_id: str
    fusion_version: str
    final_score: float
    observed_at: datetime
    features: dict[str, Any]
    window_start: datetime | None = None
    degraded: bool = False
    model_versions: dict[str, Any] | None = None
    restricted: bool = False
    """A ``weighted-mean-v6`` decision restricted automated response (Phase 4 blocker)."""


@dataclass(frozen=True, slots=True)
class SourceCount:
    """Events of an evidence window submitted by one client under one host scope."""

    host_scope: str | None
    ingest_client: str | None
    events: int


@dataclass(frozen=True, slots=True)
class DecisionRow:
    """A persisted decision."""

    id: UUID
    decision: str
    threat_id: UUID | None
    state: dict[str, Any]
    created: bool


def _host_events(host_id: str, event_id: UUID) -> ColumnElement[bool]:
    """Events of ``host_id``: its own, or those naming an entity's address (Step 2.19).

    An entity's events are confined to the network of the scored event.
    """
    address = entity_address(host_id)
    if address is None:
        return SecurityEventRecord.host_id == host_id
    network = (
        select(SecurityEventRecord.network_id)
        .where(SecurityEventRecord.event_id == event_id)
        .scalar_subquery()
    )
    return and_(
        SecurityEventRecord.network_id == network,
        or_(SecurityEventRecord.src_ip == str(address), SecurityEventRecord.dst_ip == str(address)),
    )


class ImmuneRepository(Repository[PolicyDecisionRecord]):
    """Reads and idempotent writes of the immune runtime; never commits."""

    model = PolicyDecisionRecord

    async def stored_anomaly(self, anomaly_result_id: UUID) -> StoredAnomaly | None:
        """The stored final result with its feature vector, or ``None`` if not stored."""
        row = (
            await self.session.execute(
                select(
                    AnomalyResultRecord.id,
                    AnomalyResultRecord.feature_vector_id,
                    AnomalyResultRecord.event_id,
                    AnomalyResultRecord.host_id,
                    AnomalyResultRecord.fusion_version,
                    AnomalyResultRecord.final_score,
                    AnomalyResultRecord.degraded,
                    AnomalyResultRecord.model_versions,
                    AnomalyResultRecord.payload["decision"][
                        "automated_response_eligibility"
                    ].astext.label("eligibility"),
                    FeatureVectorRecord.window_start,
                    FeatureVectorRecord.window_end,
                    FeatureVectorRecord.features,
                )
                .join(
                    FeatureVectorRecord,
                    FeatureVectorRecord.id == AnomalyResultRecord.feature_vector_id,
                )
                .where(AnomalyResultRecord.id == anomaly_result_id)
            )
        ).one_or_none()
        if row is None:
            return None
        return StoredAnomaly(
            id=row.id,
            feature_vector_id=row.feature_vector_id,
            event_id=row.event_id,
            host_id=row.host_id,
            fusion_version=row.fusion_version,
            final_score=row.final_score,
            observed_at=row.window_end,
            features=dict(row.features),
            window_start=row.window_start,
            degraded=bool(row.degraded),
            model_versions=dict(row.model_versions),
            restricted=row.eligibility == "restricted",
        )

    async def evidence_sources(
        self, host_id: str, event_id: UUID, *, window_start: datetime, window_end: datetime
    ) -> list[SourceCount]:
        """Who submitted the events a feature window of ``host_id`` aggregated.

        The window is the vector's: event time ``min(timestamp, received_at)`` in
        ``(window_start, window_end]``, received no later than the scored event. Each
        event's submitting client and host scope come from the normalizer's
        ``metadata.adis_ingestion`` block, which producers cannot supply.
        """
        ingestion = SecurityEventRecord.payload["metadata"]["adis_ingestion"]
        scope = ingestion["host_scope"].astext
        client = ingestion["ingest_client"].astext
        event_time = func.least(SecurityEventRecord.timestamp, SecurityEventRecord.received_at)
        known_at = (
            select(SecurityEventRecord.received_at)
            .where(SecurityEventRecord.event_id == event_id)
            .scalar_subquery()
        )
        rows = (
            await self.session.execute(
                select(scope, client, func.count())
                .where(
                    _host_events(host_id, event_id),
                    SecurityEventRecord.timestamp > window_start,  # least() > start implies it
                    event_time > window_start,
                    event_time <= window_end,
                    SecurityEventRecord.received_at <= known_at,
                )
                .group_by(scope, client)
            )
        ).all()
        return [SourceCount(row[0], row[1], int(row[2])) for row in rows]

    async def record_eligibility(self, values: dict[str, Any]) -> bool:
        """Record the interlock's verdict on a decision once; ``False`` if already recorded."""
        inserted = (
            await self.session.execute(
                insert(ExecutionEligibilityRecord)
                .values(**values)
                .on_conflict_do_nothing(index_elements=["decision_id"])
                .returning(ExecutionEligibilityRecord.decision_id)
            )
        ).scalar_one_or_none()
        return inserted is not None

    async def eligibility(self, decision_id: UUID) -> ExecutionEligibilityRecord | None:
        """The recorded verdict on a decision, if any."""
        return await self.session.get(ExecutionEligibilityRecord, decision_id)

    async def lock_host(self, host_id: str) -> None:
        """Serialize this transaction with every other one holding the host's lock."""
        await self.session.execute(
            text("SELECT pg_advisory_xact_lock(hashtextextended(:key, 0))"),
            {"key": f"adis.immune.host:{host_id}"},
        )

    async def linked_threat(self, anomaly_result_id: UUID) -> UUID | None:
        """The threat the anomaly already opened or joined, if any."""
        return (
            await self.session.execute(
                select(ThreatAnomalyRecord.threat_id).where(
                    ThreatAnomalyRecord.anomaly_result_id == anomaly_result_id
                )
            )
        ).scalar_one_or_none()

    async def joinable_threat(
        self, host_id: str, observed_at: datetime, window: timedelta
    ) -> UUID | None:
        """The host's most recently seen open or investigating threat within ``window``.

        A threat is joinable when its seen interval overlaps ``observed_at ± window``.
        Ties go to the most recent ``last_seen``, then the highest id (deterministic).
        """
        return (
            await self.session.execute(
                select(ThreatRecord.id)
                .where(
                    ThreatRecord.host_id == host_id,
                    ThreatRecord.status.in_(JOINABLE_STATUSES),
                    ThreatRecord.last_seen >= observed_at - window,
                    ThreatRecord.first_seen <= observed_at + window,
                )
                .order_by(ThreatRecord.last_seen.desc(), ThreatRecord.id.desc())
                .limit(1)
            )
        ).scalar_one_or_none()

    async def link(self, anomaly_result_id: UUID, threat_id: UUID, relation: str) -> None:
        """Record that the anomaly opened or joined the threat (once per anomaly)."""
        await self.session.execute(
            insert(ThreatAnomalyRecord)
            .values(anomaly_result_id=anomaly_result_id, threat_id=threat_id, relation=relation)
            .on_conflict_do_nothing(index_elements=["anomaly_result_id"])
        )

    async def decision(
        self, anomaly_result_id: UUID, policy_type: str, policy_version: str
    ) -> DecisionRow | None:
        """An existing decision, or ``None``."""
        row = (
            await self.session.execute(
                select(
                    PolicyDecisionRecord.id,
                    PolicyDecisionRecord.decision,
                    PolicyDecisionRecord.threat_id,
                    PolicyDecisionRecord.state,
                ).where(
                    PolicyDecisionRecord.anomaly_result_id == anomaly_result_id,
                    PolicyDecisionRecord.policy_type == policy_type,
                    PolicyDecisionRecord.policy_version == policy_version,
                )
            )
        ).one_or_none()
        if row is None:
            return None
        return DecisionRow(
            id=row.id,
            decision=row.decision,
            threat_id=row.threat_id,
            state=dict(row.state),
            created=False,
        )

    async def record_decision(self, values: dict[str, Any]) -> DecisionRow:
        """Insert a decision unless one exists for its anomaly, policy type and version.

        ``values`` holds every column except ``id`` (derived) and ``created_at``.
        """
        identity = decision_id(
            values["anomaly_result_id"], values["policy_type"], values["policy_version"]
        )
        inserted = (
            await self.session.execute(
                insert(PolicyDecisionRecord)
                .values(id=identity, **values)
                # No conflict target (ADIS-P45-001): the id derives from these columns, so a
                # racing insert may collide on either unique index.
                .on_conflict_do_nothing()
                .returning(PolicyDecisionRecord.id)
            )
        ).scalar_one_or_none()
        if inserted is not None:
            return DecisionRow(
                id=inserted,
                decision=values["decision"],
                threat_id=values["threat_id"],
                state=dict(values["state"]),
                created=True,
            )
        existing = await self.decision(
            values["anomaly_result_id"], values["policy_type"], values["policy_version"]
        )
        if existing is None:  # pragma: no cover - the conflicting row cannot disappear
            raise RuntimeError("conflicting decision vanished inside the transaction")
        return existing

    async def recent_detecting_count(
        self, host_id: str, *, since: datetime, until: datetime
    ) -> int:
        """Host anomalies with an authoritative alert-or-stronger decision in [since, until)."""
        count = (
            await self.session.execute(
                select(func.count(func.distinct(PolicyDecisionRecord.anomaly_result_id))).where(
                    PolicyDecisionRecord.host_id == host_id,
                    PolicyDecisionRecord.policy_type == "rule",
                    PolicyDecisionRecord.decision.in_(DETECTING),
                    PolicyDecisionRecord.observed_at >= since,
                    PolicyDecisionRecord.observed_at < until,
                )
            )
        ).scalar_one()
        return int(count)

    async def recent_decisions(
        self,
        host_id: str,
        *,
        policy_type: str,
        policy_version: str,
        since: datetime,
        until: datetime,
        limit: int,
    ) -> list[str]:
        """The policy's last ``limit`` decisions for the host in [since, until), oldest first."""
        if not 1 <= limit <= MAX_HISTORY:
            raise ValueError(f"limit must be between 1 and {MAX_HISTORY}")
        rows = (
            await self.session.execute(
                select(PolicyDecisionRecord.decision)
                .where(
                    PolicyDecisionRecord.host_id == host_id,
                    PolicyDecisionRecord.policy_type == policy_type,
                    PolicyDecisionRecord.policy_version == policy_version,
                    PolicyDecisionRecord.observed_at >= since,
                    PolicyDecisionRecord.observed_at < until,
                )
                .order_by(PolicyDecisionRecord.observed_at.desc(), PolicyDecisionRecord.id.desc())
                .limit(limit)
            )
        ).scalars()
        return list(reversed(list(rows)))

    async def threat_known(self, threat_id: UUID) -> bool:
        """Whether the threat is marked as known (immune memory or an analyst)."""
        return bool(
            (
                await self.session.execute(
                    select(ThreatRecord.known_threat).where(ThreatRecord.id == threat_id)
                )
            ).scalar_one()
        )

    async def decisions_for(self, anomaly_result_id: UUID) -> Sequence[PolicyDecisionRecord]:
        """Every decision on an anomaly (for lineage queries and tests)."""
        return (
            (
                await self.session.execute(
                    select(PolicyDecisionRecord)
                    .where(PolicyDecisionRecord.anomaly_result_id == anomaly_result_id)
                    .order_by(PolicyDecisionRecord.policy_type)
                )
            )
            .scalars()
            .all()
        )
