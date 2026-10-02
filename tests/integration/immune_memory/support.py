"""Stored behavior and the threats it opens, for immune memory tests.

:func:`open_threat` stores a security event, its feature vector and a final fused
result, then opens a threat from it and records the ``opened`` link exactly as the
immune engine does. :func:`engine_threat` runs the real immune processor instead.
Every value is synthetic.
"""

import hashlib
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any
from uuid import UUID, uuid4

from apps.immune_engine.memory import MemoryLookup, MemoryStore
from apps.immune_engine.metrics import ImmuneMetrics
from apps.immune_engine.processor import ImmuneProcessor
from packages.database import Database
from packages.database.models import ResponseActionRecord
from packages.database.repositories import (
    FeatureVectorRepository,
    ImmuneRepository,
    SecurityEventRepository,
    ThreatRepository,
)
from packages.events.canonical import AnyCanonicalEvent, parse_canonical_event
from packages.features import EventFeatureVector
from packages.immune_memory import (
    BehaviorFingerprint,
    RecognitionPolicy,
    evidence_from_event,
    fingerprint_behavior,
)
from packages.immune_memory.cache import MemoryCache
from packages.response import ResponsePolicy
from packages.threats import ThreatCreate, ThreatSeverity
from tests.integration.database.cluster_support import feature_vector, rescore
from tests.integration.immune_engine.support import final, processor
from tests.unit.events.canonical.samples import authentication

BEHAVIOR: dict[str, float] = {
    "failed_logins_1m": 50,
    "failed_logins_5m": 220,
    "successful_logins_5m": 0,
    "unique_source_ips_5m": 20,
    "unique_destination_ports_5m": 1,
    "connection_count_1m": 3,
    "connection_count_5m": 12,
    "bytes_sent_5m": 20_000,
    "bytes_received_5m": 80_000,
    "process_spawn_count_5m": 0,
    "unique_processes_5m": 0,
    "event_rate": 210.0,
}
"""An SSH password-guessing burst (fixed values: every test sees the same behavior)."""

OTHER_BEHAVIOR: dict[str, float] = {**BEHAVIOR, "failed_logins_1m": 1, "failed_logins_5m": 3}
"""The same service with a handful of failures: a different activity level."""

Document = Callable[..., dict[str, object]]


@dataclass(frozen=True, slots=True)
class StoredBehavior:
    """A stored event, its vector and the final fused result scoring it."""

    anomaly_id: UUID
    event: AnyCanonicalEvent
    vector: EventFeatureVector

    def expected(self) -> BehaviorFingerprint:
        """The fingerprint computed in memory from the same event and vector."""
        return fingerprint_behavior(
            evidence_from_event(
                self.event,
                features=self.vector.features,
                feature_schema_version=self.vector.feature_schema_version,
            )
        )


@dataclass(frozen=True, slots=True)
class OpenedThreat:
    """A threat and the behavior that opened it."""

    threat_id: UUID
    behavior: StoredBehavior


async def store_behavior(
    database: Database,
    *,
    host: str,
    at: datetime | None = None,
    features: dict[str, float] | None = None,
    document: Document = authentication,
    score: float = 0.9,
    **fields: Any,  # noqa: ANN401
) -> StoredBehavior:
    """Store one event of ``document`` (with ``fields``), its vector and a fused result."""
    moment = at or datetime.now(UTC)
    when = moment.isoformat()
    event = parse_canonical_event(
        document(host_id=host, timestamp=when, received_at=when, **fields)
    )
    vector = feature_vector(event.event_id, host, moment, dict(features or BEHAVIOR))
    async with database.transaction() as session:
        await SecurityEventRepository(session).store_events_batch([event])
        await FeatureVectorRepository(session).store_vectors([vector])
    anomaly_id = await rescore(database, vector, (score, score, score))
    return StoredBehavior(anomaly_id, event, vector)


async def open_threat(
    database: Database,
    *,
    host: str,
    at: datetime | None = None,
    features: dict[str, float] | None = None,
    document: Document = authentication,
    **fields: Any,  # noqa: ANN401
) -> OpenedThreat:
    """A threat opened from new stored behavior, linked as ``opened`` (no decision)."""
    behavior = await store_behavior(
        database, host=host, at=at, features=features, document=document, **fields
    )
    async with database.transaction() as session:
        threat = await ThreatRepository(session).create(
            ThreatCreate(
                first_event_id=behavior.event.event_id,
                threat_type="anomaly",
                severity=ThreatSeverity.HIGH,
                anomaly_score=0.9,
                confidence=1.0,
            )
        )
        await ImmuneRepository(session).link(behavior.anomaly_id, threat.id, "opened")
    return OpenedThreat(threat.id, behavior)


async def engine_threat(
    database: Database,
    *,
    host: str,
    at: datetime | None = None,
    features: dict[str, float] | None = None,
    **settings: Any,  # noqa: ANN401
) -> OpenedThreat:
    """A threat opened by the real immune processor (rule decision recorded)."""
    behavior = await store_behavior(database, host=host, at=at, features=features)
    outcome = await processor(database, **settings).process(
        await final(database, behavior.anomaly_id)
    )
    assert outcome.relation == "opened"
    assert outcome.threat_id is not None
    return OpenedThreat(outcome.threat_id, behavior)


async def response_row(
    database: Database,
    opened: OpenedThreat,
    *,
    action: str = "block",
    status: str = "successful",
    dry_run: bool = False,
    status_reason: str | None = None,
    started: bool = True,
    rollback_requested_by: str | None = None,
) -> UUID:
    """A Phase 4 response row written directly (schema tests; learning uses the engine).

    The row satisfies every ``response_actions`` constraint for the given status.
    """
    now = datetime.now(UTC)
    high = action in {"rate_limit", "deploy_honeypot", "block", "isolate"}
    finished = status in {"successful", "failed", "cancelled", "rolled_back", "rollback_failed"}
    async with database.transaction() as session:
        decision = await ImmuneRepository(session).record_decision(
            {
                "anomaly_result_id": opened.behavior.anomaly_id,
                "threat_id": opened.threat_id,
                "host_id": opened.behavior.event.host_id,
                "observed_at": now,
                "policy_type": "rule",
                "role": "authoritative",
                "policy_version": f"v1:memory-test-{uuid4().hex[:8]}",
                "model_version_id": None,
                "decision": action,
                "disruptive": action in {"block", "isolate", "deploy_honeypot"},
                "execution": "recommendation_only",
                "reason_codes": ["SCORE_IN_BLOCK_BAND"],
                "constraint_violations": [],
                "state_version": "rule-input-v1",
                "state": {},
                "trace_id": "e" * 32,
            }
        )
        identity = uuid4()
        session.add(
            ResponseActionRecord(
                id=identity,
                decision_id=decision.id,
                generation=1,
                anomaly_result_id=opened.behavior.anomaly_id,
                threat_id=opened.threat_id,
                host_id=str(opened.behavior.event.host_id),
                action_type=action,
                impact="high" if high else "safe",
                target_type="host",
                target_id=str(opened.behavior.event.host_id),
                status=status,
                status_reason=status_reason,
                approval_mode="human_required" if high else "automatic",
                dry_run=dry_run,
                lab_mode=True,
                requested_by="system:response-engine",
                approved_by="alice" if high else None,
                approved_at=now if high else None,
                rollback_requested_by=rollback_requested_by,
                rollback_requested_at=now if rollback_requested_by else None,
                policy_version="v1:memory-test",
                config_version="c" * 16,
                idempotency_key=hashlib.sha256(identity.bytes).hexdigest(),
                parameters={},
                plan={},
                attempts=1,
                trace_id="e" * 32,
                observed_at=now,
                started_at=now if started else None,
                completed_at=now if finished else None,
            )
        )
    return identity


def memory_processor(
    database: Database,
    *,
    cache: MemoryCache | None = None,
    metrics: ImmuneMetrics | None = None,
    recognition: RecognitionPolicy | None = None,
    rule_policy: ResponsePolicy | None = None,
    **changes: Any,  # noqa: ANN401
) -> ImmuneProcessor:
    """The real immune processor with immune memory (Supabase, Redis when ``cache``)."""
    observed = metrics or ImmuneMetrics()
    lookup = MemoryLookup(
        MemoryStore(database, cache=cache, metrics=observed),
        policy=recognition or RecognitionPolicy(),
        metrics=observed,
    )
    return processor(database, rule_policy=rule_policy, memory=lookup, **changes)
