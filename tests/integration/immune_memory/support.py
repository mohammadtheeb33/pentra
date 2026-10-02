"""Stored behavior and the threats it opens, for immune memory tests.

:func:`open_threat` stores a security event, its feature vector and a final fused
result, then opens a threat from it and records the ``opened`` link exactly as the
immune engine does. :func:`engine_threat` runs the real immune processor instead.
Every value is synthetic.
"""

from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any
from uuid import UUID

from packages.database import Database
from packages.database.repositories import (
    FeatureVectorRepository,
    ImmuneRepository,
    SecurityEventRepository,
    ThreatRepository,
)
from packages.events.canonical import AnyCanonicalEvent, parse_canonical_event
from packages.features import EventFeatureVector
from packages.immune_memory import BehaviorFingerprint, evidence_from_event, fingerprint_behavior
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
