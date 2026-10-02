"""Persistence of immune memory (docs/IMMUNE_MEMORY.md): threat fingerprints.

A threat's fingerprint is computed from its *opening anomaly* (``threat_anomalies``
relation ``opened``): the scored security event and its feature vector, both stored. The
row is written once per threat and scheme with ``ON CONFLICT DO NOTHING`` and read back,
so concurrent writers converge on one row, and recomputing an existing fingerprint never
rewrites it. Like every repository, this one never commits.
"""

from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any, Final
from uuid import UUID, uuid5

from sqlalchemy import select
from sqlalchemy.dialects.postgresql import insert

from packages.database.models import (
    AnomalyResultRecord,
    FeatureVectorRecord,
    SecurityEventRecord,
    ThreatAnomalyRecord,
    ThreatFingerprintRecord,
)
from packages.database.repository import Repository
from packages.immune_memory import (
    CURRENT_BEHAVIOR_VERSION,
    BehaviorEvidence,
    Fingerprint,
    FingerprintType,
    behavior_evidence,
    fingerprint_behavior,
    require_supported,
)

FINGERPRINT_NAMESPACE: Final = UUID("bb0bd42f-0b79-4532-9b66-bc51eccf66ac")
MAX_TRACE: Final = 10_000


def fingerprint_row_id(threat_id: UUID, fingerprint_type: str, fingerprint_version: int) -> UUID:
    """The deterministic id of a threat's fingerprint under one scheme."""
    return uuid5(FINGERPRINT_NAMESPACE, f"{threat_id}/{fingerprint_type}/{fingerprint_version}")


@dataclass(frozen=True, slots=True)
class OpeningEvidence:
    """The opening anomaly of a threat and the behavior evidence taken from it."""

    anomaly_result_id: UUID
    evidence: BehaviorEvidence


@dataclass(frozen=True, slots=True)
class StoredFingerprint:
    """A persisted fingerprint; ``created`` is true for the call that inserted it."""

    id: UUID
    threat_id: UUID
    fingerprint: Fingerprint
    source_anomaly_result_id: UUID
    normalized_input: Mapping[str, Any]
    created: bool = False


class ImmuneMemoryRepository(Repository[ThreatFingerprintRecord]):
    """Reads and idempotent writes of immune memory; never commits."""

    model = ThreatFingerprintRecord

    async def opening_evidence(self, threat_id: UUID) -> OpeningEvidence | None:
        """The behavior evidence of the anomaly that opened the threat, if any.

        Threats created without an anomaly (by hand, or by tests) have none.

        Raises:
            packages.immune_memory.FingerprintInputError: The stored evidence cannot be
                fingerprinted (for example another feature set).
        """
        payload = SecurityEventRecord.payload
        row = (
            await self.session.execute(
                select(
                    ThreatAnomalyRecord.anomaly_result_id,
                    AnomalyResultRecord.feature_schema_version,
                    FeatureVectorRecord.features,
                    SecurityEventRecord.event_type,
                    SecurityEventRecord.protocol,
                    SecurityEventRecord.dst_port,
                    payload["auth_method"].astext.label("auth_method"),
                    payload["success"].label("auth_success"),
                )
                .join(
                    AnomalyResultRecord,
                    AnomalyResultRecord.id == ThreatAnomalyRecord.anomaly_result_id,
                )
                .join(
                    FeatureVectorRecord,
                    FeatureVectorRecord.id == AnomalyResultRecord.feature_vector_id,
                )
                .join(
                    SecurityEventRecord,
                    SecurityEventRecord.event_id == AnomalyResultRecord.event_id,
                )
                .where(
                    ThreatAnomalyRecord.threat_id == threat_id,
                    ThreatAnomalyRecord.relation == "opened",
                )
                .order_by(ThreatAnomalyRecord.created_at, ThreatAnomalyRecord.anomaly_result_id)
                .limit(1)
            )
        ).one_or_none()
        if row is None:
            return None
        event_type = str(row.event_type)
        authentication = event_type.split(".", 1)[0] == "authentication"
        success = row.auth_success if isinstance(row.auth_success, bool) else None
        return OpeningEvidence(
            anomaly_result_id=row.anomaly_result_id,
            evidence=behavior_evidence(
                event_type=event_type,
                protocol=row.protocol,
                destination_port=row.dst_port,
                auth_method=row.auth_method if authentication else None,
                auth_success=success if authentication else None,
                feature_schema_version=row.feature_schema_version,
                features=dict(row.features),
            ),
        )

    async def fingerprint(
        self,
        threat_id: UUID,
        *,
        fingerprint_type: FingerprintType = "behavior",
        fingerprint_version: int = CURRENT_BEHAVIOR_VERSION,
    ) -> StoredFingerprint | None:
        """The threat's stored fingerprint under the scheme, or ``None``."""
        row = await self.session.get(
            ThreatFingerprintRecord,
            fingerprint_row_id(threat_id, fingerprint_type, fingerprint_version),
        )
        return None if row is None else _stored(row, created=False)

    async def ensure_fingerprint(
        self, threat_id: UUID, *, fingerprint_version: int = CURRENT_BEHAVIOR_VERSION
    ) -> StoredFingerprint | None:
        """The threat's ``behavior`` fingerprint, computed and stored if it is missing.

        Returns ``None`` when the threat has no opening anomaly. Concurrent callers insert
        one row and all read it back.

        Raises:
            packages.immune_memory.UnsupportedFingerprintVersionError: Unsupported version.
            packages.immune_memory.FingerprintInputError: The opening evidence is malformed.
        """
        require_supported("behavior", fingerprint_version)
        existing = await self.fingerprint(threat_id, fingerprint_version=fingerprint_version)
        if existing is not None:
            return existing
        opening = await self.opening_evidence(threat_id)
        if opening is None:
            return None
        computed = fingerprint_behavior(opening.evidence, version=fingerprint_version)
        identity = fingerprint_row_id(threat_id, "behavior", fingerprint_version)
        inserted = (
            await self.session.execute(
                insert(ThreatFingerprintRecord)
                .values(
                    id=identity,
                    threat_id=threat_id,
                    fingerprint_type=computed.fingerprint.fingerprint_type,
                    fingerprint_version=computed.fingerprint.fingerprint_version,
                    fingerprint=computed.fingerprint.value,
                    source_anomaly_result_id=opening.anomaly_result_id,
                    normalized_input=computed.input,
                )
                .on_conflict_do_nothing(
                    index_elements=["threat_id", "fingerprint_type", "fingerprint_version"]
                )
                .returning(ThreatFingerprintRecord.id)
            )
        ).scalar_one_or_none()
        stored = await self.fingerprint(threat_id, fingerprint_version=fingerprint_version)
        if stored is None:  # pragma: no cover - the conflicting row cannot disappear
            raise RuntimeError("conflicting fingerprint vanished inside the transaction")
        if inserted is None:
            return stored
        return StoredFingerprint(
            id=stored.id,
            threat_id=stored.threat_id,
            fingerprint=stored.fingerprint,
            source_anomaly_result_id=stored.source_anomaly_result_id,
            normalized_input=stored.normalized_input,
            created=True,
        )

    async def threats_with(self, fingerprint: Fingerprint, *, limit: int = 1_000) -> list[UUID]:
        """Every threat stored with this exact fingerprint (type, version and digest).

        Traceability: which threat records a fingerprint stands for, oldest first.
        """
        if not 1 <= limit <= MAX_TRACE:
            raise ValueError(f"limit must be between 1 and {MAX_TRACE}")
        rows = await self.session.execute(
            select(ThreatFingerprintRecord.threat_id)
            .where(
                ThreatFingerprintRecord.fingerprint_type == fingerprint.fingerprint_type,
                ThreatFingerprintRecord.fingerprint_version == fingerprint.fingerprint_version,
                ThreatFingerprintRecord.fingerprint == fingerprint.value,
            )
            .order_by(ThreatFingerprintRecord.created_at, ThreatFingerprintRecord.threat_id)
            .limit(limit)
        )
        return list(rows.scalars())


def _stored(row: ThreatFingerprintRecord, *, created: bool) -> StoredFingerprint:
    return StoredFingerprint(
        id=row.id,
        threat_id=row.threat_id,
        fingerprint=Fingerprint.of(row.fingerprint_type, row.fingerprint_version, row.fingerprint),
        source_anomaly_result_id=row.source_anomaly_result_id,
        normalized_input=dict(row.normalized_input),
        created=created,
    )
