"""Persistence of immune memory (docs/IMMUNE_MEMORY.md): fingerprints, memory, evidence.

- **Fingerprints.** A threat's fingerprint is computed from its *opening anomaly*
  (``threat_anomalies`` relation ``opened``): the scored security event and its feature
  vector, both stored. The row is written once per threat and scheme with ``ON CONFLICT
  DO NOTHING`` and read back, so concurrent writers converge on one row, and recomputing
  an existing fingerprint never rewrites it.
- **Memory and encounters.** :meth:`ImmuneMemoryRepository.append_encounter` makes an
  encounter a threat's current one: it creates the memory with its first encounter, or
  locks the memory row and replaces the threat's old contribution by the new one,
  appending the encounter with the next sequence and the new revision. Equal evidence
  appends nothing. Encounters are never updated.
- **Learning.** The authoritative facts learning reads (threat, responses), the learner's
  bookkeeping (``immune_memory_learning``) and the candidates query: classified, settled
  threats with no unfinished response that changed since they were learned, and learned
  threats that were reopened.

Like every repository, this one never commits.
"""

from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime
from typing import Any, Final
from uuid import UUID, uuid5

from sqlalchemy import Row, Table, and_, func, or_, select, tuple_, update
from sqlalchemy.dialects.postgresql import insert

from packages.database.models import (
    AnomalyResultRecord,
    FeatureVectorRecord,
    ImmuneMemoryEncounterRecord,
    ImmuneMemoryLearningRecord,
    ImmuneMemoryRecord,
    ResponseActionRecord,
    SecurityEventRecord,
    ThreatAnomalyRecord,
    ThreatFingerprintRecord,
    ThreatRecord,
)
from packages.database.repository import Repository
from packages.immune_memory import (
    BEST_ACTION_RULE,
    CONTAINMENT_ACTIONS,
    CURRENT_BEHAVIOR_VERSION,
    OUTCOME_RULE,
    ActionOutcome,
    ActionStats,
    Aggregate,
    BehaviorEvidence,
    Classification,
    ContainmentAction,
    Contribution,
    Fingerprint,
    FingerprintType,
    MemorySnapshot,
    Severity,
    behavior_evidence,
    fingerprint_behavior,
    require_supported,
    sample_success,
)
from packages.immune_memory.learning import (
    FINAL_STATUSES,
    UNFINISHED_RESPONSE_STATUSES,
    ResponseFacts,
    ThreatFacts,
)

FINGERPRINT_NAMESPACE: Final = UUID("bb0bd42f-0b79-4532-9b66-bc51eccf66ac")
MAX_TRACE: Final = 10_000
_MEMORY: Final[Table] = ImmuneMemoryRecord.__table__  # type: ignore[assignment]
_ENCOUNTERS: Final[Table] = ImmuneMemoryEncounterRecord.__table__  # type: ignore[assignment]
_LEARNING: Final[Table] = ImmuneMemoryLearningRecord.__table__  # type: ignore[assignment]


class MemoryConflictError(RuntimeError):
    """A memory changed although its row lock was held (a broken invariant)."""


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


MEMORY_NAMESPACE: Final = UUID("0dffa6c0-9993-4299-87f7-be0d7498d524")
ENCOUNTER_NAMESPACE: Final = UUID("e532d169-811b-4a58-87a0-141f39c58387")
MAX_ENCOUNTERS: Final = 100_000


def memory_row_id(fingerprint: Fingerprint) -> UUID:
    """The deterministic id of the memory of a fingerprint (type, version and digest)."""
    return uuid5(
        MEMORY_NAMESPACE,
        f"{fingerprint.fingerprint_type}/{fingerprint.fingerprint_version}/{fingerprint.value}",
    )


def encounter_row_id(memory_id: UUID, threat_id: UUID, sequence: int) -> UUID:
    """The deterministic id of a threat's ``sequence``-th encounter in a memory."""
    return uuid5(ENCOUNTER_NAMESPACE, f"{memory_id}/{threat_id}/{sequence}")


@dataclass(frozen=True, slots=True)
class NewEncounter:
    """What the learner concluded about one threat, ready to be appended."""

    threat_id: UUID
    classification: Classification
    threat_status: str
    threat_type: str
    severity: Severity
    threat_first_seen: datetime
    threat_last_seen: datetime
    classified_at: datetime
    evidence: Mapping[str, Any]
    evidence_sha256: str
    response_id: UUID | None = None
    action: ContainmentAction | None = None
    action_outcome: ActionOutcome | None = None
    outcome_rule: str = OUTCOME_RULE

    @property
    def action_success(self) -> bool | None:
        """Derived, never supplied: see :func:`packages.immune_memory.sample_success`."""
        return sample_success(self.classification, self.action_outcome)

    def contribution(self) -> Contribution:
        """What this encounter adds to its memory's aggregate when current."""
        return Contribution(
            classification=self.classification,
            severity=self.severity,
            action=self.action,
            action_success=self.action_success,
        )


@dataclass(frozen=True, slots=True)
class EncounterRow:
    """A stored encounter (evidence)."""

    id: UUID
    memory_id: UUID
    threat_id: UUID
    sequence: int
    memory_revision: int
    classification: Classification
    threat_status: str
    threat_type: str
    severity: Severity
    threat_first_seen: datetime
    threat_last_seen: datetime
    classified_at: datetime
    response_id: UUID | None
    action: ContainmentAction | None
    action_outcome: ActionOutcome | None
    action_success: bool | None
    outcome_rule: str
    evidence: Mapping[str, Any]
    evidence_sha256: str
    created_at: datetime

    def contribution(self) -> Contribution:
        """What this encounter adds to its memory's aggregate when current."""
        return Contribution(
            classification=self.classification,
            severity=self.severity,
            action=self.action,
            action_success=self.action_success,
        )


@dataclass(frozen=True, slots=True)
class AppendResult:
    """What appending an encounter did to a memory."""

    memory: MemorySnapshot
    previous: MemorySnapshot | None
    encounter: EncounterRow | None
    superseded: EncounterRow | None
    created_memory: bool

    @property
    def changed(self) -> bool:
        """Whether an encounter was appended (``False``: the evidence was already current)."""
        return self.encounter is not None

    @property
    def best_action_changed(self) -> bool:
        """Whether the best action differs from before (a new memory counts from none)."""
        before = None if self.previous is None else self.previous.best_action
        return self.changed and before != self.memory.best_action


@dataclass(frozen=True, slots=True)
class LearningState:
    """What the learner last concluded about a threat, and the watermarks it saw."""

    threat_id: UUID
    memory_id: UUID
    encounter_id: UUID
    classification: Classification
    evidence_sha256: str
    threat_updated_at: datetime
    responses_updated_at: datetime | None


@dataclass(frozen=True, slots=True)
class MemoryHeader:
    """A memory's identity, revision and seen interval, read without validating its counts.

    Enough to rebuild a memory whose stored aggregate is internally inconsistent
    (ADIS-P45-006); everything else reads full :class:`MemorySnapshot` values.
    """

    memory_id: UUID
    fingerprint: Fingerprint
    revision: int
    first_seen: datetime
    last_seen: datetime


@dataclass(frozen=True, slots=True)
class LearningCandidate:
    """A threat the learner should evaluate, and its position in the candidate order."""

    threat_id: UUID
    updated_at: datetime

    @property
    def position(self) -> tuple[datetime, UUID]:
        """The ``(updated_at, id)`` key candidates are ordered by."""
        return (self.updated_at, self.threat_id)


@dataclass(frozen=True, slots=True)
class Recomputed:
    """A memory's aggregate and seen interval rebuilt from its encounters."""

    aggregate: Aggregate
    first_seen: datetime | None
    last_seen: datetime | None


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
                # No conflict target (ADIS-P45-001): the id derives from the scheme key, so a
                # racing insert may collide on either unique index; both mean "exists".
                .on_conflict_do_nothing()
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

    # --- memory and encounters (5.2) ------------------------------------------------------

    async def memory(
        self, fingerprint: Fingerprint, *, for_update: bool = False
    ) -> MemorySnapshot | None:
        """The memory of a fingerprint (type, version and digest), or ``None``.

        ``for_update`` takes the row lock that serializes every writer of this memory.
        """
        statement = select(_MEMORY).where(
            _MEMORY.c.fingerprint_type == fingerprint.fingerprint_type,
            _MEMORY.c.fingerprint_version == fingerprint.fingerprint_version,
            _MEMORY.c.fingerprint == fingerprint.value,
        )
        if for_update:
            statement = statement.with_for_update()
        row = (await self.session.execute(statement)).one_or_none()
        return None if row is None else _snapshot(row)

    async def current_encounter(self, memory_id: UUID, threat_id: UUID) -> EncounterRow | None:
        """The threat's current (highest sequence) encounter in the memory, if any."""
        row = (
            await self.session.execute(
                select(_ENCOUNTERS)
                .where(_ENCOUNTERS.c.memory_id == memory_id, _ENCOUNTERS.c.threat_id == threat_id)
                .order_by(_ENCOUNTERS.c.sequence.desc())
                .limit(1)
            )
        ).one_or_none()
        return None if row is None else _encounter(row)

    async def current_encounter_as_of(
        self, memory_id: UUID, threat_id: UUID, revision: int
    ) -> EncounterRow | None:
        """The threat's current encounter as the memory stood at ``revision``.

        Encounters are append-only and each records the revision it produced, so this is
        exact: the highest-sequence encounter of the threat that produced ``revision`` or
        an earlier one.
        """
        row = (
            await self.session.execute(
                select(_ENCOUNTERS)
                .where(
                    _ENCOUNTERS.c.memory_id == memory_id,
                    _ENCOUNTERS.c.threat_id == threat_id,
                    _ENCOUNTERS.c.memory_revision <= revision,
                )
                .order_by(_ENCOUNTERS.c.sequence.desc())
                .limit(1)
            )
        ).one_or_none()
        return None if row is None else _encounter(row)

    async def append_encounter(
        self,
        fingerprint: Fingerprint,
        encounter: NewEncounter,
        *,
        metadata: Mapping[str, Any] | None = None,
    ) -> AppendResult:
        """Make ``encounter`` the threat's current encounter in the fingerprint's memory.

        - The first encounter of a fingerprint creates its memory (revision 1); concurrent
          creators insert one row, the others update it.
        - Otherwise the memory row is locked (``FOR UPDATE``): every writer of one memory
          serializes, so the aggregate is read, changed and written without lost updates.
        - Evidence equal to the threat's current encounter (same hash), or a retraction of
          a threat that has nothing to retract, appends nothing.
        - Otherwise the encounter is appended with the next sequence; the aggregate
          replaces the old current encounter's contribution by the new one; the revision
          grows by one and is recorded on the encounter.

        Raises:
            LookupError: A retraction for a fingerprint without memory.
            MemoryConflictError: The locked row changed (impossible unless the lock or the
                database guarantees were bypassed).
        """
        identity = memory_row_id(fingerprint)
        if encounter.classification != "retracted":
            first = Aggregate().replace(None, encounter.contribution())
            inserted = (
                await self.session.execute(
                    insert(_MEMORY)
                    .values(
                        id=identity,
                        fingerprint_type=fingerprint.fingerprint_type,
                        fingerprint_version=fingerprint.fingerprint_version,
                        fingerprint=fingerprint.value,
                        first_seen=encounter.threat_first_seen,
                        last_seen=encounter.threat_last_seen,
                        best_action=first.best_action,
                        best_action_rule=BEST_ACTION_RULE,
                        revision=1,
                        metadata=dict(metadata or {}),
                        **_counters(first),
                    )
                    # No conflict target (ADIS-P45-001): the id derives from the fingerprint,
                    # so a racing insert may collide on either unique index.
                    .on_conflict_do_nothing()
                    .returning(_MEMORY.c.id)
                )
            ).scalar_one_or_none()
            if inserted is not None:
                row = await self._insert_encounter(identity, encounter, sequence=1, revision=1)
                created = await self.memory(fingerprint)
                if created is None:  # pragma: no cover - inserted in this transaction
                    raise MemoryConflictError("the new memory vanished inside its transaction")
                return AppendResult(created, None, row, None, created_memory=True)
        previous = await self.memory(fingerprint, for_update=True)
        if previous is None:
            raise LookupError("nothing to retract: the fingerprint has no memory")
        current = await self.current_encounter(previous.memory_id, encounter.threat_id)
        retracting = encounter.classification == "retracted"
        if (current is not None and current.evidence_sha256 == encounter.evidence_sha256) or (
            retracting and (current is None or current.classification == "retracted")
        ):
            return AppendResult(previous, previous, None, None, created_memory=False)
        aggregate = previous.aggregate.replace(
            None if current is None else current.contribution(), encounter.contribution()
        )
        revision = previous.revision + 1
        changed = await self.session.execute(
            update(_MEMORY)
            .where(_MEMORY.c.id == previous.memory_id, _MEMORY.c.revision == previous.revision)
            .values(
                first_seen=min(previous.first_seen, encounter.threat_first_seen),
                last_seen=max(previous.last_seen, encounter.threat_last_seen),
                best_action=aggregate.best_action,
                revision=revision,
                **_counters(aggregate),
            )
        )
        if getattr(changed, "rowcount", 0) != 1:
            raise MemoryConflictError("the memory changed under its row lock")
        row = await self._insert_encounter(
            previous.memory_id,
            encounter,
            sequence=1 if current is None else current.sequence + 1,
            revision=revision,
        )
        updated = await self.memory(fingerprint)
        if updated is None:  # pragma: no cover - locked in this transaction
            raise MemoryConflictError("the memory vanished under its row lock")
        return AppendResult(updated, previous, row, current, created_memory=False)

    async def _insert_encounter(
        self, memory_id: UUID, encounter: NewEncounter, *, sequence: int, revision: int
    ) -> EncounterRow:
        row = (
            await self.session.execute(
                insert(_ENCOUNTERS)
                .values(
                    id=encounter_row_id(memory_id, encounter.threat_id, sequence),
                    memory_id=memory_id,
                    threat_id=encounter.threat_id,
                    sequence=sequence,
                    memory_revision=revision,
                    classification=encounter.classification,
                    threat_status=encounter.threat_status,
                    threat_type=encounter.threat_type,
                    severity=encounter.severity,
                    threat_first_seen=encounter.threat_first_seen,
                    threat_last_seen=encounter.threat_last_seen,
                    classified_at=encounter.classified_at,
                    response_id=encounter.response_id,
                    action=encounter.action,
                    action_outcome=encounter.action_outcome,
                    action_success=encounter.action_success,
                    outcome_rule=encounter.outcome_rule,
                    evidence=dict(encounter.evidence),
                    evidence_sha256=encounter.evidence_sha256,
                )
                .returning(*_ENCOUNTERS.c)
            )
        ).one()
        return _encounter(row)

    async def encounters(
        self, memory_id: UUID, *, current_only: bool = False, limit: int = 10_000
    ) -> list[EncounterRow]:
        """The memory's encounters in revision order, or only each threat's current one.

        Provenance: every aggregate can be traced to these rows and their threats and
        responses.
        """
        if not 1 <= limit <= MAX_ENCOUNTERS:
            raise ValueError(f"limit must be between 1 and {MAX_ENCOUNTERS}")
        statement = select(_ENCOUNTERS).where(_ENCOUNTERS.c.memory_id == memory_id)
        if current_only:
            later = _ENCOUNTERS.alias("later")
            statement = statement.where(
                ~select(later.c.id)
                .where(
                    later.c.memory_id == _ENCOUNTERS.c.memory_id,
                    later.c.threat_id == _ENCOUNTERS.c.threat_id,
                    later.c.sequence > _ENCOUNTERS.c.sequence,
                )
                .exists()
            )
        statement = statement.order_by(_ENCOUNTERS.c.memory_revision).limit(limit)
        return [_encounter(row) for row in (await self.session.execute(statement)).all()]

    async def threat_encounters(self, threat_id: UUID) -> list[EncounterRow]:
        """Everything memory concluded about one threat, oldest first."""
        rows = await self.session.execute(
            select(_ENCOUNTERS)
            .where(_ENCOUNTERS.c.threat_id == threat_id)
            .order_by(_ENCOUNTERS.c.created_at, _ENCOUNTERS.c.sequence)
        )
        return [_encounter(row) for row in rows.all()]

    async def recompute(self, memory_id: UUID) -> Recomputed:
        """The memory's aggregate rebuilt from its current encounters (read only).

        The seen interval is the span of every encounter ever appended (it never shrinks).
        """
        current = await self.encounters(memory_id, current_only=True, limit=MAX_ENCOUNTERS)
        span = (
            await self.session.execute(
                select(
                    func.min(_ENCOUNTERS.c.threat_first_seen),
                    func.max(_ENCOUNTERS.c.threat_last_seen),
                ).where(_ENCOUNTERS.c.memory_id == memory_id)
            )
        ).one()
        return Recomputed(
            aggregate=Aggregate.of(row.contribution() for row in current),
            first_seen=span[0],
            last_seen=span[1],
        )

    # --- learning (5.4) ---------------------------------------------------------------------

    async def database_now(self) -> datetime:
        """The database clock (``updated_at`` columns use it)."""
        now: datetime = (await self.session.execute(select(func.now()))).scalar_one()
        return now

    async def threat_facts(self, threat_id: UUID) -> ThreatFacts | None:
        """The threat as learning reads it, or ``None``."""
        row = (
            await self.session.execute(
                select(
                    ThreatRecord.id,
                    ThreatRecord.host_id,
                    ThreatRecord.status,
                    ThreatRecord.severity,
                    ThreatRecord.threat_type,
                    ThreatRecord.first_seen,
                    ThreatRecord.last_seen,
                    ThreatRecord.updated_at,
                ).where(ThreatRecord.id == threat_id)
            )
        ).one_or_none()
        if row is None:
            return None
        return ThreatFacts(
            id=row.id,
            host_id=row.host_id,
            status=row.status,
            severity=row.severity,
            threat_type=row.threat_type,
            first_seen=row.first_seen,
            last_seen=row.last_seen,
            updated_at=row.updated_at,
        )

    async def response_facts(self, threat_id: UUID) -> list[ResponseFacts]:
        """Every Phase 4 response of the threat, oldest first."""
        rows = await self.session.execute(
            select(
                ResponseActionRecord.id,
                ResponseActionRecord.action_type,
                ResponseActionRecord.status,
                ResponseActionRecord.status_reason,
                ResponseActionRecord.dry_run,
                ResponseActionRecord.started_at,
                ResponseActionRecord.created_at,
                ResponseActionRecord.updated_at,
                ResponseActionRecord.rollback_requested_by,
            )
            .where(ResponseActionRecord.threat_id == threat_id)
            .order_by(ResponseActionRecord.created_at, ResponseActionRecord.id)
        )
        return [
            ResponseFacts(
                id=row.id,
                action_type=row.action_type,
                status=row.status,
                status_reason=row.status_reason,
                dry_run=row.dry_run,
                started_at=row.started_at,
                created_at=row.created_at,
                updated_at=row.updated_at,
                rollback_requested_by=row.rollback_requested_by,
            )
            for row in rows.all()
        ]

    async def learning_state(
        self, threat_id: UUID, *, fingerprint_version: int = CURRENT_BEHAVIOR_VERSION
    ) -> LearningState | None:
        """What the learner last concluded about the threat under the scheme, if anything."""
        row = (
            await self.session.execute(
                select(_LEARNING).where(
                    _LEARNING.c.threat_id == threat_id,
                    _LEARNING.c.fingerprint_type == "behavior",
                    _LEARNING.c.fingerprint_version == fingerprint_version,
                )
            )
        ).one_or_none()
        if row is None:
            return None
        mapping = row._mapping
        return LearningState(
            threat_id=mapping["threat_id"],
            memory_id=mapping["memory_id"],
            encounter_id=mapping["encounter_id"],
            classification=mapping["classification"],
            evidence_sha256=mapping["evidence_sha256"],
            threat_updated_at=mapping["threat_updated_at"],
            responses_updated_at=mapping["responses_updated_at"],
        )

    async def save_learning(
        self,
        fingerprint: Fingerprint,
        encounter: EncounterRow,
        *,
        threat_updated_at: datetime,
        responses_updated_at: datetime | None,
    ) -> None:
        """Record the threat's current encounter and the watermarks the learner saw."""
        values = {
            "memory_id": encounter.memory_id,
            "encounter_id": encounter.id,
            "classification": encounter.classification,
            "evidence_sha256": encounter.evidence_sha256,
            "threat_updated_at": threat_updated_at,
            "responses_updated_at": responses_updated_at,
            "evaluated_at": func.now(),
        }
        await self.session.execute(
            insert(_LEARNING)
            .values(
                threat_id=encounter.threat_id,
                fingerprint_type=fingerprint.fingerprint_type,
                fingerprint_version=fingerprint.fingerprint_version,
                **values,
            )
            .on_conflict_do_update(
                index_elements=["threat_id", "fingerprint_type", "fingerprint_version"],
                set_=values,
            )
        )

    async def learning_candidates(
        self,
        *,
        settle_seconds: float,
        limit: int,
        after: tuple[datetime, UUID] | None = None,
        fingerprint_version: int = CURRENT_BEHAVIOR_VERSION,
    ) -> list[LearningCandidate]:
        """Threats the learner should evaluate now, least recently changed first.

        - classified (``resolved``, ``false_positive``), settled, with an opening anomaly
          and no unfinished response, and either never learned or changed (the threat or
          one of its responses) since it was;
        - or learned, not retracted, and no longer classified (reopened), once settled.

        ``after`` continues the order after a position (ADIS-P45-002): a learner walks the
        candidates round-robin, so threats that cannot be learned now (and stay
        candidates) are revisited without hiding the ones behind them.
        """
        if not 1 <= limit <= MAX_TRACE:
            raise ValueError(f"limit must be between 1 and {MAX_TRACE}")
        threats = ThreatRecord.__table__
        responses = ResponseActionRecord.__table__
        learning = _LEARNING
        settled = threats.c.updated_at <= func.now() - func.make_interval(
            0, 0, 0, 0, 0, 0, float(settle_seconds)
        )
        latest_response = (
            select(func.max(responses.c.updated_at))
            .where(responses.c.threat_id == threats.c.id)
            .scalar_subquery()
        )
        unfinished = (
            select(responses.c.id)
            .where(
                responses.c.threat_id == threats.c.id,
                responses.c.status.in_(UNFINISHED_RESPONSE_STATUSES),
            )
            .exists()
        )
        opened = (
            select(ThreatAnomalyRecord.anomaly_result_id)
            .where(
                ThreatAnomalyRecord.threat_id == threats.c.id,
                ThreatAnomalyRecord.relation == "opened",
            )
            .exists()
        )
        classified = threats.c.status.in_(FINAL_STATUSES)
        to_learn = and_(
            classified,
            opened,
            ~unfinished,
            or_(
                learning.c.threat_id.is_(None),
                learning.c.threat_updated_at.is_distinct_from(threats.c.updated_at),
                learning.c.responses_updated_at.is_distinct_from(latest_response),
            ),
        )
        to_retract = and_(
            ~classified,
            learning.c.threat_id.is_not(None),
            learning.c.classification != "retracted",
        )
        statement = (
            select(threats.c.id)
            .select_from(
                threats.outerjoin(
                    learning,
                    and_(
                        learning.c.threat_id == threats.c.id,
                        learning.c.fingerprint_type == "behavior",
                        learning.c.fingerprint_version == fingerprint_version,
                    ),
                )
            )
            .where(
                settled,
                or_(to_learn, to_retract),
                *(
                    ()
                    if after is None
                    else (tuple_(threats.c.updated_at, threats.c.id) > tuple_(*after),)
                ),
            )
            .order_by(threats.c.updated_at, threats.c.id)
            .limit(limit)
        )
        rows = (await self.session.execute(statement.add_columns(threats.c.updated_at))).all()
        return [LearningCandidate(threat_id=row[0], updated_at=row[1]) for row in rows]

    async def store_recomputed(
        self, memory: MemoryHeader | MemorySnapshot, recomputed: Recomputed
    ) -> MemorySnapshot:
        """Write a recomputed aggregate (rebuild), one revision later; returns the result.

        Raises:
            MemoryConflictError: The memory changed since ``memory`` was read under lock.
        """
        first_seen = recomputed.first_seen or memory.first_seen
        last_seen = recomputed.last_seen or memory.last_seen
        changed = await self.session.execute(
            update(_MEMORY)
            .where(_MEMORY.c.id == memory.memory_id, _MEMORY.c.revision == memory.revision)
            .values(
                first_seen=min(first_seen, memory.first_seen),
                last_seen=max(last_seen, memory.last_seen),
                best_action=recomputed.aggregate.best_action,
                revision=memory.revision + 1,
                **_counters(recomputed.aggregate),
            )
        )
        if getattr(changed, "rowcount", 0) != 1:
            raise MemoryConflictError("the memory changed under its row lock")
        stored = await self.memory(memory.fingerprint)
        if stored is None:  # pragma: no cover - locked in this transaction
            raise MemoryConflictError("the memory vanished under its row lock")
        return stored

    async def memory_headers(
        self, *, limit: int = 1_000, after: UUID | None = None
    ) -> list[MemoryHeader]:
        """Every memory's header, by id (keyset pages), whatever its counts hold."""
        if not 1 <= limit <= MAX_TRACE:
            raise ValueError(f"limit must be between 1 and {MAX_TRACE}")
        statement = select(_MEMORY).order_by(_MEMORY.c.id).limit(limit)
        if after is not None:
            statement = statement.where(_MEMORY.c.id > after)
        return [_header(row) for row in (await self.session.execute(statement)).all()]

    async def memory_header(
        self, memory_id: UUID, *, for_update: bool = False
    ) -> MemoryHeader | None:
        """One memory's header (optionally locked), whatever its counts hold."""
        statement = select(_MEMORY).where(_MEMORY.c.id == memory_id)
        if for_update:
            statement = statement.with_for_update()
        row = (await self.session.execute(statement)).one_or_none()
        return None if row is None else _header(row)

    async def memories(
        self, *, limit: int = 1_000, after: UUID | None = None
    ) -> list[MemorySnapshot]:
        """Every memory, by id (keyset pages), for rebuilds and inspection."""
        if not 1 <= limit <= MAX_TRACE:
            raise ValueError(f"limit must be between 1 and {MAX_TRACE}")
        statement = select(_MEMORY).order_by(_MEMORY.c.id).limit(limit)
        if after is not None:
            statement = statement.where(_MEMORY.c.id > after)
        return [_snapshot(row) for row in (await self.session.execute(statement)).all()]


def _stored(row: ThreatFingerprintRecord, *, created: bool) -> StoredFingerprint:
    return StoredFingerprint(
        id=row.id,
        threat_id=row.threat_id,
        fingerprint=Fingerprint.of(row.fingerprint_type, row.fingerprint_version, row.fingerprint),
        source_anomaly_result_id=row.source_anomaly_result_id,
        normalized_input=dict(row.normalized_input),
        created=created,
    )


def _counters(aggregate: Aggregate) -> dict[str, int]:
    values = {
        "encounter_count": aggregate.encounter_count,
        "verified_threat_count": aggregate.verified_threat_count,
        "false_positive_count": aggregate.false_positive_count,
        "response_sample_count": aggregate.response_sample_count,
        "severity_rank_sum": aggregate.severity_rank_sum,
    }
    for action, stats in aggregate.actions.items():
        values[f"{action}_samples"] = stats.samples
        values[f"{action}_successes"] = stats.successes
    return values


def _header(row: Row[Any]) -> MemoryHeader:
    mapping = row._mapping
    return MemoryHeader(
        memory_id=mapping["id"],
        fingerprint=Fingerprint.of(
            mapping["fingerprint_type"], mapping["fingerprint_version"], mapping["fingerprint"]
        ),
        revision=mapping["revision"],
        first_seen=mapping["first_seen"],
        last_seen=mapping["last_seen"],
    )


def _snapshot(row: Row[Any]) -> MemorySnapshot:
    mapping = row._mapping
    aggregate = Aggregate(
        encounter_count=mapping["encounter_count"],
        verified_threat_count=mapping["verified_threat_count"],
        false_positive_count=mapping["false_positive_count"],
        severity_rank_sum=mapping["severity_rank_sum"],
        actions={
            action: ActionStats(
                samples=mapping[f"{action}_samples"], successes=mapping[f"{action}_successes"]
            )
            for action in CONTAINMENT_ACTIONS
        },
    )
    return MemorySnapshot(
        memory_id=mapping["id"],
        fingerprint=Fingerprint.of(
            mapping["fingerprint_type"], mapping["fingerprint_version"], mapping["fingerprint"]
        ),
        revision=mapping["revision"],
        first_seen=mapping["first_seen"],
        last_seen=mapping["last_seen"],
        aggregate=aggregate,
        best_action=mapping["best_action"],
    )


def _encounter(row: Row[Any]) -> EncounterRow:
    mapping = row._mapping
    return EncounterRow(
        id=mapping["id"],
        memory_id=mapping["memory_id"],
        threat_id=mapping["threat_id"],
        sequence=mapping["sequence"],
        memory_revision=mapping["memory_revision"],
        classification=mapping["classification"],
        threat_status=mapping["threat_status"],
        threat_type=mapping["threat_type"],
        severity=mapping["severity"],
        threat_first_seen=mapping["threat_first_seen"],
        threat_last_seen=mapping["threat_last_seen"],
        classified_at=mapping["classified_at"],
        response_id=mapping["response_id"],
        action=mapping["action"],
        action_outcome=mapping["action_outcome"],
        action_success=mapping["action_success"],
        outcome_rule=mapping["outcome_rule"],
        evidence=dict(mapping["evidence"]),
        evidence_sha256=mapping["evidence_sha256"],
        created_at=mapping["created_at"],
    )
