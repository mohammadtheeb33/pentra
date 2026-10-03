"""The immune memory learner: classified threats and verified outcomes into memory.

One cycle (:meth:`MemoryLearner.run_once`):

1. retries the cache refreshes a Redis outage left pending;
2. asks Supabase for the threats to evaluate (``learning_candidates``): classified and
   settled with every response finished and something changed since they were learned,
   or learned and since reopened;
3. learns each in its own transaction (:meth:`MemoryLearner.learn`): fingerprint (from the
   opening anomaly, stored if missing), conclusion (``action-outcome-v1``), encounter
   (appended only if the evidence changed), aggregate and revision, bookkeeping, and the
   audit entries; the cache is fenced before and refreshed after the commit.

Learning is replay-safe (equal evidence appends nothing) and concurrency-safe (the
memory row lock), so several learners may run at once. A transient database error ends
the cycle (the caller backs off); any other error on one threat is logged and counted,
and the others are still learned. Nothing here can execute, approve or authorize a
response: memory only records what Phase 4 already did.
"""

import logging
import time
from dataclasses import dataclass, field
from datetime import datetime
from typing import Final, Literal
from uuid import UUID

from pydantic import JsonValue, ValidationError
from sqlalchemy.ext.asyncio import AsyncSession

from apps.immune_engine.memory import MemoryStore
from apps.immune_engine.metrics import ImmuneMetrics
from packages.config import ImmuneMemorySettings
from packages.database.errors import is_transient_database_error
from packages.database.repositories import (
    AppendResult,
    AuditRepository,
    ImmuneMemoryRepository,
    MemoryHeader,
    NewEncounter,
    StoredFingerprint,
)
from packages.immune_memory import Aggregate, FingerprintError, MemorySnapshot
from packages.immune_memory.learning import Skip, ThreatFacts, blocker, conclude
from packages.security.audit import AuditEntry, AuditEventType
from packages.security.authorization import AuthorizationError, Principal, authorize

logger = logging.getLogger(__name__)

MEMORY_ACTOR: Final = "system:immune-memory"
"""The system principal that writes memory (it holds no response permission)."""

Outcome = Literal["learned", "false_positive", "retracted", "unchanged", "skipped"]


@dataclass(frozen=True, slots=True)
class LearnOutcome:
    """What learning one threat did."""

    threat_id: UUID
    outcome: Outcome
    skip: Skip | None = None
    result: AppendResult | None = None

    @property
    def changed_memory(self) -> MemorySnapshot | None:
        """The memory this learning changed (``None``: nothing appended)."""
        if self.result is None or not self.result.changed:
            return None
        return self.result.memory


@dataclass
class LearningSummary:
    """One learning cycle."""

    evaluated: int = 0
    learned: int = 0
    false_positives: int = 0
    retracted: int = 0
    superseded: int = 0
    unchanged: int = 0
    skipped: dict[str, int] = field(default_factory=dict)
    errors: int = 0
    best_action_changes: int = 0
    pending_refreshes: int = 0

    @property
    def did_work(self) -> bool:
        """Whether anything was appended or failed."""
        return bool(self.learned or self.false_positives or self.retracted or self.errors)

    def add(self, outcome: LearnOutcome) -> None:
        """Count one threat's outcome."""
        self.evaluated += 1
        if outcome.outcome == "learned":
            self.learned += 1
        elif outcome.outcome == "false_positive":
            self.false_positives += 1
        elif outcome.outcome == "retracted":
            self.retracted += 1
        elif outcome.outcome == "unchanged":
            self.unchanged += 1
        else:
            reason = outcome.skip or "unknown"
            self.skipped[reason] = self.skipped.get(reason, 0) + 1
        result = outcome.result
        if result is not None and result.changed and result.superseded is not None:
            self.superseded += 1
        if result is not None and result.best_action_changed:
            self.best_action_changes += 1

    def to_json(self) -> dict[str, JsonValue]:
        """The summary as JSON (command output, logs)."""
        return {
            "evaluated": self.evaluated,
            "learned": self.learned,
            "false_positives": self.false_positives,
            "retracted": self.retracted,
            "superseded": self.superseded,
            "unchanged": self.unchanged,
            "skipped": dict(sorted(self.skipped.items())),
            "errors": self.errors,
            "best_action_changes": self.best_action_changes,
            "pending_refreshes": self.pending_refreshes,
        }


@dataclass(frozen=True, slots=True)
class Rebuilt:
    """One memory's rebuild: its difference (if any) and the memory written (if applied)."""

    difference: dict[str, JsonValue] | None
    written: MemorySnapshot | None


@dataclass
class RebuildReport:
    """Every memory recomputed from its evidence."""

    applied: bool
    memories: int = 0
    differences: list[dict[str, JsonValue]] = field(default_factory=list)

    def to_json(self) -> dict[str, JsonValue]:
        """The report as JSON (command output)."""
        return {
            "applied": self.applied,
            "memories": self.memories,
            "consistent": self.memories - len(self.differences),
            "differences": list(self.differences),
        }


class MemoryLearner:
    """Learns classified threats into immune memory; see the module documentation."""

    def __init__(
        self, store: MemoryStore, *, settings: ImmuneMemorySettings, metrics: ImmuneMetrics
    ) -> None:
        self._store = store
        self._settings = settings
        self._metrics = metrics
        self._cursor: tuple[datetime, UUID] | None = None

    async def run_once(self) -> LearningSummary:
        """One learning cycle (bounded by ``IMMUNE_MEMORY_LEARN_BATCH_SIZE``)."""
        started = time.perf_counter()
        summary = LearningSummary()
        await self._store.retry_refreshes()
        limit = self._settings.immune_memory_learn_batch_size
        async with self._store.database.session() as session:
            candidates = await ImmuneMemoryRepository(session).learning_candidates(
                settle_seconds=self._settings.immune_memory_settle_seconds,
                limit=limit,
                after=self._cursor,
            )
        # Round-robin (ADIS-P45-002): continue after this page next time, and start over
        # once the end is reached, so threats that stay candidates never starve the rest.
        self._cursor = candidates[-1].position if len(candidates) == limit else None
        for threat_id in (candidate.threat_id for candidate in candidates):
            try:
                outcome = await self.learn(threat_id)
            except Exception as error:
                if is_transient_database_error(error) or isinstance(error, OSError | TimeoutError):
                    raise
                summary.errors += 1
                self._metrics.memory_learning_errors.labels(type(error).__name__).inc()
                logger.error(
                    "immune memory could not learn a threat",
                    extra={
                        "action": "memory_learning_failed",
                        "threat_id": str(threat_id),
                        "error_type": type(error).__name__,
                    },
                )
                continue
            summary.add(outcome)
        summary.pending_refreshes = self._store.pending_refreshes
        self._metrics.memory_learning_seconds.observe(time.perf_counter() - started)
        return summary

    async def learn(self, threat_id: UUID) -> LearnOutcome:
        """Learn one threat now (idempotent); see the module documentation."""

        async def work(session: AsyncSession) -> LearnOutcome:
            return await self._learn(session, threat_id)

        outcome = await self._store.write(work, changed=lambda done: done.changed_memory)
        self._count(outcome)
        return outcome

    async def _learn(self, session: AsyncSession, threat_id: UUID) -> LearnOutcome:
        repo = ImmuneMemoryRepository(session)
        threat = await repo.threat_facts(threat_id)
        if threat is None:
            return LearnOutcome(threat_id, "skipped", skip="not_classified")
        state = await repo.learning_state(threat_id)
        responses = await repo.response_facts(threat_id)
        learned = state is not None and state.classification != "retracted"
        skip = blocker(
            threat,
            responses,
            now=await repo.database_now(),
            settle_seconds=self._settings.immune_memory_settle_seconds,
            learned=learned,
        )
        if skip is not None:
            return LearnOutcome(threat_id, "skipped", skip=skip)
        try:
            stored = await repo.ensure_fingerprint(threat_id)
        except FingerprintError:
            stored = None
        if stored is None:
            return LearnOutcome(threat_id, "skipped", skip="no_behavior_evidence")
        conclusion = conclude(threat, responses, stored.fingerprint)
        responses_updated_at = max((r.updated_at for r in responses), default=None)
        result = await repo.append_encounter(
            stored.fingerprint,
            NewEncounter(
                threat_id=threat.id,
                classification=conclusion.classification,
                threat_status=threat.status,
                threat_type=threat.threat_type,
                severity=threat.severity,
                threat_first_seen=threat.first_seen,
                threat_last_seen=threat.last_seen,
                classified_at=threat.updated_at,
                evidence=conclusion.evidence,
                evidence_sha256=conclusion.evidence_sha256,
                response_id=None if conclusion.response is None else conclusion.response.id,
                action=conclusion.action,
                action_outcome=conclusion.outcome,
            ),
            metadata=dict(stored.normalized_input),
        )
        current = result.encounter or await repo.current_encounter(
            result.memory.memory_id, threat.id
        )
        if current is not None:
            await repo.save_learning(
                stored.fingerprint,
                current,
                threat_updated_at=threat.updated_at,
                responses_updated_at=responses_updated_at,
            )
        if not result.changed:
            return LearnOutcome(threat_id, "unchanged", result=result)
        await self._audit(session, threat, stored, result)
        kind: Outcome = "learned"
        if conclusion.classification == "false_positive":
            kind = "false_positive"
        elif conclusion.classification == "retracted":
            kind = "retracted"
        return LearnOutcome(threat_id, kind, result=result)

    async def _audit(
        self,
        session: AsyncSession,
        threat: ThreatFacts,
        stored: StoredFingerprint,
        result: AppendResult,
    ) -> None:
        encounter = result.encounter
        if encounter is None:  # pragma: no cover - only called for a change
            return
        audit = AuditRepository(session)
        before = None if result.previous is None else _state(result.previous)
        after = _state(result.memory)
        metadata: dict[str, JsonValue] = {
            "fingerprint": stored.fingerprint.value,
            "fingerprint_scheme": stored.fingerprint.label,
            "encounter_id": str(encounter.id),
            "sequence": encounter.sequence,
            "classification": encounter.classification,
            "action": encounter.action,
            "action_outcome": encounter.action_outcome,
            "action_success": encounter.action_success,
            "superseded_encounter_id": (
                None if result.superseded is None else str(result.superseded.id)
            ),
        }
        events: list[AuditEventType] = []
        if result.created_memory:
            events.append("memory.created")
        events.append(
            "memory.encounter_retracted"
            if encounter.classification == "retracted"
            else "memory.encounter_appended"
        )
        if encounter.classification == "false_positive":
            events.append("memory.false_positive_learned")
        events.append("memory.aggregate_updated")
        if result.best_action_changed:
            events.append("memory.best_action_changed")
        for event in events:
            await audit.append(
                AuditEntry(
                    event_type=event,
                    actor_type="system",
                    actor_id=MEMORY_ACTOR,
                    resource_type="immune_memory",
                    resource_id=str(result.memory.memory_id),
                    threat_id=threat.id,
                    response_id=encounter.response_id,
                    host_id=threat.host_id,
                    before_state=before,
                    after_state=after,
                    metadata=metadata,
                )
            )
        logger.info(
            "immune memory learned a threat",
            extra={
                "action": "memory_learned",
                "threat_id": str(threat.id),
                "host_id": threat.host_id,
                "fingerprint": stored.fingerprint.value,
                "memory_revision": result.memory.revision,
                "classification": encounter.classification,
                "action_outcome": encounter.action_outcome,
                "best_action": result.memory.best_action,
            },
        )

    async def rebuild(
        self,
        *,
        apply: bool = False,
        operator: Principal | None = None,
        reason: str | None = None,
    ) -> RebuildReport:
        """Recompute every memory from its encounters and report what differs.

        Read-only unless ``apply``: then each differing memory gets the recomputed
        aggregate one revision later (audited as ``memory.rebuilt`` under ``operator``
        with ``reason``, cache refreshed). A correction of learned memory is an
        operator's decision (ADIS-P45-008): it needs ``memory:correct`` and a reason.

        Raises:
            AuthorizationError: ``apply`` without an operator holding ``memory:correct``.
            ValueError: ``apply`` without a reason of 10 to 1,000 characters.
        """
        if apply:
            if operator is None:
                raise AuthorizationError("<nobody>", "memory:correct", "an operator is required")
            authorize(operator, "memory:correct")
            if reason is None or not 10 <= len(reason.strip()) <= 1_000:
                raise ValueError("a memory correction needs a reason of 10 to 1000 characters")
        correction = None if not apply or operator is None else (operator, (reason or "").strip())
        report = RebuildReport(applied=apply)
        after: UUID | None = None
        while True:
            async with self._store.database.session() as session:
                page = await ImmuneMemoryRepository(session).memory_headers(limit=500, after=after)
            if not page:
                return report
            after = page[-1].memory_id
            for listed in page:
                report.memories += 1

                async def work(session: AsyncSession, header: MemoryHeader = listed) -> Rebuilt:
                    return await self._rebuild_one(session, header, correction=correction)

                rebuilt = await self._store.write(work, changed=lambda done: done.written)
                if rebuilt.difference is not None:
                    report.differences.append(rebuilt.difference)

    async def _rebuild_one(
        self,
        session: AsyncSession,
        listed: MemoryHeader,
        *,
        correction: tuple[Principal, str] | None,
    ) -> Rebuilt:
        """One memory recomputed; written only with an authorized ``correction``."""
        repo = ImmuneMemoryRepository(session)
        header = await repo.memory_header(listed.memory_id, for_update=True)
        if header is None:  # pragma: no cover - memories are never deleted
            return Rebuilt(None, None)
        try:
            memory = await repo.memory(header.fingerprint)
        except ValidationError:
            # An internally inconsistent row (ADIS-P45-006): reported, and repaired from
            # its evidence with ``apply``, instead of stopping the whole rebuild.
            memory = None
        recomputed = await repo.recompute(header.memory_id)
        same_seen = (recomputed.first_seen, recomputed.last_seen) == (
            header.first_seen,
            header.last_seen,
        )
        if memory is not None and recomputed.aggregate == memory.aggregate and same_seen:
            return Rebuilt(None, None)
        stored: dict[str, JsonValue] = (
            {"invalid": True, "revision": header.revision} if memory is None else _state(memory)
        )
        difference: dict[str, JsonValue] = {
            "memory_id": str(header.memory_id),
            "fingerprint": header.fingerprint.value,
            "revision": header.revision,
            "stored": stored,
            "recomputed": {
                **_aggregate_state(recomputed.aggregate),
                "first_seen": _iso(recomputed.first_seen),
                "last_seen": _iso(recomputed.last_seen),
            },
        }
        if correction is None:
            return Rebuilt(difference, None)
        written = await repo.store_recomputed(header, recomputed)
        operator, reason = correction
        await AuditRepository(session).append(
            AuditEntry(
                event_type="memory.rebuilt",
                actor_type=operator.actor_type,
                actor_id=operator.actor_id,
                resource_type="immune_memory",
                resource_id=str(header.memory_id),
                before_state=stored,
                after_state=_state(written),
                metadata={"fingerprint": header.fingerprint.value, "reason": reason},
            )
        )
        logger.warning(
            "immune memory rebuilt from its evidence",
            extra={
                "action": "memory_rebuilt",
                "fingerprint": header.fingerprint.value,
                "memory_revision": written.revision,
            },
        )
        return Rebuilt(difference, written)

    def _count(self, outcome: LearnOutcome) -> None:
        self._metrics.memory_learning.labels(outcome.outcome).inc()
        if outcome.skip is not None:
            self._metrics.memory_learning_skips.labels(outcome.skip).inc()
        if outcome.result is not None and outcome.result.best_action_changed:
            self._metrics.memory_best_action_changes.inc()


def _aggregate_state(aggregate: Aggregate) -> dict[str, JsonValue]:
    return {
        "encounter_count": aggregate.encounter_count,
        "verified_threat_count": aggregate.verified_threat_count,
        "false_positive_count": aggregate.false_positive_count,
        "response_sample_count": aggregate.response_sample_count,
        "severity_rank_sum": aggregate.severity_rank_sum,
        "best_action": aggregate.best_action,
        "actions": {
            action: {"samples": stats.samples, "successes": stats.successes}
            for action, stats in aggregate.actions.items()
        },
    }


def _state(memory: MemorySnapshot) -> dict[str, JsonValue]:
    return {
        "revision": memory.revision,
        **_aggregate_state(memory.aggregate),
        "first_seen": _iso(memory.first_seen),
        "last_seen": _iso(memory.last_seen),
    }


def _iso(moment: datetime | None) -> str | None:
    return None if moment is None else moment.isoformat()
