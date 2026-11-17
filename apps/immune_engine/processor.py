"""One final anomaly → threat context → recommendations, in one database transaction.

For each accepted final anomaly, :class:`ImmuneProcessor`:

1. **Verifies it against the stored authority.** The ``adis.anomaly_results`` row must
   exist and agree with the event on feature vector, event, host, fusion version and
   final score; otherwise :class:`AnomalyNotStoredError` or :class:`AnomalyMismatchError`
   (the pipeline quarantines the record).
2. **Serializes per host.** A transaction-scoped advisory lock on the host is taken, so
   concurrent workers and redeliveries of the same anomaly cannot race.
3. **Relates it to a threat, deterministically.**
   - An anomaly already linked keeps its threat.
   - One with a final score below ``IMMUNE_THREAT_MIN_SCORE`` gets no threat.
   - Otherwise it joins the host's most recently seen ``open`` or ``investigating``
     threat whose seen interval overlaps the observation time
     ± ``IMMUNE_THREAT_JOIN_WINDOW_SECONDS`` (the event is linked, and score and
     severity only rise).
   - Failing that, it opens a new threat from its event.

   ``threat_anomalies`` records the relation once per anomaly.
4. **Records the authoritative rule recommendation.** The inputs come from the sources in
   :mod:`packages.immune.context` and are stored with the decision, together with the
   reason codes and the policy version. With immune memory (Phase 5), the threat's
   behavior fingerprint is ensured (from its opening anomaly) and looked up; the typed
   memory context is stored with the decision, ``known_threat`` becomes the analyst's
   flag *or* memory recognition, and the memory signal adds its visible reason codes. A
   lookup that cannot reach Supabase raises (the pipeline retries it): no decision is
   recorded with an invented memory state. Memory is advisory: it decides nothing about
   execution, which stays with the eligibility interlock and Phase 4.
5. **Records whether the rule decision may be executed** (``execution_eligibility``, the
   pre-Phase-4 interlock of :mod:`packages.response.eligibility`). An active response is
   executable only with an approved calibration for this environment whose threshold the
   score reaches, complete (non-degraded) detection, and evidence whose every event came
   from a source trusted for the host. Passive decisions are recorded as not executable
   without querying anything.
6. **Optionally records a shadow DQN recommendation.** This happens when a DQN is loaded.
   Its observation is built with the artifact's own encoding, and the operator gates it
   would violate are stored with it. It never replaces the rule decision.

Replaying an anomaly finds the link and both decisions, and changes nothing. Nothing is
executed: every decision is ``recommendation_only`` (enforced by a database CHECK).
"""

import logging
import time
from collections.abc import Callable
from dataclasses import dataclass
from datetime import timedelta
from typing import TYPE_CHECKING, Any, Literal, cast
from uuid import UUID

from sqlalchemy.ext.asyncio import AsyncSession

from packages.calibration import detector_identity
from packages.config import ImmuneSettings
from packages.database import Database
from packages.database.repositories import (
    CalibrationRepository,
    DecisionRow,
    ImmuneMemoryRepository,
    ImmuneRepository,
    StoredAnomaly,
    ThreatRepository,
)
from packages.dqn.contract import OBSERVATION_VERSION
from packages.dqn.errors import DQNError
from packages.dqn.observation import ObservationInputs, encode
from packages.dqn.policy import DQNPolicy
from packages.immune.context import (
    CONFIDENCE_SOURCE,
    NO_EXECUTED_RESPONSES_SUCCESS_RATE,
    RULE_STATE_VERSION,
    anomaly_level,
    anomaly_severity,
    evidence_coverage,
    level_source,
    more_severe,
    opens_threat,
    telemetry_rates,
)
from packages.immune.intake import FinalAnomaly
from packages.immune_memory import FingerprintError, MemoryContext
from packages.response import (
    ACTIVE_RESPONSES,
    RESPONSE_TIERS,
    BaselinePolicyEngine,
    CalibrationView,
    Decision,
    EvidenceSources,
    PolicyInput,
    ResponsePolicy,
    ResponseTier,
    assess,
    gate_violations,
)
from packages.response.eligibility import MAX_LISTED_CLIENTS
from packages.threats import ThreatCreate, ThreatUpdate

if TYPE_CHECKING:
    from apps.immune_engine.memory import MemoryLookup

logger = logging.getLogger(__name__)

Relation = Literal["opened", "joined", "existing"]


class AnomalyNotStoredError(Exception):
    """The final anomaly has no stored authoritative result."""


class AnomalyMismatchError(Exception):
    """The final anomaly disagrees with its stored authoritative result."""


@dataclass(frozen=True, slots=True)
class LoadedDQN:
    """A registry-resolved DQN for shadow recommendations."""

    policy: DQNPolicy
    registry_version_id: UUID


@dataclass(frozen=True, slots=True)
class Outcome:
    """What processing one final anomaly produced."""

    anomaly_result_id: UUID
    host_id: str
    threat_id: UUID | None
    relation: Relation | None
    rule_decision: str
    rule_created: bool
    execution_eligible: bool = False
    execution_blockers: tuple[str, ...] = ()
    eligibility_created: bool = False
    dqn_decision: str | None = None
    dqn_created: bool | None = None
    gate_violations: tuple[str, ...] = ()
    dqn_skipped: str | None = None
    memory_status: str | None = None
    memory_recognition: str | None = None
    memory_fingerprint: str | None = None
    memory_revision: int | None = None
    memory_reason_codes: tuple[str, ...] = ()

    @property
    def duplicate(self) -> bool:
        """Whether every decision already existed (a redelivery)."""
        return not self.rule_created and self.dqn_created is not True


@dataclass(frozen=True, slots=True)
class _Calibration:
    """An approved calibration, detached from its session (cached)."""

    id: UUID
    detectors: dict[str, Any]
    thresholds: dict[ResponseTier, float | None]


class ImmuneProcessor:
    """Applies the steps in the module documentation; owns no connections."""

    def __init__(
        self,
        database: Database,
        *,
        settings: ImmuneSettings,
        policy: ResponsePolicy,
        dqn: LoadedDQN | None = None,
        memory: "MemoryLookup | None" = None,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._database = database
        self._settings = settings
        self._policy = policy
        self._engine = BaselinePolicyEngine(policy)
        self._dqn = dqn
        self._memory = memory
        self._clock = clock
        self._trusted_clients = settings.action_trusted_clients()
        self._calibrations: dict[str, tuple[float, _Calibration | None]] = {}

    @property
    def dqn(self) -> LoadedDQN | None:
        """The shadow DQN, if one is loaded."""
        return self._dqn

    @property
    def memory(self) -> "MemoryLookup | None":
        """The immune memory lookup (``None``: memory disabled)."""
        return self._memory

    async def process(self, anomaly: FinalAnomaly) -> Outcome:
        """Process one accepted final anomaly in one transaction (idempotent).

        Raises:
            AnomalyNotStoredError: No stored authoritative result.
            AnomalyMismatchError: The event disagrees with the stored result.
            sqlalchemy.exc.SQLAlchemyError: Database failures (transient ones are retried
                by the pipeline).
        """
        async with self._database.transaction() as session:
            return await self._process(session, anomaly)

    async def _process(self, session: AsyncSession, anomaly: FinalAnomaly) -> Outcome:
        repo, threats = ImmuneRepository(session), ThreatRepository(session)
        result = anomaly.result
        stored = await repo.stored_anomaly(result.id)
        if stored is None:
            raise AnomalyNotStoredError("the final anomaly has no stored result")
        if (
            stored.feature_vector_id,
            stored.event_id,
            stored.host_id,
            stored.fusion_version,
            stored.final_score,
        ) != (
            result.feature_vector_id,
            result.event_id,
            result.host_id,
            result.fusion_version,
            result.final_anomaly_score,
        ):
            raise AnomalyMismatchError("the final anomaly disagrees with its stored result")
        await repo.lock_host(stored.host_id)
        threat_id, relation = await self._threat(repo, threats, stored, anomaly)
        known = await repo.threat_known(threat_id) if threat_id is not None else False
        rule, inputs, context = await self._rule(repo, stored, anomaly, threat_id, known)
        eligible, blockers, eligibility_created = await self._eligibility(
            session, repo, stored, rule
        )
        outcome = Outcome(
            anomaly_result_id=result.id,
            host_id=stored.host_id,
            threat_id=threat_id,
            relation=relation,
            rule_decision=rule.decision,
            rule_created=rule.created,
            execution_eligible=eligible,
            execution_blockers=blockers,
            eligibility_created=eligibility_created,
            memory_status=None if context is None else context.status,
            memory_recognition=None if context is None else context.recognition,
            memory_fingerprint=None if context is None else context.fingerprint,
            memory_revision=None if context is None else context.memory_revision,
            memory_reason_codes=memory_reason_codes(inputs),
        )
        if self._dqn is None:
            return outcome
        return await self._shadow(repo, stored, anomaly, threat_id, inputs, rule, outcome)

    async def _threat(
        self,
        repo: ImmuneRepository,
        threats: ThreatRepository,
        stored: StoredAnomaly,
        anomaly: FinalAnomaly,
    ) -> tuple[UUID | None, Relation | None]:
        linked = await repo.linked_threat(stored.id)
        if linked is not None:
            return linked, "existing"
        score = anomaly.result.final_anomaly_score
        if not opens_threat(
            anomaly.result,
            self._policy,
            min_score=self._settings.immune_threat_min_score,
            min_level=self._settings.immune_threat_min_level,
        ):
            return None, None
        severity = anomaly_severity(anomaly.result, self._policy)
        window = timedelta(seconds=self._settings.immune_threat_join_window_seconds)
        joinable = await repo.joinable_threat(stored.host_id, stored.observed_at, window)
        if joinable is not None:
            await threats.add_events(joinable, [stored.event_id])
            current = await threats.find(joinable)
            if current is not None:
                changes: dict[str, Any] = {}
                if score > current.anomaly_score:
                    changes["anomaly_score"] = score
                raised = more_severe(current.severity, severity)
                if raised != current.severity:
                    changes["severity"] = raised
                if changes:
                    await threats.update(joinable, ThreatUpdate(**changes))
            await repo.link(stored.id, joinable, "joined")
            return joinable, "joined"
        opened = await threats.create(
            ThreatCreate(
                first_event_id=stored.event_id,
                threat_type=self._settings.immune_threat_type,
                severity=severity,
                anomaly_score=score,
                confidence=evidence_coverage(anomaly.result),
                metadata={
                    "opened_by": "adis-immune-engine",
                    "anomaly_result_id": str(stored.id),
                    "fusion_version": stored.fusion_version,
                    "confidence_source": CONFIDENCE_SOURCE,
                },
            )
        )
        await repo.link(stored.id, opened.id, "opened")
        return opened.id, "opened"

    async def _memory_context(
        self, session: AsyncSession, threat_id: UUID | None, stored: StoredAnomaly
    ) -> MemoryContext | None:
        """The threat's memory context; ``None`` without a threat (nothing to look up)."""
        if threat_id is None:
            return None
        if self._memory is None:
            return MemoryContext.unavailable("disabled")
        try:
            fingerprint = await ImmuneMemoryRepository(session).ensure_fingerprint(threat_id)
        except FingerprintError as error:
            logger.warning(
                "the threat's behavior cannot be fingerprinted; deciding without memory",
                extra={
                    "action": "memory_no_fingerprint",
                    "threat_id": str(threat_id),
                    "error_type": type(error).__name__,
                },
            )
            fingerprint = None
        if fingerprint is None:
            context = MemoryContext.unavailable("no_fingerprint")
            self._memory.count(context)
            return context
        return await self._memory.lookup(
            fingerprint.fingerprint, as_of=stored.observed_at, threat_id=threat_id
        )

    async def _rule(
        self,
        repo: ImmuneRepository,
        stored: StoredAnomaly,
        anomaly: FinalAnomaly,
        threat_id: UUID | None,
        known: bool,
    ) -> tuple[DecisionRow, PolicyInput, MemoryContext | None]:
        existing = await repo.decision(stored.id, "rule", self._policy.version)
        if existing is not None:
            return existing, PolicyInput.model_validate(existing.state["inputs"]), None
        settings = self._settings
        criticality, criticality_source = settings.asset_criticality_of(stored.host_id)
        window = timedelta(seconds=settings.immune_recent_alert_window_seconds)
        recent = await repo.recent_detecting_count(
            stored.host_id, since=stored.observed_at - window, until=stored.observed_at
        )
        context = await self._memory_context(repo.session, threat_id, stored)
        signal = None if context is None else context.signal()
        recognized = signal is not None and signal.recognized
        result = anomaly.result
        inputs = PolicyInput(
            anomaly_score=result.final_anomaly_score,
            confidence=evidence_coverage(result),
            known_threat=known or recognized,
            asset_criticality=criticality,
            recent_alert_count=recent,
            memory=signal,
            detection_level=anomaly_level(result, self._policy),
        )
        recommendation = self._engine.recommend(inputs)
        row = await repo.record_decision(
            {
                "anomaly_result_id": stored.id,
                "threat_id": threat_id,
                "host_id": stored.host_id,
                "observed_at": stored.observed_at,
                "policy_type": "rule",
                "role": "authoritative",
                "policy_version": self._policy.version,
                "model_version_id": None,
                "decision": recommendation.decision,
                "disruptive": recommendation.disruptive,
                "execution": recommendation.execution,
                "reason_codes": list(recommendation.reason_codes),
                "constraint_violations": [],
                "state_version": RULE_STATE_VERSION,
                "state": {
                    "inputs": inputs.model_dump(mode="json"),
                    "sources": {
                        "anomaly_score": "fusion.final_anomaly_score",
                        "detection_level": level_source(result, self._policy),
                        "confidence": CONFIDENCE_SOURCE,
                        "known_threat": known_threat_source(threat_id, context),
                        "asset_criticality": criticality_source,
                        "recent_alert_count": "policy_decisions",
                    },
                    "known_threat": {
                        "analyst": known,
                        "immune_memory": None if signal is None else signal.recognized,
                    },
                    "memory": None if context is None else context.model_dump(mode="json"),
                    "algorithm": recommendation.algorithm,
                    "fusion": {
                        "fusion_version": result.fusion_version,
                        "detection_level": result.detection_level,
                        "threshold_context": (
                            None if result.level_evidence is None else result.level_evidence.context
                        ),
                        "degraded": result.degraded,
                        "missing_detectors": list(result.missing_detectors),
                        "reason_codes": list(result.reason_codes),
                    },
                    "feature_vector_id": str(stored.feature_vector_id),
                    "event_id": str(stored.event_id),
                },
                "trace_id": anomaly.trace_id,
            }
        )
        return row, inputs, context

    async def _eligibility(
        self,
        session: AsyncSession,
        repo: ImmuneRepository,
        stored: StoredAnomaly,
        rule: DecisionRow,
    ) -> tuple[bool, tuple[str, ...], bool]:
        """Record, once, whether the rule decision may be executed and why not."""
        recorded = await repo.eligibility(rule.id)
        if recorded is not None:
            return recorded.eligible, tuple(recorded.blockers), False
        decision = cast(Decision, rule.decision)
        environment = self._settings.immune_calibration_environment
        evidence: dict[str, Any] = {
            "anomaly_score": stored.final_score,
            "degraded": stored.degraded,
            "detection_restricted": stored.restricted,
            "calibration_environment": environment,
        }
        if decision in ACTIVE_RESPONSES:
            sources = await self._sources(repo, stored)
            calibration = await self._calibration(session, stored)
            evidence["sources"] = sources.model_dump(mode="json")
            evidence["window_start"] = (
                None if stored.window_start is None else stored.window_start.isoformat()
            )
            evidence["window_end"] = stored.observed_at.isoformat()
            evidence["trusted_shared_clients"] = sorted(self._trusted_clients)
        else:
            sources, calibration = EvidenceSources(), None
            evidence["passive"] = True  # nothing to execute; nothing was queried
        verdict = assess(
            decision,
            anomaly_score=stored.final_score,
            degraded=stored.degraded,
            sources=sources,
            calibration=calibration,
            restricted=stored.restricted,
        )
        evidence["tier"] = verdict.tier
        evidence["threshold"] = verdict.threshold
        created = await repo.record_eligibility(
            {
                "decision_id": rule.id,
                "anomaly_result_id": stored.id,
                "host_id": stored.host_id,
                "decision": decision,
                "eligible": verdict.eligible,
                "blockers": list(verdict.blockers),
                "calibration_id": verdict.calibration_id,
                "assessment_version": verdict.assessment_version,
                "evidence": evidence,
            }
        )
        return verdict.eligible, verdict.blockers, created

    async def _sources(self, repo: ImmuneRepository, stored: StoredAnomaly) -> EvidenceSources:
        """Classify who submitted the events of the anomaly's feature window."""
        if stored.window_start is None:
            return EvidenceSources()
        rows = await repo.evidence_sources(
            stored.host_id,
            stored.event_id,
            window_start=stored.window_start,
            window_end=stored.observed_at,
        )
        counts = {"exclusive": 0, "trusted_shared": 0, "untrusted_shared": 0, "unbound": 0}
        clients: set[str] = set()
        for row in rows:
            if row.ingest_client:
                clients.add(row.ingest_client)
            if row.host_scope == "exclusive":
                counts["exclusive"] += row.events
            elif row.host_scope == "shared":
                trusted = row.ingest_client in self._trusted_clients
                counts["trusted_shared" if trusted else "untrusted_shared"] += row.events
            else:  # an unrestricted client, or no provenance recorded
                counts["unbound"] += row.events
        return EvidenceSources(**counts, clients=tuple(sorted(clients))[:MAX_LISTED_CLIENTS])

    async def _calibration(
        self, session: AsyncSession, stored: StoredAnomaly
    ) -> CalibrationView | None:
        """The approved calibration for the anomaly's fusion version, briefly cached."""
        now = self._clock()
        cached = self._calibrations.get(stored.fusion_version)
        if cached is None or now >= cached[0]:
            record = await CalibrationRepository(session).approved(
                stored.fusion_version, self._settings.immune_calibration_environment
            )
            snapshot = (
                None
                if record is None
                else _Calibration(
                    id=record.id,
                    detectors=detector_identity(record.model_versions),
                    thresholds={
                        tier: _tier_threshold(record.tiers, tier) for tier in RESPONSE_TIERS
                    },
                )
            )
            ttl = self._settings.immune_calibration_cache_seconds
            self._calibrations[stored.fusion_version] = (now + ttl, snapshot)
        else:
            snapshot = cached[1]
        if snapshot is None:
            return None
        return CalibrationView(
            calibration_id=snapshot.id,
            thresholds=snapshot.thresholds,
            same_detectors=snapshot.detectors == detector_identity(stored.model_versions or {}),
        )

    async def _shadow(
        self,
        repo: ImmuneRepository,
        stored: StoredAnomaly,
        anomaly: FinalAnomaly,
        threat_id: UUID | None,
        inputs: PolicyInput,
        rule: DecisionRow,
        outcome: Outcome,
    ) -> Outcome:
        dqn = self._dqn
        if dqn is None:
            return outcome
        version = dqn.policy.policy_version
        existing = await repo.decision(stored.id, "dqn", version)
        if existing is not None:
            return _with_dqn(outcome, existing, tuple(existing.state.get("violations", ())))
        encoding = dqn.policy.metadata.observation_encoding
        window = timedelta(seconds=self._settings.immune_dqn_history_window_seconds)
        history = await repo.recent_decisions(
            stored.host_id,
            policy_type="dqn",
            policy_version=version,
            since=stored.observed_at - window,
            until=stored.observed_at,
            limit=encoding.pressure_window,
        )
        try:
            failed, connections, events = telemetry_rates(stored.features)
            observation_inputs = ObservationInputs(
                anomaly_score=inputs.anomaly_score,
                confidence=inputs.confidence,
                known_threat=inputs.known_threat,
                asset_criticality=inputs.asset_criticality,
                failed_login_rate=failed,
                connection_rate=connections,
                event_rate=events,
                response_success_rate=NO_EXECUTED_RESPONSES_SUCCESS_RATE,
                base_pressure=0.0,
                recent_responses=cast(tuple[Decision, ...], tuple(history)),
            )
            observation = encode(observation_inputs, encoding)
            recommendation = dqn.policy.recommend(observation)
        except (ValueError, DQNError) as error:
            logger.warning(
                "no shadow DQN recommendation for this anomaly",
                extra={
                    "action": "dqn_recommendation_skipped",
                    "anomaly_result_id": str(stored.id),
                    "error_type": type(error).__name__,
                },
            )
            return _replace(outcome, dqn_skipped="invalid_observation")
        violations = gate_violations(
            recommendation.decision,
            inputs,
            self._policy,
            rule_decision=cast(Decision, rule.decision),
        )
        row = await repo.record_decision(
            {
                "anomaly_result_id": stored.id,
                "threat_id": threat_id,
                "host_id": stored.host_id,
                "observed_at": stored.observed_at,
                "policy_type": "dqn",
                "role": "shadow",
                "policy_version": version,
                "model_version_id": dqn.registry_version_id,
                "decision": recommendation.decision,
                "disruptive": recommendation.disruptive,
                "execution": recommendation.execution,
                "reason_codes": [],
                "constraint_violations": list(violations),
                "state_version": OBSERVATION_VERSION,
                "state": {
                    "inputs": observation_inputs.model_dump(mode="json"),
                    "observation": [float(value) for value in observation],
                    "sources": {
                        "policy_inputs": "rule decision inputs",
                        "known_threat": rule.state.get("sources", {}).get(
                            "known_threat", "threat.known_threat"
                        ),
                        "rates": "feature_vector: failed_logins_5m/5, connection_count_5m/5, "
                        "event_rate",
                        "response_success_rate": "no_executed_responses",
                        "base_pressure": "no_defender_load_measurement",
                        "recent_responses": "policy_decisions (this DQN, this host)",
                    },
                    "q_values": recommendation.q_values,
                    "margin": recommendation.margin,
                    "rule_decision": rule.decision,
                    "violations": list(violations),
                },
                "trace_id": anomaly.trace_id,
            }
        )
        return _with_dqn(outcome, row, violations)


def memory_reason_codes(inputs: PolicyInput) -> tuple[str, ...]:
    """The reason codes immune memory added to the rule decision on ``inputs``."""
    if inputs.memory is None:
        return ()
    codes: list[str] = []
    if inputs.memory.recognized:
        codes.append("IMMUNE_MEMORY_RECOGNIZED")
    if inputs.memory.false_positive_history:
        codes.append("IMMUNE_MEMORY_FALSE_POSITIVE_HISTORY")
    return tuple(codes)


def known_threat_source(threat_id: UUID | None, context: MemoryContext | None) -> str:
    """Where ``known_threat`` came from: the analyst's flag, immune memory, or no threat."""
    if threat_id is None:
        return "no_threat"
    if context is not None and context.recognition is not None:
        return "threat.known_threat|immune_memory"
    return "threat.known_threat"


def _tier_threshold(tiers: dict[str, Any], tier: ResponseTier) -> float | None:
    """A stored tier's threshold; anything malformed means no threshold (which blocks)."""
    value = tiers.get(tier)
    threshold = value.get("threshold") if isinstance(value, dict) else None
    return float(threshold) if isinstance(threshold, int | float) else None


def _with_dqn(outcome: Outcome, row: DecisionRow, violations: tuple[str, ...]) -> Outcome:
    return _replace(
        outcome, dqn_decision=row.decision, dqn_created=row.created, gate_violations=violations
    )


def _replace(outcome: Outcome, **changes: Any) -> Outcome:  # noqa: ANN401
    fields = {name: getattr(outcome, name) for name in Outcome.__dataclass_fields__}
    return Outcome(**{**fields, **changes})
