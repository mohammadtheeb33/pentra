"""Normalized validated contributions and the authoritative final anomaly event.

The event is ``detector.anomaly_fused`` version 3 for ``weighted-mean-v6`` (version 2 plus
the network decision), version 2 for levelled results (``weighted-mean-v3`` to ``v5``: a
detection level and its evidence; ``v4`` adds the anomaly score ``S`` and the danger
assessment, ``v5`` the novelty assessment) and version 1, unchanged, for earlier
algorithms.
"""

import hashlib
import json
import math
from typing import Annotated, Any, Final, Literal, Self
from uuid import UUID, uuid5

from pydantic import BaseModel, ConfigDict, Field, JsonValue, ValidationError, model_validator

from packages.autoencoder.result import AEInferenceResult
from packages.detection.result import InferenceResult
from packages.events import EventEnvelope
from packages.events.canonical.v1 import Identifier, UtcDatetime
from packages.features.window_record import AnyFeatureVector
from packages.fusion.corroboration import CorroborationEvidence
from packages.fusion.danger import DangerAssessment
from packages.fusion.errors import InvalidDetectorResultError
from packages.fusion.incidents import DANGER_CLASSES
from packages.fusion.known import KnownAssessment, effective_threshold, known_score
from packages.fusion.levels import DETECTION_LEVELS, DetectionLevel, LevelEvidence
from packages.fusion.network import (
    DecisionContext,
    NetworkDecision,
    effective_mode,
    floored_level,
    restrictions,
    validated_levels,
    window_evidence,
)
from packages.fusion.novelty import NoveltyAssessment
from packages.fusion.policy import DETECTORS, DetectorName, FusionPolicy, Score
from packages.statistical.result import StatisticalResult

NAMESPACE = UUID("b83f71bf-738f-4d9a-9c74-8310084816c3")
DetectorResult = InferenceResult | AEInferenceResult | StatisticalResult
# "history_unavailable" is no longer produced (baseline outages are retried before any
# result is saved); it remains readable in evidence stored by earlier versions.
MissingReason = Literal[
    "not_loaded",
    "inference_failed",
    "history_unavailable",
    "insufficient_history",
    "network_learning",
    "feature_state_incomplete",
]
ReasonCode = Literal[
    "HIGH_IF_SCORE",
    "HIGH_AE_RECONSTRUCTION_ERROR",
    "HIGH_STATISTICAL_DEVIATION",
    "MULTI_MODEL_AGREEMENT",
    "DEGRADED_MODEL_SET",
    "STATISTICAL_WARMUP",
    "DANGER_SIGNAL",
    "NOVELTY_SIGNAL",
    "SURGE_SIGNAL",
    "KNOWN_THREAT",
]
FINAL_EVENT_TYPE: Final = "detector.anomaly_fused"
LEVELLED_EVENT_VERSION: Final = 2
"""Event version of levelled results; results without a level keep version 1."""
NETWORK_EVENT_VERSION: Final = 3
"""Event version of ``weighted-mean-v6`` results (the network decision)."""
EXPECTED_ABSTENTIONS: frozenset[MissingReason] = frozenset(
    {"insufficient_history", "network_learning", "feature_state_incomplete"}
)
"""Missing reasons that are normal operation, not detector failures: statistical warm-up,
and under ``weighted-mean-v6`` a network still learning or a vector of an overflowed state."""
NETWORK_ABSTENTIONS: Final[frozenset[MissingReason]] = frozenset(
    {"network_learning", "feature_state_incomplete"}
)
"""Abstentions only ``weighted-mean-v6`` produces."""


def refused_in_strict(policy: FusionPolicy, reason: MissingReason | None) -> bool:
    """Whether strict mode must refuse a result because a detector is missing for ``reason``.

    Under ``weighted-mean-v2`` only genuine failures are refused: statistical warm-up is
    an expected abstention and fuses the remaining detectors. ``v1`` refused everything.
    """
    return policy.algorithm == "weighted-mean-v1" or reason not in EXPECTED_ABSTENTIONS


def input_fingerprint(vector: AnyFeatureVector) -> str:
    """Bind replay identity to all canonical content, including observation knowledge time."""
    return hashlib.sha256(
        json.dumps(vector.model_dump(mode="json"), sort_keys=True, separators=(",", ":")).encode()
    ).hexdigest()


def anomaly_id(vector_id: UUID, fusion_version: str) -> UUID:
    """One first-committed authoritative result per feature and policy version."""
    return uuid5(NAMESPACE, f"{vector_id}/{fusion_version}")


class ModelIdentity(BaseModel):
    """Exact detector version and, for statistics, policy/baseline fingerprints."""

    model_config = ConfigDict(frozen=True, extra="forbid")
    name: str
    version: str
    registry_version_id: UUID | None = None
    policy_fingerprint: str | None = None
    baseline_fingerprint: str | None = None


class Contribution(BaseModel):
    """A validated score or explicit abstention, with the original result snapshot."""

    model_config = ConfigDict(frozen=True, extra="forbid")
    score: Score | None
    missing_reason: MissingReason | None
    model: ModelIdentity | None
    result_id: UUID | None
    result: dict[str, JsonValue] | None


def contribution(
    name: DetectorName, result: DetectorResult, vector: AnyFeatureVector, *, expected_version: str
) -> Contribution:
    """Adapt stable public contracts, rejecting forged/invalid results rather than clipping."""
    try:
        checked: DetectorResult
        if name == "isolation_forest" and isinstance(result, InferenceResult):
            checked = InferenceResult.model_validate(result.model_dump(warnings=False))
        elif name == "autoencoder" and isinstance(result, AEInferenceResult):
            checked = AEInferenceResult.model_validate(result.model_dump(warnings=False))
        elif name == "statistical" and isinstance(result, StatisticalResult):
            checked = StatisticalResult.model_validate(result.model_dump(warnings=False))
        else:
            raise ValueError("wrong detector result type")
        if (
            checked.feature_vector_id != vector.id
            or checked.event_id != vector.event_id
            or checked.host_id != vector.host_id
            or checked.feature_schema_version != vector.feature_schema_version
        ):
            raise ValueError("detector result lineage mismatch")
        missing: MissingReason | None = None
        version: str
        if isinstance(checked, StatisticalResult):
            version = checked.algorithm_version
            raw_score = (
                result.statistical_anomaly_score if isinstance(result, StatisticalResult) else None
            )
            identity = ModelIdentity(
                name="statistical",
                version=version,
                policy_fingerprint=checked.policy_fingerprint,
                baseline_fingerprint=checked.baseline_fingerprint,
            )
            if checked.observation_time != vector.window_end or checked.known_at != vector.known_at:
                raise ValueError("statistical observation mismatch")
            if checked.insufficient_history:
                missing = "insufficient_history"
        else:
            version = checked.model_version
            if not isinstance(result, InferenceResult | AEInferenceResult):
                raise ValueError("wrong scored result type")
            raw_score = result.anomaly_score
            identity = ModelIdentity(
                name=(checked.registry_model_name or checked.model_name)
                if isinstance(checked, InferenceResult)
                else checked.model_name,
                version=version,
                registry_version_id=checked.registry_version_id,
            )
        if version != expected_version or type(raw_score) not in (int, float):
            raise ValueError("detector version or score type mismatch")
        # Validate the raw value before warm-up abstention can hide an invalid output.
        valid = Contribution(
            score=raw_score,
            missing_reason=None,
            model=identity,
            result_id=checked.id,
            result=checked.model_dump(mode="json"),
        )
        return (
            valid.model_copy(update={"score": None, "missing_reason": missing})
            if missing
            else valid
        )
    except (ValueError, TypeError, AttributeError, ValidationError):
        raise InvalidDetectorResultError(
            "invalid detector result, lineage or model version"
        ) from None


def result_level(
    adapted: DetectionLevel,
    policy: FusionPolicy,
    danger: DangerAssessment | None,
    novelty: NoveltyAssessment | None = None,
) -> DetectionLevel:
    """The highest of the adapted level and the danger and novelty scores' base levels.

    Danger and novelty map onto the *base* starts: an attack pattern, or a deviation the
    clean baseline never showed, keeps its level even when the host's thresholds were
    raised by its own history.
    """
    if policy.levels is None:
        return adapted
    levels = [adapted]
    for assessment in (danger, novelty):
        if assessment is not None:
            levels.append(policy.levels.base.level(assessment.score))
    return max(levels, key=DETECTION_LEVELS.index)


class FusionResult(BaseModel):
    """Complete immutable scoring evidence; confidence is omitted as scientifically unsupported."""

    model_config = ConfigDict(frozen=True, extra="forbid", hide_input_in_errors=True)
    feature_vector_id: UUID
    event_id: UUID
    host_id: Identifier
    feature_schema_version: str
    input_sha256: Annotated[str, Field(pattern=r"^[a-f0-9]{64}$")]
    fusion_version: str
    policy: FusionPolicy
    if_score: Score | None
    ae_score: Score | None
    stat_score: Score | None
    final_anomaly_score: Score
    degraded: bool
    missing_detectors: Annotated[tuple[DetectorName, ...], Field(max_length=3)]
    effective_weights: dict[DetectorName, Score]
    reason_codes: Annotated[tuple[ReasonCode, ...], Field(max_length=8)]
    model_versions: dict[DetectorName, ModelIdentity | None]
    detector_results: dict[DetectorName, Contribution]
    created_at: UtcDatetime
    detection_level: DetectionLevel | None = None
    level_evidence: LevelEvidence | None = None
    anomaly_score: Score | None = None
    """``S``, the weighted detector mean, when danger escalation can raise the final score."""
    danger: DangerAssessment | None = None
    novelty: NoveltyAssessment | None = None
    """Novelty against the clean baseline (``weighted-mean-v5``; ``v6``: the bundle's)."""
    decision: NetworkDecision | None = None
    """The per-network decision (``weighted-mean-v6`` only)."""
    known: KnownAssessment | None = None
    """Known-threat evidence of the bundle's model (``weighted-mean-v6`` only, Step 2.13)."""
    corroboration: CorroborationEvidence | None = None
    """How the window's level became the published one (``weighted-mean-v7`` only)."""

    @model_validator(mode="after")
    def _consistent(self) -> Self:
        if self.fusion_version != self.policy.version:
            raise ValueError("fusion version disagrees with policy")
        if any(
            set(values) != set(DETECTORS)
            for values in (
                self.detector_results,
                self.model_versions,
                self.effective_weights,
            )
        ):
            raise ValueError("fusion evidence must describe each detector")
        missing = tuple(name for name in DETECTORS if self.detector_results[name].score is None)
        if self.missing_detectors != missing or self.degraded != bool(missing):
            raise ValueError("fusion degradation disagrees with inputs")
        total = math.fsum(self.policy.weights[name] for name in DETECTORS if name not in missing)
        refused = any(
            refused_in_strict(self.policy, self.detector_results[name].missing_reason)
            for name in missing
        )
        network = self.policy.network is not None
        if (
            network
            and any(
                self.detector_results[name].missing_reason not in EXPECTED_ABSTENTIONS
                for name in missing
            )
            and total <= 0
        ):
            raise ValueError("fusion evidence violates availability policy")
        if not network and any(
            self.detector_results[name].missing_reason in NETWORK_ABSTENTIONS for name in missing
        ):
            raise ValueError("only network algorithms abstain for the network's state")
        if (total <= 0 and not network) or (self.policy.mode == "strict" and refused):
            raise ValueError("fusion evidence violates availability policy")
        for name, component_score in zip(
            DETECTORS, (self.if_score, self.ae_score, self.stat_score), strict=True
        ):
            item = self.detector_results[name]
            expected_weight = 0.0 if name in missing else self.policy.weights[name] / total
            if (
                item.score != component_score
                or self.model_versions[name] != item.model
                or self.effective_weights[name] != expected_weight
                or (item.score is None) != (item.missing_reason is not None)
            ):
                raise ValueError("fusion evidence disagrees with components or weights")
        expected = (
            math.fsum(
                self.effective_weights[name] * item.score
                for name, item in self.detector_results.items()
                if item.score is not None
            )
            / math.fsum(self.effective_weights.values())
            if total > 0
            else 0.0
        )
        if network:
            self._check_network(expected)
            return self
        if self.decision is not None or self.known is not None or self.corroboration is not None:
            raise ValueError("only network algorithms carry a network decision")
        if self.policy.danger is None:
            if self.anomaly_score is not None or self.danger is not None:
                raise ValueError("only danger algorithms carry an anomaly score and danger")
            if self.final_anomaly_score != expected:
                raise ValueError("final score disagrees with saved evidence")
        elif (
            self.danger is None
            or self.anomaly_score != expected
            or (("DANGER_SIGNAL" in self.reason_codes) != (self.danger.score > 0))
        ):
            raise ValueError("final score disagrees with saved anomaly and danger evidence")
        elif self.policy.novelty is None:
            if self.novelty is not None or "NOVELTY_SIGNAL" in self.reason_codes:
                raise ValueError("only novelty algorithms carry novelty evidence")
            if self.final_anomaly_score != max(expected, self.danger.score):
                raise ValueError("final score disagrees with saved anomaly and danger evidence")
        elif (
            self.novelty is None
            or self.final_anomaly_score != max(expected, self.danger.score, self.novelty.score)
            or (("NOVELTY_SIGNAL" in self.reason_codes) != (self.novelty.score > 0))
        ):
            raise ValueError("final score disagrees with saved novelty evidence")
        if self.policy.levels is not None:
            if self.detection_level is None or self.level_evidence is None:
                raise ValueError("a levelled fusion result needs its level and evidence")
            self.level_evidence.check(self.policy.levels)
            if self.detection_level != result_level(
                self.level_evidence.thresholds.level(self.final_anomaly_score),
                self.policy,
                self.danger,
                self.novelty,
            ):
                raise ValueError("detection level disagrees with its thresholds")
        elif self.detection_level is not None or self.level_evidence is not None:
            raise ValueError("only levelled fusion algorithms carry a detection level")
        return self

    def _check_network(self, anomaly: float) -> None:
        """Recompute the ``v6`` decision from the stored evidence (packages.fusion.network)."""
        decision, danger, levels, evidence = (
            self.decision,
            self.danger,
            self.policy.levels,
            self.level_evidence,
        )
        if decision is None or danger is None or levels is None or evidence is None:
            raise ValueError("a network result needs its decision, danger and level evidence")
        network_policy = self.policy.network
        if network_policy is None:
            raise ValueError("a network decision needs the network policy")
        evidence.check(levels)
        if self.anomaly_score != anomaly:
            raise ValueError("network decision disagrees with the detector mean")
        abstained = {name: self.detector_results[name].missing_reason for name in DETECTORS}
        if not decision.state_complete:
            if any(reason != "feature_state_incomplete" for reason in abstained.values()):
                raise ValueError("every detector abstains on an incomplete vector")
        elif decision.mode == "learning" and any(
            abstained[name] != "network_learning" for name in ("isolation_forest", "autoencoder")
        ):
            raise ValueError("models abstain while the network is learning")
        novelty_score = 0.0 if self.novelty is None else self.novelty.score
        if self.novelty is not None and (
            decision.mode == "learning"
            or not decision.state_complete
            or decision.novelty_baseline_sha256 is None
        ):
            raise ValueError("novelty needs the bundle's baseline and complete features")
        if (decision.surge_score is not None) == decision.state_complete:
            raise ValueError("surge evidence belongs to incomplete vectors only")
        point = decision.operating_point
        known = self.known
        if known is not None:
            if decision.mode == "learning" or not decision.state_complete:
                raise ValueError(
                    "known-threat evidence needs a scoring bundle and complete features"
                )
            if known.effective_threshold != effective_threshold(
                known.threshold, point
            ) or known.score != known_score(
                known.probability,
                known.effective_threshold,
                medium=levels.base.medium,
                critical=levels.base.critical,
            ):
                raise ValueError("known-threat evidence disagrees with its probability")
        known_value = known.score if known is not None and known.enforced else 0.0
        shift = 0.0 if point is None else point.anomaly_shift
        statistics = self.detector_results["statistical"].score
        statistics_shifted = 0.0 if statistics is None else max(0.0, statistics - shift)
        surge = 0.0 if decision.surge_score is None else decision.surge_score
        base = levels.base
        thresholds = evidence.thresholds
        full = max(max(0.0, anomaly - shift), danger.score, novelty_score, known_value, surge)
        model_free = max(statistics_shifted, danger.score, surge)
        if (
            decision.shifted_anomaly != max(0.0, anomaly - shift)
            or decision.full_score != full
            or decision.model_free_score != model_free
            or decision.full_level
            != floored_level(
                thresholds, base, full, (danger.score, novelty_score, known_value, surge)
            )
            or decision.model_free_level
            != floored_level(thresholds, base, model_free, (danger.score, surge))
        ):
            raise ValueError("network decision disagrees with its evidence")
        mode, reasons = effective_mode(
            network_policy,
            DecisionContext(
                network_id=decision.network_id,
                requested_mode=decision.requested_mode,
                bundle_id=decision.bundle_id,
                operating_point=point,
                critical_verified=decision.critical_verified,
                scope_changed=decision.scope_changed,
            ),
        )
        if (decision.mode, decision.mode_reasons) != (mode, reasons):
            raise ValueError("network decision mode disagrees with its context")
        enforcing = mode == "enforcing"
        score = full if enforcing else model_free
        level = decision.full_level if enforcing else decision.model_free_level
        settings, stored = self.policy.corroboration, self.corroboration
        if (settings is None) != (stored is None):
            raise ValueError("exactly the corroboration algorithms carry corroboration evidence")
        if settings is not None and stored is not None:
            current = window_evidence(
                base,
                danger,
                enforcing=enforcing,
                shifted_anomaly=max(0.0, anomaly - shift),
                statistics_shifted=statistics_shifted,
                novelty=novelty_score,
                known=known_value,
                surge=surge,
            )
            if (
                stored.current != current
                or stored.window_level != level
                or (stored.validated_high, stored.validated_critical)
                != validated_levels(base, danger, point)
            ):
                raise ValueError("corroboration evidence disagrees with the window's evidence")
            stored.check(settings, 0.0 if point is None else point.scale)
            kept_classes = {
                DANGER_CLASSES.get(signal.signal, "anomaly_other") for signal in danger.signals
            }
            for item in stored.suppressed:
                if (
                    item.evidence_class != DANGER_CLASSES.get(item.signal, "anomaly_other")
                    or item.evidence_class in kept_classes
                ):
                    raise ValueError("muted evidence disagrees with the kept danger evidence")
            level = stored.level
        others = max(
            (max(0.0, anomaly - shift), danger.score, novelty_score, known_value)
            if enforcing
            else (statistics_shifted, danger.score)
        )
        surge_only = surge > 0 and surge >= score and surge > others
        if (
            self.final_anomaly_score != score
            or self.detection_level != level
            or decision.detected_severity != level
            or decision.eligibility_reasons
            != restrictions(
                mode,
                state_complete=decision.state_complete,
                severity=level,
                critical_verified=decision.critical_verified,
                surge_only=surge_only,
            )
        ):
            raise ValueError("network decision publishes another severity than its rules")
        for code, active in (
            ("DANGER_SIGNAL", danger.score > 0),
            ("NOVELTY_SIGNAL", novelty_score > 0),
            ("SURGE_SIGNAL", surge > 0),
            ("KNOWN_THREAT", known_value > 0),
        ):
            if (code in self.reason_codes) != active:
                raise ValueError("network decision reason codes disagree with its evidence")

    @property
    def event_version(self) -> int:
        """3 for network decisions, 2 for levelled results, 1 for the earlier algorithms."""
        if self.policy.network is not None:
            return NETWORK_EVENT_VERSION
        return LEVELLED_EVENT_VERSION if self.policy.levelled else 1

    def evidence(self) -> dict[str, Any]:
        """Canonical JSON evidence; results of earlier algorithms serialize exactly as before."""
        excluded: dict[str, Any] = {}
        policy_excluded: set[str] = set()
        if self.policy.danger is None:
            excluded |= {"anomaly_score": True, "danger": True}
            policy_excluded.add("danger")
        if self.policy.novelty is None and self.policy.network is None:
            excluded["novelty"] = True
            policy_excluded.add("novelty")
        elif self.policy.novelty is None:
            policy_excluded.add("novelty")
        if self.policy.network is None:
            excluded["decision"] = True
            policy_excluded.add("network")
        if self.known is None:  # absent known evidence leaves v6 payloads unchanged
            excluded["known"] = True
        if self.corroboration is None:  # and so does the v7 layer
            excluded["corroboration"] = True
        if self.policy.corroboration is None:
            policy_excluded.add("corroboration")
        if not self.policy.levelled:
            excluded |= {"detection_level": True, "level_evidence": True}
            policy_excluded.add("levels")
        if policy_excluded:
            excluded["policy"] = policy_excluded
        return self.model_dump(mode="json", exclude=excluded or None)

    @property
    def id(self) -> UUID:
        """Deterministic logical identity; inference times/model reloads do not replace a row."""
        return anomaly_id(self.feature_vector_id, self.fusion_version)

    def to_envelope(self, *, producer: str, trace_id: str) -> EventEnvelope:
        """The final ``detector.anomaly_fused`` event, the only kind on ``adis.anomalies``."""
        return EventEnvelope(
            event_id=self.id,
            event_type=FINAL_EVENT_TYPE,
            event_version=self.event_version,
            timestamp=self.created_at,
            producer=producer,
            trace_id=trace_id,
            payload={**self.evidence(), "id": str(self.id)},
        )
