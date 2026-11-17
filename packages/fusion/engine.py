"""Pure weighted fusion, availability policy, danger escalation, level and reason codes."""

import math
from collections.abc import Mapping, Sequence
from datetime import UTC, datetime
from uuid import UUID

from packages.features import EventFeatureVector
from packages.features.window_record import AnyFeatureVector
from packages.fusion.contracts import (
    Contribution,
    FusionResult,
    MissingReason,
    ReasonCode,
    input_fingerprint,
    refused_in_strict,
    result_level,
)
from packages.fusion.corroboration import (
    CorroborationEvidence,
    SuppressedEvidence,
    decide,
    prior_hits,
)
from packages.fusion.danger import DangerAssessment, DangerEvidence, assess
from packages.fusion.errors import DetectorUnavailableError, InvalidDetectorResultError
from packages.fusion.incidents import DANGER_CLASSES
from packages.fusion.known import assess_known
from packages.fusion.levels import ScoreSample, adapt
from packages.fusion.network import (
    DecisionContext,
    NetworkDecision,
    effective_mode,
    floored_level,
    restrictions,
    scaled_novelty_policy,
    surge_score,
    validated_levels,
    window_evidence,
)
from packages.fusion.novelty import NoveltyBaseline, assess_novelty
from packages.fusion.policy import DETECTORS, DetectorName, FusionPolicy

HIGH_REASONS: dict[DetectorName, ReasonCode] = {
    "isolation_forest": "HIGH_IF_SCORE",
    "autoencoder": "HIGH_AE_RECONSTRUCTION_ERROR",
    "statistical": "HIGH_STATISTICAL_DEVIATION",
}


def fuse(
    vector: EventFeatureVector,
    inputs: Mapping[DetectorName, Contribution],
    policy: FusionPolicy,
    *,
    score_history: Sequence[ScoreSample] = (),
    novelty_baseline: NoveltyBaseline | None = None,
) -> FusionResult:
    """Combine validated signals; zero-weight signals cannot inflate agreement reasons.

    Under a levelled policy the final score also gets a detection level whose starts are
    adapted from ``score_history``: the host's earlier final scores under the same fusion
    version, known before ``vector`` (empty means warm-up: the base starts apply). Under a
    danger policy (``weighted-mean-v4``) the final score is ``max(S, danger)`` and the
    level is at least the danger score's base level. Under ``weighted-mean-v5`` novelty
    against ``novelty_baseline`` (the one the policy pins) joins the maximum likewise.

    Raises:
        DetectorUnavailableError: Under ``v5`` without the pinned baseline, or for a
            vector of another feature set (a deployment error, never a degraded result).
    """
    policy = FusionPolicy.model_validate(policy.model_dump())
    if set(inputs) != set(DETECTORS):
        raise InvalidDetectorResultError("fusion needs an explicit status for all three detectors")
    try:
        signals = {
            name: Contribution.model_validate(inputs[name].model_dump()) for name in DETECTORS
        }
    except ValueError:
        raise InvalidDetectorResultError("invalid fusion contribution") from None
    for value in signals.values():
        if (value.score is None) != (value.missing_reason is not None):
            raise InvalidDetectorResultError("score availability disagrees with detector status")
        if value.score is not None and (value.model is None or value.result_id is None):
            raise InvalidDetectorResultError("scored detector lacks version traceability")
    missing = tuple(name for name in DETECTORS if signals[name].score is None)
    total = math.fsum(policy.weights[name] for name in DETECTORS if name not in missing)
    refused = tuple(
        name for name in missing if refused_in_strict(policy, signals[name].missing_reason)
    )
    if policy.mode == "strict" and refused:
        raise DetectorUnavailableError("strict fusion refuses a genuinely unavailable detector")
    if total <= 0:
        raise DetectorUnavailableError("fusion has insufficient available detector weight")
    effective = {
        name: 0.0 if name in missing else policy.weights[name] / total for name in DETECTORS
    }
    numerator = math.fsum(
        effective[name] * value.score for name, value in signals.items() if value.score is not None
    )
    # Normalize the representable effective weights; positive weighted means remain in [0, 1].
    anomaly = numerator / math.fsum(effective.values())
    danger = None if policy.danger is None else assess(policy.danger, vector.features)
    novelty = None
    if policy.novelty is not None:
        if (
            novelty_baseline is None
            or novelty_baseline.sha256 != policy.novelty.baseline_sha256
            or vector.feature_schema_version != policy.novelty.feature_set_version
        ):
            raise DetectorUnavailableError(
                "weighted-mean-v5 needs its pinned novelty baseline and vectors of its feature set"
            )
        novelty = assess_novelty(policy.novelty, novelty_baseline, vector.features)
    score = max(
        anomaly,
        0.0 if danger is None else danger.score,
        0.0 if novelty is None else novelty.score,
    )
    reasons: list[ReasonCode] = []
    for name in DETECTORS:
        component_score = signals[name].score
        if (
            effective[name] > 0
            and component_score is not None
            and component_score >= policy.high_score
        ):
            reasons.append(HIGH_REASONS[name])
    if len(reasons) >= 2:
        reasons.append("MULTI_MODEL_AGREEMENT")
    if missing:
        reasons.append("DEGRADED_MODEL_SET")
    if policy.algorithm != "weighted-mean-v1" and any(
        signals[name].missing_reason == "insufficient_history" for name in missing
    ):
        reasons.append("STATISTICAL_WARMUP")
    if danger is not None and danger.score > 0:
        reasons.append("DANGER_SIGNAL")
    if novelty is not None and novelty.score > 0:
        reasons.append("NOVELTY_SIGNAL")
    level_evidence = (
        None
        if policy.levels is None
        else adapt(policy.levels, score_history, observed_at=vector.window_end)
    )
    return FusionResult(
        feature_vector_id=vector.id,
        event_id=vector.event_id,
        host_id=vector.host_id,
        feature_schema_version=vector.feature_schema_version,
        input_sha256=input_fingerprint(vector),
        fusion_version=policy.version,
        policy=policy,
        if_score=signals["isolation_forest"].score,
        ae_score=signals["autoencoder"].score,
        stat_score=signals["statistical"].score,
        final_anomaly_score=score,
        degraded=bool(missing),
        missing_detectors=missing,
        effective_weights=effective,
        reason_codes=tuple(reasons),
        model_versions={name: value.model for name, value in signals.items()},
        detector_results=signals,
        created_at=datetime.now(UTC),
        detection_level=None
        if level_evidence is None
        else result_level(level_evidence.thresholds.level(score), policy, danger, novelty),
        level_evidence=level_evidence,
        anomaly_score=None if danger is None else anomaly,
        danger=danger,
        novelty=novelty,
    )


def _abstain(reason: MissingReason) -> Contribution:
    return Contribution(score=None, missing_reason=reason, model=None, result_id=None, result=None)


def _mute(
    danger: DangerAssessment, muted: Mapping[str, UUID]
) -> tuple[DangerAssessment, tuple[SuppressedEvidence, ...]]:
    """Move the signals of muted classes out of the assessment (context entries, v7)."""
    kept: list[DangerEvidence] = []
    suppressed: list[SuppressedEvidence] = []
    for signal in danger.signals:
        name = DANGER_CLASSES.get(signal.signal, "anomaly_other")
        entry = muted.get(name)
        if entry is None:
            kept.append(signal)
            continue
        suppressed.append(
            SuppressedEvidence(
                signal=signal.signal,
                feature=signal.feature,
                value=signal.value,
                score=signal.score,
                evidence_class=name,
                entry_id=entry,
            )
        )
    remaining = DangerAssessment(
        score=max((item.score for item in kept if item.floor), default=0.0),
        signals=tuple(kept),
    )
    return remaining, tuple(suppressed)


def fuse_network(
    vector: AnyFeatureVector,
    inputs: Mapping[DetectorName, Contribution],
    policy: FusionPolicy,
    *,
    context: DecisionContext,
    score_history: Sequence[ScoreSample] = (),
) -> FusionResult:
    """The ``weighted-mean-v6`` decision of one vector (see :mod:`packages.fusion.network`).

    The engine enforces the abstentions itself: on an incomplete vector every detector
    abstains (``feature_state_incomplete``); while the network learns, the models do
    (``network_learning``). Novelty and surge use the bundle's baseline in ``context``.

    Raises:
        DetectorUnavailableError: A genuinely unavailable detector under strict mode, or a
            baseline of another feature set than the vector.
    """
    policy = FusionPolicy.model_validate(policy.model_dump())
    network_policy, levels, danger_policy = policy.network, policy.levels, policy.danger
    if network_policy is None or levels is None or danger_policy is None:
        raise InvalidDetectorResultError("fuse_network needs a weighted-mean-v6 policy")
    if set(inputs) != set(DETECTORS):
        raise InvalidDetectorResultError("fusion needs an explicit status for all three detectors")
    try:
        signals = {
            name: Contribution.model_validate(inputs[name].model_dump()) for name in DETECTORS
        }
    except ValueError:
        raise InvalidDetectorResultError("invalid fusion contribution") from None
    mode, mode_reasons = effective_mode(network_policy, context)
    if not context.state_complete:
        signals = {name: _abstain("feature_state_incomplete") for name in DETECTORS}
    elif mode == "learning":
        for name in ("isolation_forest", "autoencoder"):
            signals[name] = _abstain("network_learning")
    for value in signals.values():
        if (value.score is None) != (value.missing_reason is not None):
            raise InvalidDetectorResultError("score availability disagrees with detector status")
        if value.score is not None and (value.model is None or value.result_id is None):
            raise InvalidDetectorResultError("scored detector lacks version traceability")
    missing = tuple(name for name in DETECTORS if signals[name].score is None)
    if policy.mode == "strict" and any(
        refused_in_strict(policy, signals[name].missing_reason) for name in missing
    ):
        raise DetectorUnavailableError("strict fusion refuses a genuinely unavailable detector")
    total = math.fsum(policy.weights[name] for name in DETECTORS if name not in missing)
    effective = {
        name: 0.0 if name in missing or total <= 0 else policy.weights[name] / total
        for name in DETECTORS
    }
    anomaly = (
        math.fsum(
            effective[name] * value.score
            for name, value in signals.items()
            if value.score is not None
        )
        / math.fsum(effective.values())
        if total > 0
        else 0.0
    )
    point = context.operating_point
    shift = 0.0 if point is None else point.anomaly_shift
    demoted = set() if point is None else set(point.demoted_rules)
    kept = tuple(rule for rule in danger_policy.rules if rule.signal not in demoted)
    danger = assess(danger_policy.model_copy(update={"rules": kept}), vector.features)
    suppressed: tuple[SuppressedEvidence, ...] = ()
    if policy.corroboration is not None and context.suppressed:
        danger, suppressed = _mute(danger, context.suppressed)
    base = levels.base
    baseline = context.novelty_baseline
    if baseline is not None and baseline.feature_set_version != vector.feature_schema_version:
        raise DetectorUnavailableError("the bundle's novelty baseline is of another feature set")
    scaled = (
        None
        if baseline is None
        else scaled_novelty_policy(
            baseline, point, medium=base.medium, high=base.high, critical=base.critical
        )
    )
    novelty = None
    if (
        scaled is not None
        and baseline is not None
        and mode != "learning"
        and context.state_complete
    ):
        novelty = assess_novelty(scaled, baseline, vector.features)
    known = (
        assess_known(context.known, point, medium=base.medium, critical=base.critical)
        if context.known is not None and mode != "learning" and context.state_complete
        else None
    )
    ingest = None if context.state_complete else dict(context.ingest or {})
    surge: float | None = None
    if ingest is not None:
        surge = (
            0.0
            if scaled is None or baseline is None
            else surge_score(network_policy, scaled, baseline, ingest, base)
        )
    level_evidence = adapt(levels, score_history, observed_at=vector.window_end)
    thresholds = level_evidence.thresholds
    statistics = signals["statistical"].score
    statistics_shifted = 0.0 if statistics is None else max(0.0, statistics - shift)
    novelty_value = 0.0 if novelty is None else novelty.score
    surge_value = 0.0 if surge is None else surge
    known_value = known.score if known is not None and known.enforced else 0.0
    shifted = max(0.0, anomaly - shift)
    full = max(shifted, danger.score, novelty_value, known_value, surge_value)
    model_free = max(statistics_shifted, danger.score, surge_value)
    full_level = floored_level(
        thresholds, base, full, (danger.score, novelty_value, known_value, surge_value)
    )
    model_free_level = floored_level(thresholds, base, model_free, (danger.score, surge_value))
    enforcing = mode == "enforcing"
    score = full if enforcing else model_free
    level = full_level if enforcing else model_free_level
    corroboration: CorroborationEvidence | None = None
    if policy.corroboration is not None:
        current = window_evidence(
            base,
            danger,
            enforcing=enforcing,
            shifted_anomaly=shifted,
            statistics_shifted=statistics_shifted,
            novelty=novelty_value,
            known=known_value,
            surge=surge_value,
        )
        validated_high, validated_critical = validated_levels(base, danger, point)
        rules = policy.corroboration.policy(0.0 if point is None else point.scale)
        window = current.window(vector.window_end)
        previous = [item for item in context.previous if item.at < vector.window_end]
        decided = decide(
            window,
            level,
            previous,
            rules,
            validated_high=validated_high,
            validated_critical=validated_critical,
        )
        corroboration = CorroborationEvidence(
            current=current,
            window_level=level,
            prior_hits=prior_hits(window, previous, rules),
            risk=decided.risk,
            previous_windows=len(previous),
            validated_high=validated_high,
            validated_critical=validated_critical,
            level=decided.level,
            reasons=decided.reasons,
            suppressed=suppressed,
        )
        level = decided.level
    others = max(
        (shifted, danger.score, novelty_value, known_value)
        if enforcing
        else (statistics_shifted, danger.score)
    )
    restricting = restrictions(
        mode,
        state_complete=context.state_complete,
        severity=level,
        critical_verified=context.critical_verified,
        surge_only=surge_value > 0 and surge_value >= score and surge_value > others,
    )
    reasons: list[ReasonCode] = []
    for name in DETECTORS:
        component_score = signals[name].score
        if (
            effective[name] > 0
            and component_score is not None
            and component_score >= policy.high_score
        ):
            reasons.append(HIGH_REASONS[name])
    if len(reasons) >= 2:
        reasons.append("MULTI_MODEL_AGREEMENT")
    if missing:
        reasons.append("DEGRADED_MODEL_SET")
    if any(signals[name].missing_reason == "insufficient_history" for name in missing):
        reasons.append("STATISTICAL_WARMUP")
    if danger.score > 0:
        reasons.append("DANGER_SIGNAL")
    if novelty_value > 0:
        reasons.append("NOVELTY_SIGNAL")
    if surge_value > 0:
        reasons.append("SURGE_SIGNAL")
    if known_value > 0:
        reasons.append("KNOWN_THREAT")
    decision = NetworkDecision(
        network_id=context.network_id,
        requested_mode=context.requested_mode,
        mode=mode,
        mode_reasons=mode_reasons,
        bundle_id=context.bundle_id,
        calibration_id=context.calibration_id,
        operating_point=point,
        novelty_baseline_sha256=None if baseline is None else baseline.sha256,
        state_complete=context.state_complete,
        ingest=ingest,
        critical_verified=context.critical_verified,
        scope_changed=context.scope_changed,
        shifted_anomaly=shifted,
        surge_score=surge,
        full_score=full,
        full_level=full_level,
        model_free_score=model_free,
        model_free_level=model_free_level,
        detected_severity=level,
        automated_response_eligibility="restricted" if restricting else "eligible",
        eligibility_reasons=restricting,
        critical_calibration_status="verified" if context.critical_verified else "unverified",
    )
    return FusionResult(
        feature_vector_id=vector.id,
        event_id=vector.event_id,
        host_id=vector.host_id,
        feature_schema_version=vector.feature_schema_version,
        input_sha256=input_fingerprint(vector),
        fusion_version=policy.version,
        policy=policy,
        if_score=signals["isolation_forest"].score,
        ae_score=signals["autoencoder"].score,
        stat_score=signals["statistical"].score,
        final_anomaly_score=score,
        degraded=bool(missing),
        missing_detectors=missing,
        effective_weights=effective,
        reason_codes=tuple(reasons),
        model_versions={name: value.model for name, value in signals.items()},
        detector_results=signals,
        created_at=datetime.now(UTC),
        detection_level=level,
        level_evidence=level_evidence,
        anomaly_score=anomaly,
        danger=danger,
        novelty=novelty,
        decision=decision,
        known=known,
        corroboration=corroboration,
    )
