"""Pure weighted fusion, availability policy, danger escalation, level and reason codes."""

import math
from collections.abc import Mapping, Sequence
from datetime import UTC, datetime

from packages.features import EventFeatureVector
from packages.fusion.contracts import (
    Contribution,
    FusionResult,
    ReasonCode,
    input_fingerprint,
    refused_in_strict,
    result_level,
)
from packages.fusion.danger import assess
from packages.fusion.errors import DetectorUnavailableError, InvalidDetectorResultError
from packages.fusion.levels import ScoreSample, adapt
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
