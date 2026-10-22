"""Pure weighted fusion, availability policy, detection level and bounded reason codes."""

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
)
from packages.fusion.errors import DetectorUnavailableError, InvalidDetectorResultError
from packages.fusion.levels import ScoreSample, adapt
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
) -> FusionResult:
    """Combine validated signals; zero-weight signals cannot inflate agreement reasons.

    Under a levelled policy the final score also gets a detection level whose starts are
    adapted from ``score_history``: the host's earlier final scores under the same fusion
    version, known before ``vector`` (empty means warm-up: the base starts apply).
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
    score = numerator / math.fsum(effective.values())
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
        detection_level=None if level_evidence is None else level_evidence.thresholds.level(score),
        level_evidence=level_evidence,
    )
