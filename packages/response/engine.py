"""The deterministic baseline response policy: explainable rules over configured thresholds.

The rules run in a fixed order; every step that shapes the decision appends its reason
code (see ``docs/RESPONSE_POLICY.md`` for the full table). Immune memory (Phase 5) adds
two visible codes right after the band (``IMMUNE_MEMORY_RECOGNIZED``,
``IMMUNE_MEMORY_FALSE_POSITIVE_HISTORY``); its recognition reaches the decision only
through ``known_threat`` and the known-threat rules below:

1. **Starting band.** ``baseline-rules-v1``: the anomaly score selects a band; band
   starts are inclusive: ``no_action < monitor < alert < rate_limit < block < isolate``.
   ``baseline-rules-v2``: the anomaly's detection level selects it, one action per level
   (pentra.pdf §3 step 4): ``none`` -> no action, ``low`` -> monitor, ``medium`` -> rate
   limit, ``high`` -> block, ``critical`` -> isolate. An input without a level gets the
   level of its score under the policy's base level starts. ``alert`` is then reached
   only by escalation or a confidence cap.
2. **Escalation (at most one step).** A known threat, or at least
   ``repeat_alert_count`` recent alerts, raises the band by one step, including from
   ``no_action`` to ``monitor``. An asset at or above ``escalate_min_criticality`` does
   the same from ``monitor`` upwards. Several factors still raise by one step only, and
   escalation never reaches ``isolate``: isolation needs the score itself.
3. **Containment confidence.** Rate limiting and anything stronger need
   ``containment_min_confidence``; below it the decision is capped at ``alert``.
4. **Isolation gates.** ``isolate`` also needs ``isolate_min_confidence``,
   corroboration (a known threat or ``isolate_min_recent_alerts`` recent alerts) and an
   asset no more critical than ``isolate_max_criticality``; otherwise ``block``.
5. **Block confidence.** ``block`` needs ``block_min_confidence``; otherwise
   ``rate_limit``.
6. **Deception (opt-in).** With ``honeypot_enabled``, an *unknown* threat whose decision
   is ``rate_limit`` or ``block``, on an asset no more critical than
   ``honeypot_max_criticality`` and with ``honeypot_min_confidence``, is diverted to
   ``deploy_honeypot`` instead.

The engine is pure: no I/O, no clock, no randomness, no state. It only recommends;
executing a disruptive decision is outside this package.
"""

from typing import Final, Protocol

from packages.config import ResponsePolicySettings
from packages.fusion.levels import DetectionLevel
from packages.response.contracts import (
    DISRUPTIVE_DECISIONS,
    Decision,
    PolicyInput,
    ReasonCode,
    Recommendation,
    criticality_rank,
)
from packages.response.policy import ResponsePolicy

NO_ACTION, MONITOR, ALERT, RATE_LIMIT, BLOCK, ISOLATE = range(6)

_LADDER: Final[tuple[Decision, ...]] = (
    "no_action",
    "monitor",
    "alert",
    "rate_limit",
    "block",
    "isolate",
)
_LEVEL_BANDS: Final[dict[DetectionLevel, int]] = {
    "none": NO_ACTION,
    "low": MONITOR,
    "medium": RATE_LIMIT,
    "high": BLOCK,
    "critical": ISOLATE,
}
_BAND_REASONS: Final[tuple[ReasonCode, ...]] = (
    "SCORE_BELOW_MONITOR_THRESHOLD",
    "SCORE_IN_MONITOR_BAND",
    "SCORE_IN_ALERT_BAND",
    "SCORE_IN_RATE_LIMIT_BAND",
    "SCORE_IN_BLOCK_BAND",
    "SCORE_IN_ISOLATE_BAND",
)


def score_band(anomaly_score: float, policy: ResponsePolicy) -> int:
    """The band index of ``anomaly_score`` (0 = no_action … 5 = isolate); starts inclusive."""
    thresholds = (
        policy.monitor_score,
        policy.alert_score,
        policy.rate_limit_score,
        policy.block_score,
        policy.isolate_score,
    )
    return sum(anomaly_score >= threshold for threshold in thresholds)


def input_level(inputs: PolicyInput, policy: ResponsePolicy) -> DetectionLevel:
    """The input's detection level, or its score's level under the base starts (v2 only).

    Raises:
        ValueError: ``policy`` has no level starts (``baseline-rules-v1``).
    """
    if inputs.detection_level is not None:
        return inputs.detection_level
    if policy.levels is None:
        raise ValueError("a v1 policy has no detection levels")
    return policy.levels.level(inputs.anomaly_score)


def starting_band(inputs: PolicyInput, policy: ResponsePolicy) -> int:
    """The band the rules start from: the score band (v1) or the level's band (v2)."""
    if policy.levels is None:
        return score_band(inputs.anomaly_score, policy)
    return _LEVEL_BANDS[input_level(inputs, policy)]


def recommend(inputs: PolicyInput, policy: ResponsePolicy) -> Recommendation:
    """Recommend a response to ``inputs`` under ``policy``; never executes anything.

    Raises:
        pydantic.ValidationError: When the inputs or the policy are invalid.
    """
    checked_policy = ResponsePolicy.model_validate(policy.model_dump())
    return _recommend(
        PolicyInput.model_validate(inputs.model_dump(warnings=False)),
        checked_policy,
        checked_policy.version,
    )


def _recommend(inputs: PolicyInput, policy: ResponsePolicy, version: str) -> Recommendation:
    criticality = criticality_rank(inputs.asset_criticality)
    band = starting_band(inputs, policy)
    reasons: list[ReasonCode] = [_BAND_REASONS[band]]

    # Immune memory is visible, never decisive by itself: its recognition acts only
    # through the known-threat rules below, and a false-positive history lowers nothing.
    if inputs.memory is not None:
        if inputs.memory.recognized:
            reasons.append("IMMUNE_MEMORY_RECOGNIZED")
        if inputs.memory.false_positive_history:
            reasons.append("IMMUNE_MEMORY_FALSE_POSITIVE_HISTORY")

    # 2. Escalation: at most one step, never into isolation.
    factors: list[ReasonCode] = []
    if inputs.known_threat:
        factors.append("ESCALATED_KNOWN_THREAT")
    if inputs.recent_alert_count >= policy.repeat_alert_count:
        factors.append("ESCALATED_REPEATED_ALERTS")
    if band >= MONITOR and criticality >= criticality_rank(policy.escalate_min_criticality):
        factors.append("ESCALATED_CRITICAL_ASSET")
    step = band
    if factors and band < BLOCK:
        step = band + 1
        reasons.extend(factors)

    # 3. Containment needs confidence.
    if step >= RATE_LIMIT and inputs.confidence < policy.containment_min_confidence:
        step = ALERT
        reasons.append("CONTAINMENT_CONFIDENCE_NOT_MET")

    # 4. Isolation gates; every failing gate is reported.
    if step == ISOLATE:
        failed: list[ReasonCode] = []
        corroboration: list[ReasonCode] = []
        if inputs.confidence < policy.isolate_min_confidence:
            failed.append("ISOLATION_CONFIDENCE_NOT_MET")
        if inputs.known_threat:
            corroboration.append("ISOLATION_CORROBORATED_BY_KNOWN_THREAT")
        if inputs.recent_alert_count >= policy.isolate_min_recent_alerts:
            corroboration.append("ISOLATION_CORROBORATED_BY_REPEATED_ALERTS")
        if not corroboration:
            failed.append("ISOLATION_NOT_CORROBORATED")
        if criticality > criticality_rank(policy.isolate_max_criticality):
            failed.append("ISOLATION_WITHHELD_CRITICAL_ASSET")
        if failed:
            step = BLOCK
            reasons.extend(failed)
        else:
            reasons.extend(corroboration)

    # 5. Blocking needs more confidence than rate limiting.
    if step == BLOCK and inputs.confidence < policy.block_min_confidence:
        step = RATE_LIMIT
        reasons.append("BLOCK_CONFIDENCE_NOT_MET")

    decision = _LADDER[step]

    # 6. Opt-in deception for unknown threats on low-value assets.
    if (
        policy.honeypot_enabled
        and step in (RATE_LIMIT, BLOCK)
        and not inputs.known_threat
        and criticality <= criticality_rank(policy.honeypot_max_criticality)
        and inputs.confidence >= policy.honeypot_min_confidence
    ):
        decision = "deploy_honeypot"
        reasons.append("UNKNOWN_THREAT_DIVERTED_TO_HONEYPOT")

    return Recommendation(
        decision=decision,
        reason_codes=tuple(reasons),
        disruptive=decision in DISRUPTIVE_DECISIONS,
        algorithm=policy.algorithm,
        policy_version=version,
        inputs=inputs,
    )


class ResponsePolicyEngine(Protocol):
    """Anything that turns an assessed threat into a recommendation (baseline, later DQN)."""

    @property
    def policy_version(self) -> str:
        """Identity of the exact behavior producing recommendations."""
        ...

    def recommend(self, inputs: PolicyInput) -> Recommendation:
        """Recommend a response; must not execute anything."""
        ...


class BaselinePolicyEngine:
    """The deterministic baseline, holding one validated policy snapshot."""

    def __init__(self, policy: ResponsePolicy) -> None:
        self.policy = ResponsePolicy.model_validate(policy.model_dump())
        self._version = self.policy.version

    @classmethod
    def from_settings(cls, settings: ResponsePolicySettings) -> "BaselinePolicyEngine":
        """Build the engine from validated ``RESPONSE_POLICY_*`` settings."""
        return cls(ResponsePolicy.from_settings(settings))

    @property
    def policy_version(self) -> str:
        """``<revision>:<sha256 of the policy>``."""
        return self._version

    def recommend(self, inputs: PolicyInput) -> Recommendation:
        """Recommend a response to ``inputs``; the same inputs always give the same result."""
        return _recommend(
            PolicyInput.model_validate(inputs.model_dump(warnings=False)),
            self.policy,
            self._version,
        )
