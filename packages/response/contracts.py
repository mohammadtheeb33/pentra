"""Inputs, decisions, reason codes and the recommendation of a response policy."""

from typing import Annotated, Final, Literal, Self

from pydantic import BaseModel, ConfigDict, Field, StrictBool, StrictInt, model_validator

from packages.config import AssetCriticalityLevel
from packages.fusion.levels import DetectionLevel

Decision = Literal[
    "no_action",
    "monitor",
    "alert",
    "rate_limit",
    "deploy_honeypot",
    "block",
    "isolate",
]
"""Every recommendation a response policy can make."""

DECISIONS: Final[tuple[Decision, ...]] = (
    "no_action",
    "monitor",
    "alert",
    "rate_limit",
    "deploy_honeypot",
    "block",
    "isolate",
)
"""All decisions, least to most disruptive."""

ResponseTier = Literal["rate_limit", "block", "isolate"]
"""Active responses grouped by how disruptive they are (a honeypot counts as ``block``)."""

RESPONSE_TIERS: Final[tuple[ResponseTier, ...]] = ("rate_limit", "block", "isolate")
"""Least to most disruptive; a more disruptive tier never has a lower threshold."""

DISRUPTIVE_DECISIONS: Final[frozenset[Decision]] = frozenset(
    {"block", "isolate", "deploy_honeypot"}
)
"""Decisions that would change hosts or the network if they were ever executed."""

CRITICALITY_LEVELS: Final[tuple[AssetCriticalityLevel, ...]] = (
    "low",
    "medium",
    "high",
    "critical",
)
"""Asset criticality levels, least to most critical."""

ReasonCode = Literal[
    # The anomaly score's band (exactly one, always first).
    "SCORE_BELOW_MONITOR_THRESHOLD",
    "SCORE_IN_MONITOR_BAND",
    "SCORE_IN_ALERT_BAND",
    "SCORE_IN_RATE_LIMIT_BAND",
    "SCORE_IN_BLOCK_BAND",
    "SCORE_IN_ISOLATE_BAND",
    # Factors that raised the decision by one step.
    "ESCALATED_KNOWN_THREAT",
    "ESCALATED_REPEATED_ALERTS",
    "ESCALATED_CRITICAL_ASSET",
    # Gates that lowered the decision.
    "CONTAINMENT_CONFIDENCE_NOT_MET",
    "ISOLATION_CONFIDENCE_NOT_MET",
    "ISOLATION_NOT_CORROBORATED",
    "ISOLATION_WITHHELD_CRITICAL_ASSET",
    "BLOCK_CONFIDENCE_NOT_MET",
    # Why an isolation recommendation was allowed.
    "ISOLATION_CORROBORATED_BY_KNOWN_THREAT",
    "ISOLATION_CORROBORATED_BY_REPEATED_ALERTS",
    # An unknown threat's containment replaced by deception.
    "UNKNOWN_THREAT_DIVERTED_TO_HONEYPOT",
    # What immune memory contributed (Phase 5; advisory context, never an authorization).
    "IMMUNE_MEMORY_RECOGNIZED",
    "IMMUNE_MEMORY_FALSE_POSITIVE_HISTORY",
]
"""The bounded, stable vocabulary of explanations."""

Probability = Annotated[float, Field(strict=True, ge=0, le=1, allow_inf_nan=False)]

MAX_RECENT_ALERTS: Final = 1_000_000


def criticality_rank(level: AssetCriticalityLevel) -> int:
    """Position of ``level`` in :data:`CRITICALITY_LEVELS` (0 = low)."""
    return CRITICALITY_LEVELS.index(level)


def disruption_rank(decision: Decision) -> int:
    """Position of ``decision`` in :data:`DECISIONS` (0 = no_action)."""
    return DECISIONS.index(decision)


class MemorySignal(BaseModel):
    """What immune memory adds to a policy input: advisory context, never an authorization.

    Attributes:
        recognized: Immune memory recognized the threat's behavior (``recognition-v1``).
        false_positive_history: The behavior's history is dominated by false positives
            (never recognized then).
    """

    model_config = ConfigDict(frozen=True, extra="forbid")
    recognized: StrictBool
    false_positive_history: StrictBool

    @model_validator(mode="after")
    def _consistent(self) -> Self:
        if self.recognized and self.false_positive_history:
            raise ValueError("a false-positive history is never recognized")
        return self


class PolicyInput(BaseModel):
    """What a response policy knows about one assessed threat.

    Attributes:
        anomaly_score: The final fused anomaly score, 0..1.
        confidence: Confidence in the assessment, 0..1. There is no default: a caller
            without a calibrated confidence must choose a value explicitly.
        known_threat: Whether the threat is known: marked by an analyst, or recognized by
            immune memory (then ``memory.recognized`` says so).
        asset_criticality: How critical the affected asset is.
        recent_alert_count: Alerts recently raised for the same asset or source.
        memory: What immune memory reported, or ``None`` when it was not consulted
            (inputs recorded before Phase 5, memory disabled, behavior not fingerprinted).
        detection_level: The anomaly's level under dynamic thresholds (fusion
            ``weighted-mean-v3``), or ``None`` for anomalies of earlier fusion algorithms
            and simulated inputs; ``baseline-rules-v2`` then derives it from
            ``anomaly_score`` and the base level starts.
    """

    model_config = ConfigDict(frozen=True, extra="forbid", hide_input_in_errors=True)
    anomaly_score: Probability
    confidence: Probability
    known_threat: StrictBool
    asset_criticality: AssetCriticalityLevel
    recent_alert_count: Annotated[StrictInt, Field(ge=0, le=MAX_RECENT_ALERTS)]
    memory: MemorySignal | None = None
    detection_level: DetectionLevel | None = None

    @model_validator(mode="after")
    def _memory_is_part_of_known(self) -> Self:
        if self.memory is not None and self.memory.recognized and not self.known_threat:
            raise ValueError("a threat immune memory recognized is a known threat")
        return self


class Recommendation(BaseModel):
    """A policy's decision and its explanation. It is advice: nothing is executed.

    ``execution`` is always ``recommendation_only``. ``disruptive`` marks the decisions
    (block, isolate, deploy_honeypot) that would change hosts or the network; acting on
    them is a separate, later responsibility that must honor ``DRY_RUN`` and the lab
    allowlist.
    """

    model_config = ConfigDict(frozen=True, extra="forbid")
    decision: Decision
    reason_codes: Annotated[tuple[ReasonCode, ...], Field(min_length=1, max_length=16)]
    disruptive: bool
    execution: Literal["recommendation_only"] = "recommendation_only"
    algorithm: str
    policy_version: str
    inputs: PolicyInput

    @model_validator(mode="after")
    def _consistent(self) -> Self:
        if self.disruptive != (self.decision in DISRUPTIVE_DECISIONS):
            raise ValueError("disruptive must be true exactly for block, isolate, deploy_honeypot")
        if len(set(self.reason_codes)) != len(self.reason_codes):
            raise ValueError("reason codes must not repeat")
        return self
