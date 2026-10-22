"""Builders for response-policy tests: neutral inputs and float neighbours of thresholds."""

import math
from typing import Final

from packages.config import AssetCriticalityLevel
from packages.fusion.levels import LevelThresholds
from packages.response import BaselinePolicyEngine, PolicyInput, Recommendation, ResponsePolicy

DEFAULT: Final = ResponsePolicy()
"""The defaults of ``RESPONSE_POLICY_*``."""

CUSTOM: Final = ResponsePolicy(
    revision="custom",
    monitor_score=0.1,
    alert_score=0.25,
    rate_limit_score=0.4,
    block_score=0.6,
    isolate_score=0.95,
    containment_min_confidence=0.2,
    block_min_confidence=0.55,
    isolate_min_confidence=0.9,
    repeat_alert_count=10,
    isolate_min_recent_alerts=2,
    escalate_min_criticality="medium",
    isolate_max_criticality="critical",
    honeypot_enabled=True,
    honeypot_max_criticality="medium",
    honeypot_min_confidence=0.6,
)
"""A deliberately different policy: every boundary must follow the configuration."""

LEVELLED: Final = ResponsePolicy(
    algorithm="baseline-rules-v2",
    levels=LevelThresholds(low=0.3, medium=0.5, high=0.7, critical=0.9),
)
"""The services' default: one action per detection level (pentra.pdf §3 step 4)."""

POLICIES: Final = (DEFAULT, CUSTOM)


def below(value: float) -> float:
    """The largest float smaller than ``value``."""
    return math.nextafter(value, -math.inf)


def above(value: float) -> float:
    """The smallest float larger than ``value``."""
    return math.nextafter(value, math.inf)


def neighbours(value: float) -> tuple[float, float, float]:
    """``(just below, exactly, just above)`` ``value``."""
    return below(value), value, above(value)


def inputs(
    anomaly_score: float = 0.0,
    *,
    confidence: float = 1.0,
    known_threat: bool = False,
    asset_criticality: AssetCriticalityLevel = "low",
    recent_alert_count: int = 0,
) -> PolicyInput:
    """Inputs with no escalation factor and full confidence unless overridden."""
    return PolicyInput(
        anomaly_score=anomaly_score,
        confidence=confidence,
        known_threat=known_threat,
        asset_criticality=asset_criticality,
        recent_alert_count=recent_alert_count,
    )


def decide(
    policy: ResponsePolicy = DEFAULT,
    anomaly_score: float = 0.0,
    *,
    confidence: float = 1.0,
    known_threat: bool = False,
    asset_criticality: AssetCriticalityLevel = "low",
    recent_alert_count: int = 0,
) -> Recommendation:
    """Recommend with the baseline engine under ``policy``."""
    return BaselinePolicyEngine(policy).recommend(
        inputs(
            anomaly_score,
            confidence=confidence,
            known_threat=known_threat,
            asset_criticality=asset_criticality,
            recent_alert_count=recent_alert_count,
        )
    )
