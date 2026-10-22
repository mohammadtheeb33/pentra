"""Every policy input comes from an explicit source, recorded with each decision.

Audit ADIS-P3-005 found that the policies' inputs had no production source. The runtime
now derives them as follows and stores both value and source in the decision's state:

- ``anomaly_score``: the final fused score (``fusion.final_anomaly_score``).
- ``confidence``: ``fusion_evidence_coverage``, the configured fusion weight of the
  detectors that contributed over the total configured weight (1.0 when none is
  missing). Phase 2 stores no calibrated confidence (``anomaly_results.confidence IS
  NULL``); this is an availability measure, not a probability.
- ``known_threat``: the ``known_threat`` flag of the threat the anomaly opened or joined
  (an analyst's mark) *or* immune-memory recognition of the threat's behavior (Phase 5,
  ``recognition-v1``; the decision stores the memory context and both parts); ``False``
  without a threat.
- ``asset_criticality``: ``IMMUNE_ASSET_CRITICALITY`` for listed hosts, else the
  configured default; the recorded source says which.
- ``recent_alert_count``: authoritative (rule) decisions of ``alert`` or stronger for the
  host whose observation time lies in the preceding
  ``IMMUNE_RECENT_ALERT_WINDOW_SECONDS`` (``policy_decisions``).
- DQN rates: Phase 2 features of the anomaly's feature vector, ``failed_logins_5m / 5``,
  ``connection_count_5m / 5`` and ``event_rate`` (all per minute).
- DQN ``response_success_rate``: 0.5, the environment's Laplace prior without any
  containment outcome, because nothing is executed before Phase 4
  (``no_executed_responses``).
- DQN resource pressure and previous response: the DQN's own earlier shadow decisions
  for the host within ``IMMUNE_DQN_HISTORY_WINDOW_SECONDS``, as in training, where they
  are the agent's own actions. Base pressure is 0: no defender-load measurement exists.

No value is invented silently: every default is a named, configured or documented source.
"""

import math
from collections.abc import Mapping
from typing import Final, Literal

from packages.fusion.contracts import FusionResult
from packages.fusion.levels import DETECTION_LEVELS, DetectionLevel
from packages.response import ResponsePolicy, score_band
from packages.threats.schemas import ThreatSeverity

RULE_STATE_VERSION: Final = "rule-input-v3"
"""v2 (Phase 5): the inputs carry the memory signal, and the state the memory context.
v3: the inputs carry the anomaly's detection level (fusion ``weighted-mean-v3``)."""
CONFIDENCE_SOURCE: Final = "fusion_evidence_coverage"
NO_EXECUTED_RESPONSES_SUCCESS_RATE: Final = 0.5
"""The environment's Laplace prior (1 + 0) / (2 + 0) when no containment outcome exists."""

KnownThreatSource = Literal["threat.known_threat", "no_threat"]

_SEVERITY_BY_BAND: Final[tuple[ThreatSeverity, ...]] = (
    ThreatSeverity.INFO,
    ThreatSeverity.LOW,
    ThreatSeverity.MEDIUM,
    ThreatSeverity.HIGH,
    ThreatSeverity.CRITICAL,
    ThreatSeverity.CRITICAL,
)
_SEVERITY_BY_LEVEL: Final[dict[DetectionLevel, ThreatSeverity]] = {
    "none": ThreatSeverity.INFO,
    "low": ThreatSeverity.LOW,
    "medium": ThreatSeverity.MEDIUM,
    "high": ThreatSeverity.HIGH,
    "critical": ThreatSeverity.CRITICAL,
}
_SEVERITY_ORDER: Final[tuple[ThreatSeverity, ...]] = tuple(ThreatSeverity)


def evidence_coverage(result: FusionResult) -> float:
    """The configured fusion weight of the contributing detectors, over all of it."""
    weights = result.policy.weights
    total = math.fsum(weights.values())
    available = math.fsum(
        weight for name, weight in weights.items() if name not in result.missing_detectors
    )
    return min(1.0, max(0.0, available / total)) if total > 0 else 0.0


def anomaly_level(result: FusionResult, policy: ResponsePolicy) -> DetectionLevel | None:
    """The anomaly's detection level, or ``None`` under a v1 rule policy (score bands).

    Fusion ``weighted-mean-v3`` assigns the level under thresholds adapted to the host;
    a result of an earlier fusion algorithm gets its score's level under the policy's
    base level starts.
    """
    if policy.levels is None:
        return None
    if result.detection_level is not None:
        return result.detection_level
    return policy.levels.level(result.final_anomaly_score)


def level_source(result: FusionResult, policy: ResponsePolicy) -> str | None:
    """Where :func:`anomaly_level` took the level from (recorded with each decision)."""
    if policy.levels is None:
        return None
    return "fusion.detection_level" if result.detection_level is not None else "base_level_starts"


def threat_severity(anomaly_score: float, policy: ResponsePolicy) -> ThreatSeverity:
    """The severity of a score: the rule policy's score band (info … critical)."""
    return _SEVERITY_BY_BAND[score_band(anomaly_score, policy)]


def anomaly_severity(result: FusionResult, policy: ResponsePolicy) -> ThreatSeverity:
    """The severity of a final anomaly.

    Under a v2 rule policy its detection level (``none`` → info … ``critical``), else
    :func:`threat_severity` of its score.
    """
    level = anomaly_level(result, policy)
    if level is None:
        return threat_severity(result.final_anomaly_score, policy)
    return _SEVERITY_BY_LEVEL[level]


def opens_threat(
    result: FusionResult,
    policy: ResponsePolicy,
    *,
    min_score: float,
    min_level: DetectionLevel,
) -> bool:
    """Whether a final anomaly relates to a threat at all.

    Under a v2 rule policy: its detection level reaches ``min_level``
    (``IMMUNE_THREAT_MIN_LEVEL``); under v1: its score reaches ``min_score``
    (``IMMUNE_THREAT_MIN_SCORE``).
    """
    level = anomaly_level(result, policy)
    if level is None:
        return result.final_anomaly_score >= min_score
    return DETECTION_LEVELS.index(level) >= DETECTION_LEVELS.index(min_level)


def more_severe(first: ThreatSeverity, second: ThreatSeverity) -> ThreatSeverity:
    """The more severe of two severities."""
    return max(first, second, key=_SEVERITY_ORDER.index)


def telemetry_rates(features: Mapping[str, float]) -> tuple[float, float, float]:
    """Failed logins, connections and events per minute from Phase 2 features.

    Raises:
        ValueError: A required feature is missing, negative or not finite.
    """
    try:
        values = (
            float(features["failed_logins_5m"]) / 5.0,
            float(features["connection_count_5m"]) / 5.0,
            float(features["event_rate"]),
        )
    except (KeyError, TypeError) as error:
        raise ValueError("the feature vector lacks a telemetry rate feature") from error
    if any(not math.isfinite(value) or value < 0 for value in values):
        raise ValueError("telemetry rates must be finite and non-negative")
    return values
