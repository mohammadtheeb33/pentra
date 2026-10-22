"""``baseline-rules-v2``: one action per detection level (pentra.pdf §3 step 4), gates kept."""

from datetime import timedelta
from uuid import NAMESPACE_URL, uuid5

import pytest

from packages.fusion.contracts import FusionResult
from packages.fusion.engine import fuse
from packages.fusion.levels import DetectionLevel, ScoreSample
from packages.fusion.policy import FusionPolicy
from packages.immune.context import anomaly_level, anomaly_severity, level_source, opens_threat
from packages.response import BaselinePolicyEngine, PolicyInput, Recommendation, ResponsePolicy
from packages.threats import ThreatSeverity
from tests.unit.detection.samples import sample
from tests.unit.fusion.helpers import policy, signals
from tests.unit.response.helpers import DEFAULT, LEVELLED, inputs


def decide(
    level: DetectionLevel | None,
    anomaly_score: float = 0.5,
    *,
    policy_: ResponsePolicy = LEVELLED,
    **changes: object,
) -> Recommendation:
    values = {**inputs(anomaly_score).model_dump(), **changes, "detection_level": level}
    return BaselinePolicyEngine(policy_).recommend(PolicyInput.model_validate(values))


@pytest.mark.parametrize(
    ("level", "decision", "band"),
    [
        ("none", "no_action", "SCORE_BELOW_MONITOR_THRESHOLD"),
        ("low", "monitor", "SCORE_IN_MONITOR_BAND"),
        ("medium", "rate_limit", "SCORE_IN_RATE_LIMIT_BAND"),
        ("high", "block", "SCORE_IN_BLOCK_BAND"),
    ],
)
def test_each_level_starts_from_its_specified_action(
    level: DetectionLevel, decision: str, band: str
) -> None:
    recommendation = decide(level)
    assert recommendation.decision == decision
    assert recommendation.reason_codes[0] == band
    assert recommendation.algorithm == "baseline-rules-v2"


def test_critical_isolates_only_through_the_isolation_gates() -> None:
    corroborated = decide("critical", known_threat=True, asset_criticality="medium")
    assert corroborated.decision == "isolate"
    assert "ISOLATION_CORROBORATED_BY_KNOWN_THREAT" in corroborated.reason_codes
    alone = decide("critical")
    assert alone.decision == "block"
    assert "ISOLATION_NOT_CORROBORATED" in alone.reason_codes
    critical_asset = decide("critical", known_threat=True, asset_criticality="critical")
    assert critical_asset.decision == "block"
    assert "ISOLATION_WITHHELD_CRITICAL_ASSET" in critical_asset.reason_codes


def test_confidence_gates_still_cap_containment() -> None:
    assert decide("medium", confidence=0.4).decision == "alert"
    assert decide("high", confidence=0.6).decision == "rate_limit"


def test_the_level_not_the_score_decides() -> None:
    """A score the host routinely reaches stays low under its raised starts."""
    assert decide("low", 0.95).decision == "monitor"
    assert decide("high", 0.05).decision == "block"


@pytest.mark.parametrize(
    ("score", "decision"),
    [(0.29, "no_action"), (0.3, "monitor"), (0.5, "rate_limit"), (0.7, "block"), (0.9, "block")],
)
def test_an_input_without_a_level_uses_the_base_starts(score: float, decision: str) -> None:
    assert decide(None, score).decision == decision


def test_v1_ignores_the_level() -> None:
    assert decide("critical", 0.1, policy_=DEFAULT).decision == "no_action"
    assert decide(None, 0.75, policy_=DEFAULT).decision == "rate_limit"


def test_deception_stays_opt_in() -> None:
    for level in ("medium", "high", "critical"):
        assert decide(level).decision != "deploy_honeypot"


# ------------------------------------------------------------------ immune engine use


def levelled_result(scores: tuple[float, float, float], **changes: object) -> FusionResult:
    return fuse(sample(1), signals(scores), policy(**changes))


def test_threat_severity_is_the_detection_level() -> None:
    result = levelled_result((0.85, 0.85, 0.85))  # 0.85: high (critical starts at 0.9)
    assert result.detection_level == "high"
    assert anomaly_level(result, LEVELLED) == "high"
    assert anomaly_severity(result, LEVELLED) == ThreatSeverity.HIGH
    assert level_source(result, LEVELLED) == "fusion.detection_level"
    # The v1 bands call 0.85 critical (block band); v1 keeps that.
    assert anomaly_severity(result, DEFAULT) == ThreatSeverity.CRITICAL
    assert anomaly_level(result, DEFAULT) is None


def test_a_result_without_a_level_gets_its_score_level() -> None:
    v2 = FusionPolicy.model_validate(
        {**policy().model_dump(), "algorithm": "weighted-mean-v2", "levels": None}
    )
    result = fuse(sample(1), signals((0.55, 0.55, 0.55)), v2)
    assert result.detection_level is None
    assert anomaly_level(result, LEVELLED) == "medium"
    assert level_source(result, LEVELLED) == "base_level_starts"


def test_threats_open_at_the_configured_level() -> None:
    low = levelled_result((0.4, 0.4, 0.4))
    medium = levelled_result((0.6, 0.6, 0.6))
    assert not opens_threat(low, LEVELLED, min_score=0.5, min_level="medium")
    assert opens_threat(medium, LEVELLED, min_score=0.5, min_level="medium")
    assert opens_threat(low, LEVELLED, min_score=0.5, min_level="low")
    # v1 keeps the score threshold.
    assert opens_threat(medium, DEFAULT, min_score=0.5, min_level="critical")


def test_raised_starts_keep_a_routine_score_out_of_threats() -> None:
    """A host whose normal reaches 0.45 does not open a threat at 0.55."""
    now = sample(1).window_end
    history = [
        ScoreSample(
            anomaly_id=uuid5(NAMESPACE_URL, f"score-{index}"),
            observed_at=now - timedelta(minutes=5 * (index + 1)),
            score=0.45,
        )
        for index in range(60)
    ]
    vector = sample(1)
    result = fuse(vector, signals((0.55, 0.55, 0.55)), policy(), score_history=history)
    assert result.level_evidence is not None
    assert result.level_evidence.context == "host"
    assert result.detection_level == "low"
    assert not opens_threat(result, LEVELLED, min_score=0.5, min_level="medium")
