"""Threshold boundaries: just below, exactly at and just above every configured value.

Band starts are inclusive (``score >= threshold``); confidence gates pass at equality
(``confidence >= minimum``); alert counts pass at equality; criticality limits compare
ordinal levels (``low < medium < high < critical``). Each boundary is checked under the
default policy and under a policy with different values for every setting.
"""

from typing import Final

import pytest

from packages.config import AssetCriticalityLevel
from packages.response import CRITICALITY_LEVELS, Decision, ReasonCode, ResponsePolicy, score_band
from tests.unit.response.helpers import CUSTOM, DEFAULT, above, below, decide, neighbours

CUSTOM_NO_DECEPTION: Final = ResponsePolicy.model_validate(
    {**CUSTOM.model_dump(), "honeypot_enabled": False}
)
POLICIES: Final = pytest.mark.parametrize(
    "policy", [DEFAULT, CUSTOM_NO_DECEPTION], ids=["default", "custom"]
)
LADDER: Final[tuple[Decision, ...]] = (
    "no_action",
    "monitor",
    "alert",
    "rate_limit",
    "block",
    "isolate",
)
BAND_REASONS: Final[tuple[ReasonCode, ...]] = (
    "SCORE_BELOW_MONITOR_THRESHOLD",
    "SCORE_IN_MONITOR_BAND",
    "SCORE_IN_ALERT_BAND",
    "SCORE_IN_RATE_LIMIT_BAND",
    "SCORE_IN_BLOCK_BAND",
    "SCORE_IN_ISOLATE_BAND",
)


def band_start(policy: ResponsePolicy, band: int) -> float:
    """The lowest score of ``band`` (0 for no_action)."""
    starts = (
        0.0,
        policy.monitor_score,
        policy.alert_score,
        policy.rate_limit_score,
        policy.block_score,
        policy.isolate_score,
    )
    return starts[band]


# --------------------------------------------------------------------------- score bands


@POLICIES
@pytest.mark.parametrize("band", [1, 2, 3, 4])
def test_each_score_threshold_starts_its_band_inclusively(
    policy: ResponsePolicy, band: int
) -> None:
    threshold = band_start(policy, band)
    lower, exact, upper = neighbours(threshold)

    below_result = decide(policy, lower)
    assert (below_result.decision, below_result.reason_codes) == (
        LADDER[band - 1],
        (BAND_REASONS[band - 1],),
    )
    for score in (exact, upper):
        result = decide(policy, score)
        assert (result.decision, result.reason_codes) == (LADDER[band], (BAND_REASONS[band],))


@POLICIES
def test_the_isolate_threshold_starts_isolation(policy: ResponsePolicy) -> None:
    lower, exact, upper = neighbours(policy.isolate_score)

    below_result = decide(policy, lower, known_threat=True)  # block band: no escalation
    assert (below_result.decision, below_result.reason_codes) == ("block", ("SCORE_IN_BLOCK_BAND",))
    for score in (exact, upper):
        result = decide(policy, score, known_threat=True)
        assert result.decision == "isolate"
        assert result.reason_codes == (
            "SCORE_IN_ISOLATE_BAND",
            "ISOLATION_CORROBORATED_BY_KNOWN_THREAT",
        )


@POLICIES
def test_score_extremes(policy: ResponsePolicy) -> None:
    assert decide(policy, 0.0).decision == "no_action"
    assert decide(policy, 1.0, known_threat=True).decision == "isolate"
    assert decide(policy, 1.0).decision == "block"  # uncorroborated isolation


@POLICIES
def test_score_band_counts_the_thresholds_reached(policy: ResponsePolicy) -> None:
    for band in range(1, 6):
        threshold = band_start(policy, band)
        assert score_band(below(threshold), policy) == band - 1
        assert score_band(threshold, policy) == band
        assert score_band(above(threshold), policy) == band
    assert score_band(0.0, policy) == 0
    assert score_band(1.0, policy) == 5


# ----------------------------------------------------------------------- confidence gates


@POLICIES
def test_containment_needs_the_containment_confidence(policy: ResponsePolicy) -> None:
    gate = policy.containment_min_confidence
    score = policy.rate_limit_score

    low = decide(policy, score, confidence=below(gate))
    assert (low.decision, low.reason_codes) == (
        "alert",
        ("SCORE_IN_RATE_LIMIT_BAND", "CONTAINMENT_CONFIDENCE_NOT_MET"),
    )
    for confidence in (gate, above(gate)):
        result = decide(policy, score, confidence=confidence)
        assert (result.decision, result.reason_codes) == (
            "rate_limit",
            ("SCORE_IN_RATE_LIMIT_BAND",),
        )


@POLICIES
def test_blocking_needs_the_block_confidence(policy: ResponsePolicy) -> None:
    gate = policy.block_min_confidence
    score = policy.block_score

    low = decide(policy, score, confidence=below(gate))
    assert (low.decision, low.reason_codes) == (
        "rate_limit",
        ("SCORE_IN_BLOCK_BAND", "BLOCK_CONFIDENCE_NOT_MET"),
    )
    for confidence in (gate, above(gate)):
        assert decide(policy, score, confidence=confidence).decision == "block"


@POLICIES
def test_isolation_needs_the_isolate_confidence(policy: ResponsePolicy) -> None:
    gate = policy.isolate_min_confidence
    score = policy.isolate_score

    low = decide(policy, score, confidence=below(gate), known_threat=True)
    assert (low.decision, low.reason_codes) == (
        "block",
        ("SCORE_IN_ISOLATE_BAND", "ISOLATION_CONFIDENCE_NOT_MET"),
    )
    for confidence in (gate, above(gate)):
        assert decide(policy, score, confidence=confidence, known_threat=True).decision == (
            "isolate"
        )


@POLICIES
def test_containment_confidence_is_checked_before_any_other_gate(policy: ResponsePolicy) -> None:
    result = decide(
        policy,
        1.0,
        confidence=below(policy.containment_min_confidence),
        known_threat=True,
        asset_criticality="critical",
    )
    assert (result.decision, result.reason_codes) == (
        "alert",
        ("SCORE_IN_ISOLATE_BAND", "CONTAINMENT_CONFIDENCE_NOT_MET"),
    )


def test_equal_confidence_gates_switch_together() -> None:
    policy = ResponsePolicy(
        containment_min_confidence=0.8, block_min_confidence=0.8, isolate_min_confidence=0.8
    )
    assert decide(policy, 0.95, confidence=below(0.8), known_threat=True).decision == "alert"
    assert decide(policy, 0.95, confidence=0.8, known_threat=True).decision == "isolate"


@POLICIES
def test_confidence_extremes(policy: ResponsePolicy) -> None:
    assert decide(policy, policy.block_score, confidence=0.0).decision == "alert"
    assert decide(policy, policy.block_score, confidence=1.0).decision == "block"
    assert decide(policy, policy.alert_score, confidence=0.0).decision == "alert"  # no gate


# ------------------------------------------------------------------ escalation boundaries


@POLICIES
@pytest.mark.parametrize("band", [0, 1, 2, 3, 4])
def test_repeated_alerts_escalate_one_step_from_the_configured_count(
    policy: ResponsePolicy, band: int
) -> None:
    score = band_start(policy, band)
    count = policy.repeat_alert_count

    assert decide(policy, score, recent_alert_count=count - 1).decision == LADDER[band]
    for alerts in (count, count + 1):
        result = decide(policy, score, recent_alert_count=alerts)
        if band < 4:
            assert result.decision == LADDER[band + 1]
            assert result.reason_codes == (BAND_REASONS[band], "ESCALATED_REPEATED_ALERTS")
        else:  # escalation never reaches isolation
            assert (result.decision, result.reason_codes) == ("block", (BAND_REASONS[4],))


@POLICIES
@pytest.mark.parametrize("band", [0, 1, 2, 3, 4])
def test_a_known_threat_escalates_one_step(policy: ResponsePolicy, band: int) -> None:
    score = band_start(policy, band)

    assert decide(policy, score, known_threat=False).decision == LADDER[band]
    result = decide(policy, score, known_threat=True)
    if band < 4:
        assert result.decision == LADDER[band + 1]
        assert result.reason_codes == (BAND_REASONS[band], "ESCALATED_KNOWN_THREAT")
    else:
        assert (result.decision, result.reason_codes) == ("block", (BAND_REASONS[4],))


@pytest.mark.parametrize("minimum", CRITICALITY_LEVELS)
@pytest.mark.parametrize("asset", CRITICALITY_LEVELS)
def test_asset_criticality_escalates_from_the_configured_level(
    minimum: AssetCriticalityLevel, asset: AssetCriticalityLevel
) -> None:
    policy = ResponsePolicy(escalate_min_criticality=minimum)
    escalates = CRITICALITY_LEVELS.index(asset) >= CRITICALITY_LEVELS.index(minimum)

    monitored = decide(policy, policy.monitor_score, asset_criticality=asset)
    assert monitored.decision == ("alert" if escalates else "monitor")
    assert ("ESCALATED_CRITICAL_ASSET" in monitored.reason_codes) is escalates
    # Noise-level scores are never escalated by criticality alone.
    assert decide(policy, below(policy.monitor_score), asset_criticality=asset).decision == (
        "no_action"
    )


@POLICIES
def test_several_escalation_factors_still_raise_one_step(policy: ResponsePolicy) -> None:
    result = decide(
        policy,
        policy.monitor_score,
        known_threat=True,
        recent_alert_count=policy.repeat_alert_count,
        asset_criticality="critical",
    )
    assert (result.decision, result.reason_codes) == (
        "alert",
        (
            "SCORE_IN_MONITOR_BAND",
            "ESCALATED_KNOWN_THREAT",
            "ESCALATED_REPEATED_ALERTS",
            "ESCALATED_CRITICAL_ASSET",
        ),
    )


@POLICIES
def test_escalation_never_reaches_isolation(policy: ResponsePolicy) -> None:
    just_below_isolation = below(policy.isolate_score)
    result = decide(
        policy,
        just_below_isolation,
        known_threat=True,
        recent_alert_count=policy.repeat_alert_count + policy.isolate_min_recent_alerts,
        asset_criticality="critical",
    )
    assert (result.decision, result.reason_codes) == ("block", ("SCORE_IN_BLOCK_BAND",))


@POLICIES
def test_escalation_into_blocking_still_needs_the_block_confidence(
    policy: ResponsePolicy,
) -> None:
    result = decide(
        policy,
        policy.rate_limit_score,
        known_threat=True,
        confidence=below(policy.block_min_confidence),
    )
    assert (result.decision, result.reason_codes) == (
        "rate_limit",
        ("SCORE_IN_RATE_LIMIT_BAND", "ESCALATED_KNOWN_THREAT", "BLOCK_CONFIDENCE_NOT_MET"),
    )


# ------------------------------------------------------------------- isolation boundaries


@POLICIES
def test_isolation_is_corroborated_from_the_configured_alert_count(
    policy: ResponsePolicy,
) -> None:
    count = policy.isolate_min_recent_alerts
    score = policy.isolate_score

    uncorroborated = decide(policy, score, recent_alert_count=count - 1)
    assert uncorroborated.decision == "block"
    assert "ISOLATION_NOT_CORROBORATED" in uncorroborated.reason_codes
    for alerts in (count, count + 1):
        result = decide(policy, score, recent_alert_count=alerts)
        assert result.decision == "isolate"
        assert "ISOLATION_CORROBORATED_BY_REPEATED_ALERTS" in result.reason_codes


def test_both_corroborations_are_reported() -> None:
    result = decide(DEFAULT, 0.95, known_threat=True, recent_alert_count=5)
    assert result.reason_codes == (
        "SCORE_IN_ISOLATE_BAND",
        "ISOLATION_CORROBORATED_BY_KNOWN_THREAT",
        "ISOLATION_CORROBORATED_BY_REPEATED_ALERTS",
    )


@pytest.mark.parametrize("maximum", CRITICALITY_LEVELS)
@pytest.mark.parametrize("asset", CRITICALITY_LEVELS)
def test_isolation_is_withheld_above_the_configured_criticality(
    maximum: AssetCriticalityLevel, asset: AssetCriticalityLevel
) -> None:
    policy = ResponsePolicy(isolate_max_criticality=maximum)
    allowed = CRITICALITY_LEVELS.index(asset) <= CRITICALITY_LEVELS.index(maximum)

    result = decide(policy, policy.isolate_score, known_threat=True, asset_criticality=asset)

    assert result.decision == ("isolate" if allowed else "block")
    assert ("ISOLATION_WITHHELD_CRITICAL_ASSET" in result.reason_codes) is not allowed


def test_every_failing_isolation_gate_is_reported() -> None:
    result = decide(
        DEFAULT,
        0.95,
        confidence=below(DEFAULT.isolate_min_confidence),
        asset_criticality="critical",
    )
    assert (result.decision, result.reason_codes) == (
        "block",
        (
            "SCORE_IN_ISOLATE_BAND",
            "ISOLATION_CONFIDENCE_NOT_MET",
            "ISOLATION_NOT_CORROBORATED",
            "ISOLATION_WITHHELD_CRITICAL_ASSET",
        ),
    )
    weaker = decide(
        DEFAULT,
        0.95,
        confidence=below(DEFAULT.block_min_confidence),
        asset_criticality="critical",
    )
    assert (weaker.decision, weaker.reason_codes[-1]) == ("rate_limit", "BLOCK_CONFIDENCE_NOT_MET")


# -------------------------------------------------------------------- deception boundaries

DECEPTION: Final = ResponsePolicy(honeypot_enabled=True, honeypot_min_confidence=0.6)


@pytest.mark.parametrize(
    ("score", "expected", "reasons"),
    [
        (0.75, "deploy_honeypot", ("SCORE_IN_RATE_LIMIT_BAND",)),
        (0.85, "deploy_honeypot", ("SCORE_IN_BLOCK_BAND",)),
        (0.95, "deploy_honeypot", ("SCORE_IN_ISOLATE_BAND", "ISOLATION_NOT_CORROBORATED")),
        (0.6, "alert", ("SCORE_IN_ALERT_BAND",)),
        (0.35, "monitor", ("SCORE_IN_MONITOR_BAND",)),
    ],
)
def test_unknown_threats_are_diverted_only_from_containment(
    score: float, expected: Decision, reasons: tuple[ReasonCode, ...]
) -> None:
    result = decide(DECEPTION, score)
    diverted = ("UNKNOWN_THREAT_DIVERTED_TO_HONEYPOT",) if expected == "deploy_honeypot" else ()
    assert (result.decision, result.reason_codes) == (expected, reasons + diverted)


def test_corroborated_isolation_and_known_threats_are_never_diverted() -> None:
    assert decide(DECEPTION, 0.95, recent_alert_count=5).decision == "isolate"
    known = decide(DECEPTION, 0.75, known_threat=True)
    assert (known.decision, known.reason_codes) == (
        "block",
        ("SCORE_IN_RATE_LIMIT_BAND", "ESCALATED_KNOWN_THREAT"),
    )


def test_deception_needs_the_honeypot_confidence() -> None:
    gate = DECEPTION.honeypot_min_confidence
    assert decide(DECEPTION, 0.75, confidence=below(gate)).decision == "rate_limit"
    for confidence in (gate, above(gate)):
        assert decide(DECEPTION, 0.75, confidence=confidence).decision == "deploy_honeypot"
    # Block confidence (0.7) fails but deception (0.6) passes: the rate limit is diverted.
    result = decide(DECEPTION, 0.85, confidence=0.65)
    assert result.reason_codes == (
        "SCORE_IN_BLOCK_BAND",
        "BLOCK_CONFIDENCE_NOT_MET",
        "UNKNOWN_THREAT_DIVERTED_TO_HONEYPOT",
    )


@pytest.mark.parametrize("maximum", CRITICALITY_LEVELS)
@pytest.mark.parametrize("asset", CRITICALITY_LEVELS)
def test_deception_is_limited_to_the_configured_criticality(
    maximum: AssetCriticalityLevel, asset: AssetCriticalityLevel
) -> None:
    policy = ResponsePolicy(honeypot_enabled=True, honeypot_max_criticality=maximum)
    allowed = CRITICALITY_LEVELS.index(asset) <= CRITICALITY_LEVELS.index(maximum)

    result = decide(policy, policy.block_score, asset_criticality=asset)

    assert result.decision == ("deploy_honeypot" if allowed else "block")


def test_deception_is_off_by_default() -> None:
    assert DEFAULT.honeypot_enabled is False
    assert decide(DEFAULT, 0.85).decision == "block"


# -------------------------------------------------------------------------- decision table


@pytest.mark.parametrize(
    ("score", "confidence", "known", "asset", "alerts", "decision", "reasons"),
    [
        (0.1, 0.9, False, "low", 0, "no_action", ("SCORE_BELOW_MONITOR_THRESHOLD",)),
        (0.1, 0.9, True, "low", 0, "monitor",
         ("SCORE_BELOW_MONITOR_THRESHOLD", "ESCALATED_KNOWN_THREAT")),
        (0.1, 0.9, False, "low", 3, "monitor",
         ("SCORE_BELOW_MONITOR_THRESHOLD", "ESCALATED_REPEATED_ALERTS")),
        (0.1, 0.9, False, "critical", 0, "no_action", ("SCORE_BELOW_MONITOR_THRESHOLD",)),
        (0.35, 0.9, False, "medium", 0, "monitor", ("SCORE_IN_MONITOR_BAND",)),
        (0.35, 0.9, False, "critical", 0, "alert",
         ("SCORE_IN_MONITOR_BAND", "ESCALATED_CRITICAL_ASSET")),
        (0.6, 0.1, False, "low", 0, "alert", ("SCORE_IN_ALERT_BAND",)),
        (0.6, 0.9, False, "low", 4, "rate_limit",
         ("SCORE_IN_ALERT_BAND", "ESCALATED_REPEATED_ALERTS")),
        (0.6, 0.3, False, "low", 4, "alert",
         ("SCORE_IN_ALERT_BAND", "ESCALATED_REPEATED_ALERTS", "CONTAINMENT_CONFIDENCE_NOT_MET")),
        (0.75, 0.6, False, "low", 0, "rate_limit", ("SCORE_IN_RATE_LIMIT_BAND",)),
        (0.75, 0.4, False, "low", 0, "alert",
         ("SCORE_IN_RATE_LIMIT_BAND", "CONTAINMENT_CONFIDENCE_NOT_MET")),
        (0.75, 0.9, True, "low", 0, "block",
         ("SCORE_IN_RATE_LIMIT_BAND", "ESCALATED_KNOWN_THREAT")),
        (0.85, 0.65, False, "low", 0, "rate_limit",
         ("SCORE_IN_BLOCK_BAND", "BLOCK_CONFIDENCE_NOT_MET")),
        (0.85, 0.75, False, "low", 0, "block", ("SCORE_IN_BLOCK_BAND",)),
        (0.95, 0.9, False, "low", 0, "block",
         ("SCORE_IN_ISOLATE_BAND", "ISOLATION_NOT_CORROBORATED")),
        (0.95, 0.9, True, "low", 0, "isolate",
         ("SCORE_IN_ISOLATE_BAND", "ISOLATION_CORROBORATED_BY_KNOWN_THREAT")),
        (0.95, 0.9, False, "medium", 7, "isolate",
         ("SCORE_IN_ISOLATE_BAND", "ISOLATION_CORROBORATED_BY_REPEATED_ALERTS")),
        (0.95, 0.9, True, "critical", 9, "block",
         ("SCORE_IN_ISOLATE_BAND", "ISOLATION_WITHHELD_CRITICAL_ASSET")),
        (0.95, 0.8, True, "low", 0, "block",
         ("SCORE_IN_ISOLATE_BAND", "ISOLATION_CONFIDENCE_NOT_MET")),
        (0.95, 0.6, True, "low", 0, "rate_limit",
         ("SCORE_IN_ISOLATE_BAND", "ISOLATION_CONFIDENCE_NOT_MET", "BLOCK_CONFIDENCE_NOT_MET")),
    ],
)  # fmt: skip
def test_default_decision_table(
    score: float,
    confidence: float,
    known: bool,
    asset: AssetCriticalityLevel,
    alerts: int,
    decision: Decision,
    reasons: tuple[ReasonCode, ...],
) -> None:
    result = decide(
        DEFAULT,
        score,
        confidence=confidence,
        known_threat=known,
        asset_criticality=asset,
        recent_alert_count=alerts,
    )
    assert (result.decision, result.reason_codes) == (decision, reasons)
