"""Danger rules of feature set 5.0: second conditions and evidence-only rules (Step 2.21-c)."""

import pytest

from packages.config import (
    DEFAULT_DANGER_RULES,
    DEFAULT_WINDOW_DANGER_RULES,
    DangerRuleSettings,
    Environment,
    FusionSettings,
)
from packages.fusion.danger import DangerAssessment, DangerEvidence, DangerPolicy, assess
from packages.fusion.incidents import DANGER_CLASSES, classes_of
from packages.fusion.levels import LevelThresholds
from packages.fusion.network import OperatingPoint, validated_levels
from packages.fusion.policy import FusionPolicy
from tests.unit.fusion.window_samples import window_features


def _policy(rules: tuple[DangerRuleSettings, ...] = DEFAULT_WINDOW_DANGER_RULES) -> DangerPolicy:
    return DangerPolicy(rules=rules, medium=0.5, high=0.7, critical=0.9)


def test_every_window_rule_names_set_5_features_and_has_a_class() -> None:
    policy = _policy()
    assert {rule.signal for rule in policy.rules} <= set(DANGER_CLASSES)
    assert {rule.signal for rule in policy.rules if rule.evidence_only} == {
        "BEACONING",
        "DNS_TUNNEL",
        "LATERAL_MOVEMENT",
        "NEW_EXPOSED_SERVICE",
    }


def test_a_second_condition_must_hold() -> None:
    rule = DangerRuleSettings(
        signal="HOST_SWEEP",
        feature="out_max_peers_per_port_5m",
        medium=50,
        high=150,
        critical=400,
        and_feature="out_failed_ratio_5m",
        and_min=0.5,
    )
    policy = _policy((rule,))
    sweep = window_features(out_max_peers_per_port_5m=200, out_failed_ratio_5m=0.8)
    assert assess(policy, sweep).score > 0.7
    answered = window_features(out_max_peers_per_port_5m=200, out_failed_ratio_5m=0.2)
    assert assess(policy, answered).signals == ()
    with pytest.raises(ValueError, match="both and_feature and and_min"):
        DangerRuleSettings(
            signal="HOST_SWEEP", feature="x", medium=1, high=2, critical=3, and_min=1
        )


def test_unknown_second_features_are_refused() -> None:
    rule = DangerRuleSettings(
        signal="PORT_SCAN",
        feature="out_ports_5m",
        medium=1,
        high=2,
        critical=3,
        and_feature="no_such_feature",
        and_min=1,
    )
    with pytest.raises(ValueError, match="unknown features: no_such_feature"):
        _policy((rule,))


def test_evidence_only_signals_are_kept_but_not_scored() -> None:
    values = window_features(
        dns_bytes_out_1h=300_000_000,
        out_flows_1m=2_000,
        beacon_score_6h=0.9,
        beacon_candidates_6h=2,
    )
    danger = assess(_policy(), values)
    floors = {signal.signal: signal.floor for signal in danger.signals}
    assert floors == {"DNS_TUNNEL": False, "CONNECTION_FLOOD": True, "BEACONING": False}
    assert danger.score == next(s.score for s in danger.signals if s.signal == "CONNECTION_FLOOD")
    with pytest.raises(ValueError, match="highest signal score"):
        DangerAssessment(score=max(s.score for s in danger.signals), signals=danger.signals)


def test_new_fields_leave_earlier_rules_and_evidence_serialized_as_before() -> None:
    for rule in DEFAULT_DANGER_RULES:
        dumped = rule.model_dump(mode="json")
        assert not {"and_feature", "and_min", "evidence_only"} & set(dumped)
    evidence = DangerEvidence(signal="PORT_SCAN", feature="f", value=1.0, score=0.5)
    assert "floor" not in evidence.model_dump(mode="json")
    assert DangerEvidence.model_validate(evidence.model_dump(mode="json")).floor
    events = FusionPolicy.from_settings(
        FusionSettings.model_validate(
            {"app_env": Environment.TEST, "fusion_algorithm": "weighted-mean-v4"}
        )
    )
    assert "and_feature" not in str(events.model_dump(mode="json"))


def test_an_evidence_only_rule_validates_nothing() -> None:
    base = LevelThresholds(low=0.3, medium=0.5, high=0.7, critical=0.9)
    only = DangerAssessment(
        score=0.0,
        signals=(
            DangerEvidence(signal="BEACONING", feature="f", value=1, score=0.95, floor=False),
        ),
    )
    assert validated_levels(base, only, OperatingPoint(scale=0.0)) == (False, False)


def test_slow_burn_and_beaconing_classes() -> None:
    assert classes_of(["BEACONING"], [], surge=False, slow_burn=True) == ("beaconing", "slow_burn")


def test_windows_need_weighted_mean_v7() -> None:
    with pytest.raises(ValueError, match="weighted-mean-v7"):
        FusionSettings.model_validate(
            {
                "app_env": Environment.TEST,
                "fusion_algorithm": "weighted-mean-v6",
                "fusion_input": "windows",
            }
        )
