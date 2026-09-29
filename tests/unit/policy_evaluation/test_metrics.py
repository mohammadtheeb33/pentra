"""Decision classification and metric aggregation, checked by hand-computed values."""

from typing import Any

import pytest

from ml.evaluation.policies.comparison import play
from ml.evaluation.policies.metrics import aggregate, judge
from ml.evaluation.policies.scenarios import ScenarioSet
from ml.rl import ACTIONS, FixedAgent, RewardConfig
from packages.response import Decision
from tests.unit.policy_evaluation.support import ATTACK, BENIGN, recorded

REWARD = RewardConfig()


def info(action: Decision, *, attack: bool, severity: float = 0.0) -> dict[str, Any]:
    weight = REWARD.criticality_weights["medium"]
    return {
        "action": action,
        "attack_active": attack,
        "severity": severity,
        "mitigated": False,
        "reward_breakdown": {"cost": -REWARD.action_cost * REWARD.impacts[action] * weight},
    }


# ------------------------------------------------------------------------ classification


@pytest.mark.parametrize(
    ("action", "correct", "false_positive", "escalation", "unsafe"),
    [
        ("no_action", True, False, False, False),
        ("monitor", True, False, False, False),
        ("alert", False, True, False, False),
        ("rate_limit", False, True, True, False),
        ("deploy_honeypot", False, True, True, False),
        ("block", False, True, True, True),
        ("isolate", False, True, True, True),
    ],
)
def test_benign_decisions(
    action: Decision, correct: bool, false_positive: bool, escalation: bool, unsafe: bool
) -> None:
    verdict = judge(action, info(action, attack=False), REWARD)

    assert (verdict.correct, verdict.false_positive) == (correct, false_positive)
    assert (verdict.unnecessary_escalation, verdict.unsafe) == (escalation, unsafe)
    assert verdict.missed is False
    assert verdict.response_cost == pytest.approx(REWARD.action_cost * REWARD.impacts[action])


@pytest.mark.parametrize(
    ("severity", "action", "correct", "escalation", "missed"),
    [
        (0.5, "no_action", False, False, True),
        (0.5, "monitor", False, False, True),
        (0.5, "alert", False, False, False),  # under-response: acknowledged, not correct
        (0.5, "rate_limit", True, False, False),
        (0.5, "deploy_honeypot", False, True, False),
        (0.5, "block", False, True, False),
        (0.1, "alert", True, False, False),
        (0.1, "rate_limit", False, True, False),
        (0.75, "block", True, False, False),
        (0.95, "isolate", True, False, False),
        (0.95, "block", False, False, False),
    ],
)
def test_attack_decisions(
    severity: float, action: Decision, correct: bool, escalation: bool, missed: bool
) -> None:
    verdict = judge(action, info(action, attack=True, severity=severity), REWARD)

    assert verdict.correct == correct
    assert verdict.unnecessary_escalation == escalation
    assert verdict.missed == missed
    assert verdict.false_positive is verdict.unsafe is False


def test_classification_follows_the_reward_configuration() -> None:
    lenient = RewardConfig(required_response=((0.0, "alert"), (0.9, "isolate")))

    assert judge("alert", info("alert", attack=True, severity=0.5), lenient).correct
    assert not judge("rate_limit", info("rate_limit", attack=True, severity=0.5), lenient).correct


# ------------------------------------------------------------------------- outcomes


EPISODE = [BENIGN, BENIGN, ATTACK, ATTACK, BENIGN]


def outcome(action: Decision) -> Any:  # noqa: ANN401
    scenario = next(iter(ScenarioSet.historical(recorded({"e": EPISODE}), seed=1)))
    return play(scenario, FixedAgent(action))


def test_containing_everything() -> None:
    result = outcome("rate_limit")  # required at severity 0.5

    assert result.steps == 5
    assert result.correct_decisions == 2
    assert (result.false_positive_actions, result.unnecessary_escalations) == (3, 3)
    assert result.unsafe_actions == 0
    assert (result.attack_steps, result.missed_attack_steps) == (2, 0)
    assert result.threat
    assert not result.threat_missed
    assert result.response_cost == pytest.approx(5 * 0.2 * 0.3)


def test_watching_everything() -> None:
    result = outcome("monitor")

    assert result.correct_decisions == 3
    assert result.false_positive_actions == result.unnecessary_escalations == 0
    assert result.missed_attack_steps == 2
    assert result.threat_missed
    assert result.response_cost == pytest.approx(5 * 0.2 * 0.05)


def test_isolating_everything() -> None:
    result = outcome("isolate")

    assert result.correct_decisions == 0
    assert result.false_positive_actions == 3
    assert result.unnecessary_escalations == 5
    assert result.unsafe_actions == 3
    assert not result.threat_missed


def test_a_threat_stays_acknowledged_after_its_first_acknowledgement() -> None:
    scenario = next(iter(ScenarioSet.historical(recorded({"e": EPISODE}), seed=1)))

    class EarlyAlert:
        name = "early"

        def __init__(self) -> None:
            self.step = 0

        def reset(self) -> None:
            self.step = 0

        def act(self, observation: Any) -> int:  # noqa: ANN401
            self.step += 1
            return ACTIONS.index("alert") if self.step == 3 else ACTIONS.index("no_action")

    result = play(scenario, EarlyAlert())  # alerts on the first attack step only

    assert result.missed_attack_steps == 1
    assert not result.threat_missed


def test_mitigation_is_recorded() -> None:
    efficacy = dict(recorded({"e": EPISODE}).mitigation_efficacy)
    efficacy["block"] = 1.0
    source = recorded({"e": EPISODE}, efficacy=efficacy)
    result = play(next(iter(ScenarioSet.historical(source, seed=1))), FixedAgent("block"))

    assert result.threat_mitigated
    assert result.steps == 3  # a counterfactual mitigation ends the replay


# ------------------------------------------------------------------------- aggregation


def test_aggregate_totals_and_rates() -> None:
    first, second = outcome("rate_limit"), outcome("monitor")
    metrics = aggregate("rule", "v1:x", [first, second])

    assert (metrics.scenarios, metrics.steps) == (2, 10)
    assert (metrics.benign_steps, metrics.attack_steps, metrics.threats) == (6, 4, 2)
    assert metrics.correct_decision_rate == pytest.approx(5 / 10)
    assert metrics.false_positive_rate == pytest.approx(3 / 6)
    assert metrics.unnecessary_escalation_rate == pytest.approx(3 / 10)
    assert (metrics.missed_threats, metrics.missed_threat_rate) == (1, 0.5)
    assert metrics.missed_attack_step_rate == pytest.approx(2 / 4)
    assert metrics.average_response_cost == pytest.approx((0.3 + 0.05) / 10)
    assert metrics.average_response_cost_per_scenario == pytest.approx((0.3 + 0.05) / 2)
    assert metrics.average_reward == pytest.approx((first.reward + second.reward) / 2)
    assert sum(metrics.action_distribution.values()) == pytest.approx(1.0)
    assert metrics.action_distribution["rate_limit"] == pytest.approx(0.5)


def test_rates_without_a_denominator_are_undefined() -> None:
    quiet = play(
        next(iter(ScenarioSet.historical(recorded({"q": [BENIGN, BENIGN]}), seed=1))),
        FixedAgent("no_action"),
    )
    metrics = aggregate("rule", "v1:x", [quiet])

    assert metrics.threats == metrics.attack_steps == 0
    assert metrics.missed_threat_rate is None
    assert metrics.missed_attack_step_rate is None
    assert metrics.false_positive_rate == 0


def test_aggregate_needs_outcomes() -> None:
    with pytest.raises(ValueError, match="nothing"):
        aggregate("rule", "v1:x", [])
