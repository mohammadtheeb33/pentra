"""The reward: each specified example's sign, its orderings, guarantees and validation.

Properties that must hold everywhere are checked over a grid of 100 severities and
every criticality inside one test each, reporting the failing points.
"""

import itertools
import math
from typing import Any, Final

import pytest
from pydantic import ValidationError

from ml.rl import ACTIONS, RewardBreakdown, RewardConfig, score_response
from ml.rl.actions import CONTAINMENT, DETECTING, HIGH_IMPACT
from ml.rl.scenarios import DEFAULT_EFFICACY
from packages.config import AssetCriticalityLevel
from packages.response import CRITICALITY_LEVELS, Decision

CONFIG: Final = RewardConfig()
SEVERITIES: Final = tuple(index / 100 for index in range(1, 101))
GRID: Final = tuple(itertools.product(SEVERITIES, CRITICALITY_LEVELS))


def attack(
    action: Decision,
    severity: float = 0.5,
    criticality: AssetCriticalityLevel = "medium",
    *,
    mitigated: bool = False,
    previously_detected: bool = False,
    config: RewardConfig = CONFIG,
) -> RewardBreakdown:
    return score_response(
        action,
        attack_active=True,
        severity=severity,
        asset_criticality=criticality,
        mitigated=mitigated,
        previously_detected=previously_detected,
        config=config,
    )


def benign(
    action: Decision, criticality: AssetCriticalityLevel = "medium", config: RewardConfig = CONFIG
) -> RewardBreakdown:
    return score_response(
        action,
        attack_active=False,
        severity=0.0,
        asset_criticality=criticality,
        mitigated=False,
        previously_detected=False,
        config=config,
    )


# ------------------------------------------------------------------ the specified examples


def test_correct_detection_is_positive() -> None:
    for (severity, criticality), action in itertools.product(GRID, sorted(DETECTING)):
        reward = attack(action, severity, criticality)

        assert reward.detection == CONFIG.correct_detection > 0, (action, severity, criticality)
        assert reward.missed == 0


def test_detection_beats_missing_the_attack() -> None:
    for severity, criticality in GRID:
        detected = attack(CONFIG.required(severity), severity, criticality).total

        assert detected > attack("no_action", severity, criticality).total, (severity, criticality)
        assert detected > attack("monitor", severity, criticality).total, (severity, criticality)


@pytest.mark.parametrize(
    ("severity", "action"),
    [(0.1, "alert"), (0.39, "alert"), (0.4, "rate_limit"), (0.69, "rate_limit")],
)
@pytest.mark.parametrize("criticality", CRITICALITY_LEVELS)
def test_appropriate_low_impact_response_is_positive(
    severity: float, action: Decision, criticality: AssetCriticalityLevel
) -> None:
    reward = attack(action, severity, criticality)

    assert reward.appropriateness == CONFIG.appropriate_response > 0
    assert reward.detection + reward.appropriateness + reward.cost > 0


@pytest.mark.parametrize("criticality", CRITICALITY_LEVELS)
@pytest.mark.parametrize("action", ["alert", "rate_limit", "deploy_honeypot"])
def test_false_positive_is_negative(action: Decision, criticality: AssetCriticalityLevel) -> None:
    reward = benign(action, criticality)
    weight = CONFIG.criticality_weights[criticality]
    scale = 1 + CONFIG.impacts[action] * weight if action in CONTAINMENT else 1

    assert reward.false_positive == pytest.approx(-CONFIG.false_positive * scale)
    assert reward.false_positive < 0
    assert reward.total < 0
    assert reward.true_negative == reward.high_impact == 0


@pytest.mark.parametrize("criticality", CRITICALITY_LEVELS)
@pytest.mark.parametrize("action", sorted(HIGH_IMPACT))
def test_unnecessary_high_impact_response_is_strongly_negative(
    action: Decision, criticality: AssetCriticalityLevel
) -> None:
    reward = benign(action, criticality)
    weight = CONFIG.criticality_weights[criticality]

    assert reward.high_impact == -CONFIG.unnecessary_high_impact * weight
    others = [benign(other, criticality).total for other in ACTIONS if other not in HIGH_IMPACT]
    assert reward.total < min(others)
    assert reward.total < benign("alert", criticality).total - 1


def test_missed_attack_is_negative() -> None:
    for severity, criticality in GRID:
        missed = attack("no_action", severity, criticality)
        watched = attack("monitor", severity, criticality)
        scale = (0.5 + 0.5 * severity) * CONFIG.criticality_weights[criticality]

        assert missed.missed == pytest.approx(-CONFIG.missed_attack * scale)
        assert watched.missed == pytest.approx(missed.missed * CONFIG.monitor_miss_fraction)
        assert missed.total < 0, (severity, criticality)
        assert watched.total < 0, (severity, criticality)
        assert missed.detection == watched.detection == 0


@pytest.mark.parametrize("criticality", CRITICALITY_LEVELS)
def test_true_negative_is_positive_and_best_on_benign_activity(
    criticality: AssetCriticalityLevel,
) -> None:
    rewards = {action: benign(action, criticality).total for action in ACTIONS}

    assert benign("no_action", criticality).true_negative == CONFIG.true_negative
    assert max(rewards, key=rewards.__getitem__) == "no_action"
    assert rewards["no_action"] > 0


# ---------------------------------------------------------------------------- orderings


@pytest.mark.parametrize("criticality", CRITICALITY_LEVELS)
def test_benign_rewards_fall_with_disruption(criticality: AssetCriticalityLevel) -> None:
    order: tuple[Decision, ...] = (
        "no_action",
        "monitor",
        "alert",
        "rate_limit",
        "deploy_honeypot",
        "block",
        "isolate",
    )
    rewards = [benign(action, criticality).total for action in order]

    assert rewards == sorted(rewards, reverse=True)
    assert len(set(rewards)) == len(rewards)


def test_the_required_response_maximizes_the_reward() -> None:
    wrong = []
    for severity, criticality in GRID:
        rewards = {action: attack(action, severity, criticality).total for action in ACTIONS}
        if max(rewards, key=rewards.__getitem__) != CONFIG.required(severity):
            wrong.append((severity, criticality))

    assert wrong == []


def test_the_required_response_maximizes_the_expected_reward_under_default_efficacy() -> None:
    """Calibration of the defaults: even counting the chance to stop the attack now."""

    def expected(action: Decision, severity: float, criticality: AssetCriticalityLevel) -> float:
        efficacy = DEFAULT_EFFICACY[action]
        running = attack(action, severity, criticality).total
        if not efficacy:
            return running
        stopped = attack(action, severity, criticality, mitigated=True).total
        return efficacy * stopped + (1 - efficacy) * running

    wrong = [
        (severity, criticality)
        for severity, criticality in GRID
        if max(ACTIONS, key=lambda action: expected(action, severity, criticality))
        != CONFIG.required(severity)
    ]

    assert wrong == []


@pytest.mark.parametrize("severity", [0.05, 0.3, 0.5, 0.8, 1.0])
@pytest.mark.parametrize("action", ACTIONS)
def test_penalties_grow_with_criticality(severity: float, action: Decision) -> None:
    for lower, higher in itertools.pairwise(CRITICALITY_LEVELS):
        assert benign(action, higher).cost <= benign(action, lower).cost
        assert benign(action, higher).high_impact <= benign(action, lower).high_impact
        assert benign(action, higher).false_positive <= benign(action, lower).false_positive
        assert attack(action, severity, higher).missed <= attack(action, severity, lower).missed
        assert attack(action, severity, higher).exposure < attack(action, severity, lower).exposure


@pytest.mark.parametrize("criticality", CRITICALITY_LEVELS)
def test_over_and_under_response_cost_in_proportion(criticality: AssetCriticalityLevel) -> None:
    weight = CONFIG.criticality_weights[criticality]

    # Severity 0.5 requires rate_limit (impact 0.3).
    assert attack("isolate", 0.5, criticality).appropriateness == pytest.approx(
        -CONFIG.over_response * 0.7 * weight
    )
    assert attack("block", 0.5, criticality).appropriateness == pytest.approx(
        -CONFIG.over_response * 0.3 * weight
    )
    assert attack("alert", 0.5, criticality).appropriateness == pytest.approx(
        -CONFIG.under_response * 0.2 * weight
    )


# ----------------------------------------------------------------- guarantees of the design


def test_prolonging_an_attack_never_pays() -> None:
    """After the first detection, any step that leaves the attack running is negative."""
    for (severity, criticality), action in itertools.product(GRID, sorted(DETECTING)):
        reward = attack(action, severity, criticality, previously_detected=True)

        assert reward.detection == 0
        assert reward.total < 0 < benign("no_action", criticality).total, (
            action,
            severity,
            criticality,
        )


def test_mitigation_is_rewarded_and_ends_exposure() -> None:
    for (severity, criticality), action in itertools.product(GRID, sorted(CONTAINMENT)):
        stopped = attack(action, severity, criticality, mitigated=True)
        running = attack(action, severity, criticality)
        scale = (0.5 + 0.5 * severity) * CONFIG.criticality_weights[criticality]

        assert stopped.mitigation == pytest.approx(CONFIG.mitigation_success * scale)
        assert stopped.exposure == 0
        assert running.exposure == pytest.approx(-CONFIG.attack_exposure * scale)
        assert stopped.total > running.total


def test_detection_is_rewarded_once_per_attack() -> None:
    assert attack("alert", 0.2).detection == CONFIG.correct_detection
    assert attack("alert", 0.2, previously_detected=True).detection == 0


def test_every_action_pays_its_cost() -> None:
    for (severity, criticality), action in itertools.product(GRID, ACTIONS):
        weight = CONFIG.criticality_weights[criticality]
        expected = -CONFIG.action_cost * CONFIG.impacts[action] * weight

        assert benign(action, criticality).cost == pytest.approx(expected)
        assert attack(action, severity, criticality).cost == pytest.approx(expected)


def test_total_is_the_sum_of_the_components() -> None:
    for (severity, criticality), action in itertools.product(GRID, ACTIONS):
        for reward in (attack(action, severity, criticality), benign(action, criticality)):
            assert reward.total == math.fsum(reward.model_dump().values())
            assert math.isfinite(reward.total)


def test_breakdown_is_immutable() -> None:
    reward = benign("no_action")

    with pytest.raises(ValidationError):
        reward.cost = 1.0  # type: ignore[misc]


# ------------------------------------------------------------------------- invalid inputs


@pytest.mark.parametrize("severity", [-0.01, 1.01, math.nan, math.inf])
def test_severity_must_be_a_probability(severity: float) -> None:
    with pytest.raises(ValueError, match="severity"):
        attack("alert", severity)


@pytest.mark.parametrize("flag", ["mitigated", "previously_detected"])
def test_only_an_active_attack_can_be_mitigated_or_detected(flag: str) -> None:
    flags = {"mitigated": False, "previously_detected": False, flag: True}

    with pytest.raises(ValueError, match="only an active attack"):
        score_response(
            "block",
            attack_active=False,
            severity=0.0,
            asset_criticality="low",
            config=CONFIG,
            **flags,
        )


@pytest.mark.parametrize("action", ["no_action", "monitor", "alert"])
def test_only_containment_can_mitigate(action: Decision) -> None:
    with pytest.raises(ValueError, match="only containment"):
        attack(action, mitigated=True)


# ------------------------------------------------------------------------- configuration


def test_required_response_boundaries() -> None:
    assert [CONFIG.required(value) for value in (0.0, 0.39999, 0.4, 0.69999, 0.7, 0.9, 1.0)] == [
        "alert",
        "alert",
        "rate_limit",
        "rate_limit",
        "block",
        "isolate",
        "isolate",
    ]


def test_required_response_follows_the_configuration() -> None:
    config = RewardConfig(required_response=((0.0, "rate_limit"), (0.5, "isolate")))

    assert config.required(0.49) == "rate_limit"
    assert config.required(0.5) == "isolate"


def test_version_fingerprints_every_weight() -> None:
    assert CONFIG.version.startswith("reward-v1:")
    assert RewardConfig().version == CONFIG.version
    changed = {
        RewardConfig(false_positive=1.5).version,
        RewardConfig(true_negative=0.05).version,
        RewardConfig(impacts={**CONFIG.impacts, "isolate": 0.9}).version,
        RewardConfig(criticality_weights={**CONFIG.criticality_weights, "critical": 3.0}).version,
        RewardConfig(required_response=((0.0, "alert"), (0.5, "block"))).version,
    }
    assert CONFIG.version not in changed
    assert len(changed) == 5


def test_json_round_trip_keeps_the_version() -> None:
    restored = RewardConfig.model_validate_json(CONFIG.model_dump_json())

    assert restored == CONFIG
    assert restored.version == CONFIG.version


INVALID: Final[dict[str, tuple[dict[str, Any], str]]] = {
    "missing impact": (
        {"impacts": {key: value for key, value in CONFIG.impacts.items() if key != "block"}},
        "cover every action",
    ),
    "decreasing impact": ({"impacts": {**CONFIG.impacts, "block": 0.2}}, "must not decrease"),
    "impact above one": ({"impacts": {**CONFIG.impacts, "isolate": 1.5}}, "less than or equal"),
    "missing criticality": (
        {"criticality_weights": {"low": 1.0, "medium": 1.0, "high": 1.0}},
        "every level",
    ),
    "decreasing criticality": (
        {"criticality_weights": {**CONFIG.criticality_weights, "critical": 1.0}},
        "must not decrease",
    ),
    "zero criticality": (
        {"criticality_weights": {**CONFIG.criticality_weights, "low": 0.0}},
        "greater than 0",
    ),
    "ladder not from zero": (
        {"required_response": ((0.1, "alert"), (0.5, "block"))},
        "start at severity 0.0",
    ),
    "empty ladder": ({"required_response": ()}, "start at severity 0.0"),
    "ladder not increasing": (
        {"required_response": ((0.0, "alert"), (0.5, "block"), (0.5, "isolate"))},
        "strictly increase",
    ),
    "ladder without acknowledgement": (
        {"required_response": ((0.0, "monitor"), (0.5, "block"))},
        "acknowledge",
    ),
    "ladder getting lighter": (
        {"required_response": ((0.0, "block"), (0.5, "alert"))},
        "less disruptive",
    ),
    "farmable": ({"appropriate_response": 0.3}, "prolonging an attack"),
    "farmable by low exposure": ({"attack_exposure": 0.5}, "prolonging an attack"),
    "weak high impact": ({"unnecessary_high_impact": 2.0}, "worst benign"),
    "cheap under-response": ({"under_response": 0.1}, "at least action_cost"),
    "negative weight": ({"false_positive": -1.0}, "greater than or equal"),
    "infinite weight": ({"missed_attack": math.inf}, "finite"),
    "boolean weight": ({"correct_detection": True}, "valid number"),
    "unknown field": ({"bonus": 1.0}, "Extra inputs"),
}


@pytest.mark.parametrize("case", sorted(INVALID))
def test_invalid_configuration_is_refused(case: str) -> None:
    fields, message = INVALID[case]

    with pytest.raises(ValidationError, match=message):
        RewardConfig(**fields)


def test_configuration_is_immutable() -> None:
    with pytest.raises(ValidationError):
        CONFIG.false_positive = 0.0  # type: ignore[misc]
