"""Identical scenarios, paired statistics, data independence and the full comparison."""

from typing import Any

import numpy as np
import pytest

from ml.evaluation.policies.comparison import (
    compare,
    data_independence,
    paired_comparison,
    play,
)
from ml.evaluation.policies.gates import AcceptanceGates
from ml.evaluation.policies.scenarios import EVALUATION_STREAM, ScenarioSet, evaluation_seed
from ml.rl import BaselinePolicyAgent, FixedAgent, SimulationConfig
from ml.training.dqn.trainer import (
    TEST_STREAM,
    TRAINING_STREAM,
    VALIDATION_STREAM,
    PolicyAgent,
    describe_source,
    stream_seed,
)
from packages.response import BaselinePolicyEngine, ResponsePolicy
from tests.unit.policy_evaluation.support import ATTACK, BENIGN, always, recorded, subject

LENIENT = AcceptanceGates(
    min_scenarios=1,
    min_threats=0,
    min_reward_improvement=None,
    max_correct_decision_rate_drop=None,
    max_false_positive_rate_increase=None,
    max_unnecessary_escalation_rate_increase=None,
    max_unsafe_action_rate_increase=None,
    max_missed_threat_rate_increase=None,
    max_missed_attack_step_rate_increase=None,
    max_response_cost_increase=None,
    require_independent_data=False,
)


# ------------------------------------------------------------------------ scenario sets


def test_simulated_scenarios_are_reproducible_and_fingerprinted() -> None:
    first, again = ScenarioSet.simulated(count=5, seed=3), ScenarioSet.simulated(count=5, seed=3)

    assert [item.seed for item in first] == [item.seed for item in again]
    assert first.fingerprint == again.fingerprint
    assert [item.scenario_id for item in first][:2] == ["simulated-00000", "simulated-00001"]
    assert len({item.seed for item in first}) == 5
    for changed in (
        ScenarioSet.simulated(count=6, seed=3),
        ScenarioSet.simulated(count=5, seed=4),
        ScenarioSet.simulated(count=5, seed=3, simulation=SimulationConfig(attack_probability=0.9)),
    ):
        assert changed.fingerprint != first.fingerprint


def test_evaluation_seeds_never_meet_the_trainers_streams() -> None:
    evaluation = {evaluation_seed(42, index) for index in range(2_000)}
    trainer = {
        stream_seed(42, stream, index)
        for stream in (TRAINING_STREAM, VALIDATION_STREAM, TEST_STREAM)
        for index in range(2_000)
    }

    assert EVALUATION_STREAM not in (TRAINING_STREAM, VALIDATION_STREAM, TEST_STREAM)
    assert not evaluation & trainer


def test_historical_scenarios_cover_every_episode_once() -> None:
    source = recorded({"b": [BENIGN, ATTACK], "a": [BENIGN], "c": [ATTACK, ATTACK, BENIGN]})

    scenarios = ScenarioSet.historical(source, seed=1)

    assert [item.scenario_id for item in scenarios] == [
        "historical-a",
        "historical-b",
        "historical-c",
    ]
    assert scenarios.kind == "historical"
    assert scenarios.description["episodes"] == 3
    assert scenarios.description["steps"] == 6
    lengths = [play(item, FixedAgent("monitor")).steps for item in scenarios]
    assert lengths == [1, 2, 3]


def test_historical_fingerprint_matches_the_trainers() -> None:
    source = recorded({"a": [BENIGN, ATTACK]})

    assert (
        ScenarioSet.historical(source, seed=1).description["records_sha256"]
        == describe_source(source)["records_sha256"]
    )


@pytest.mark.parametrize(("count", "seed"), [(0, 1), (-1, 1), (True, 1), (5, -1), (5, 2**32)])
def test_invalid_simulated_sets_are_refused(count: int, seed: int) -> None:
    with pytest.raises(ValueError, match="must be"):
        ScenarioSet.simulated(count=count, seed=seed)


def test_both_policies_face_the_same_scenario() -> None:
    """Same seed, same draw: a fixed agent sees identical outcomes on replaying."""
    scenario = next(iter(ScenarioSet.simulated(count=1, seed=9)))

    assert play(scenario, FixedAgent("monitor")) == play(scenario, FixedAgent("monitor"))


# ---------------------------------------------------------------------- paired statistics


def test_identical_returns_have_no_difference() -> None:
    result = paired_comparison(np.zeros(50), confidence=0.95, resamples=500, seed=1)

    assert result.mean_reward_difference == result.reward_difference_lower_bound == 0
    assert (result.ties, result.dqn_better, result.rule_better) == (50, 0, 0)


def test_a_constant_improvement_is_certain() -> None:
    result = paired_comparison(np.full(20, 1.5), confidence=0.99, resamples=500, seed=1)

    assert result.mean_reward_difference == pytest.approx(1.5)
    assert result.reward_difference_lower_bound == pytest.approx(1.5)
    assert result.dqn_better == 20


def test_noisy_differences_have_a_lower_bound_below_the_mean() -> None:
    differences = np.random.default_rng(0).normal(0.2, 1.0, 400)

    result = paired_comparison(differences, confidence=0.95, resamples=2_000, seed=7)
    again = paired_comparison(differences, confidence=0.95, resamples=2_000, seed=7)
    stricter = paired_comparison(differences, confidence=0.99, resamples=2_000, seed=7)

    assert result == again
    assert result.reward_difference_lower_bound < result.mean_reward_difference
    assert stricter.reward_difference_lower_bound < result.reward_difference_lower_bound
    standard_error = differences.std() / np.sqrt(400)
    assert result.reward_difference_lower_bound == pytest.approx(
        differences.mean() - 1.645 * standard_error, abs=0.03
    )


def test_large_samples_are_resampled_in_chunks() -> None:
    differences = np.random.default_rng(1).normal(0.0, 1.0, 5_000)

    result = paired_comparison(differences, confidence=0.9, resamples=1_000, seed=3)

    assert result.resamples == 1_000
    assert result.reward_difference_lower_bound < result.mean_reward_difference


# ----------------------------------------------------------------------- independence


def test_data_independence() -> None:
    source = recorded({"a": [BENIGN, ATTACK]})
    historical = ScenarioSet.historical(source, seed=1)
    same: dict[str, Any] = {"source": describe_source(source)}
    other: dict[str, Any] = {"source": describe_source(recorded({"b": [ATTACK]}))}

    assert data_independence(ScenarioSet.simulated(count=1, seed=1), None) is True
    assert data_independence(historical, None) is None
    assert data_independence(historical, same) is False
    assert data_independence(historical, other) is True
    assert data_independence(historical, {"source": {"kind": "simulated"}}) is True


# --------------------------------------------------------------------------- comparison


def test_comparison_pairs_identical_scenarios() -> None:
    scenarios = ScenarioSet.simulated(count=12, seed=5)
    dqn = always("monitor")

    report = compare(
        scenarios,
        dqn,
        rule_policy=ResponsePolicy(),
        gates=LENIENT,
        seed=5,
        subject=subject(dqn),
        training_dataset=None,
    )

    rule_agent = BaselinePolicyAgent(BaselinePolicyEngine(ResponsePolicy()))
    for row, scenario in zip(report.scenarios, scenarios, strict=True):
        assert (row.scenario_id, row.seed) == (scenario.scenario_id, scenario.seed)
        assert row.rule == play(scenario, rule_agent)
        assert row.dqn == play(scenario, PolicyAgent(dqn))
        assert row.dqn.action_counts["monitor"] == row.dqn.steps
        assert row.reward_difference == pytest.approx(row.dqn.reward - row.rule.reward)
    assert report.rule.scenarios == report.dqn.scenarios == 12
    assert report.rule.policy_version == ResponsePolicy().version
    assert report.dqn.policy_version == dqn.policy_version
    assert report.promotion == "not_performed"
    assert report.eligible_for_candidate


def test_comparison_is_deterministic() -> None:
    scenarios = ScenarioSet.simulated(count=8, seed=2)
    dqn = always("alert")
    arguments: dict[str, Any] = {
        "rule_policy": ResponsePolicy(),
        "gates": AcceptanceGates(min_scenarios=8, min_threats=0),
        "seed": 2,
        "subject": subject(dqn),
        "training_dataset": None,
    }

    first, second = compare(scenarios, dqn, **arguments), compare(scenarios, dqn, **arguments)

    assert first.model_dump(exclude={"generated_at"}) == second.model_dump(exclude={"generated_at"})


@pytest.mark.parametrize(
    ("action", "failing"),
    [
        ("no_action", {"missed_threat_rate_increase", "missed_attack_step_rate_increase"}),
        ("isolate", {"false_positive_rate_increase", "unsafe_action_rate_increase"}),
    ],
)
def test_default_gates_reject_degenerate_policies(action: str, failing: set[str]) -> None:
    dqn = always(action)  # type: ignore[arg-type]
    report = compare(
        ScenarioSet.simulated(count=60, seed=11),
        dqn,
        rule_policy=ResponsePolicy(),
        gates=AcceptanceGates(min_scenarios=60, min_threats=5),
        seed=11,
        subject=subject(dqn),
        training_dataset=None,
    )

    assert not report.eligible_for_candidate
    assert failing <= set(report.failed_gates)
    assert "reward_improvement" in report.failed_gates


def test_the_rule_policy_follows_its_configuration() -> None:
    dqn = always("monitor")
    scenarios = ScenarioSet.simulated(count=10, seed=4)
    arguments: dict[str, Any] = {
        "gates": LENIENT,
        "seed": 4,
        "subject": subject(dqn),
        "training_dataset": None,
    }

    default = compare(scenarios, dqn, rule_policy=ResponsePolicy(), **arguments)
    eager = compare(
        scenarios,
        dqn,
        rule_policy=ResponsePolicy(
            monitor_score=0.05,
            alert_score=0.1,
            rate_limit_score=0.2,
            block_score=0.3,
            isolate_score=0.4,
            containment_min_confidence=0.0,
            block_min_confidence=0.0,
            isolate_min_confidence=0.0,
        ),
        **arguments,
    )

    assert eager.rule.policy_version != default.rule.policy_version
    assert eager.rule.false_positive_actions > default.rule.false_positive_actions
