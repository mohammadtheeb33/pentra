"""Reference agents and offline evaluation.

The ranking checks are sanity checks of the reward and the simulator (seeded, so they
are deterministic); they say nothing about real-world detection or response quality.
"""

from typing import Final

import numpy as np
import pytest

from ml.rl import (
    ACTION_INDEX,
    ACTIONS,
    Agent,
    BaselinePolicyAgent,
    EvaluationReport,
    FixedAgent,
    Observation,
    RandomAgent,
    ResponseEnvironment,
    SimulatedScenarioSource,
    encode_observation,
    evaluate,
)
from ml.rl.environment import EnvironmentConfig
from packages.response import BaselinePolicyEngine, PolicyInput, ResponsePolicy
from tests.unit.rl.support import ATTACK, replay, simulation, situation

EPISODES: Final = 150
SEED: Final = 2_026


class GroundTruthAgent:
    """Peeks at the hidden truth and answers with the required response (tests only)."""

    name = "ground_truth"

    def __init__(self, env: ResponseEnvironment) -> None:
        self._env = env

    def reset(self) -> None:
        """Nothing to forget."""

    def act(self, observation: Observation) -> int:
        world = self._env._world  # an oracle is allowed to cheat
        assert world is not None
        truth = world.situation()
        if not truth.attack_active:
            return ACTION_INDEX["no_action"]
        return ACTION_INDEX[self._env.config.reward.required(truth.severity)]


@pytest.fixture(scope="module")
def reports() -> dict[str, EvaluationReport]:
    env = ResponseEnvironment(SimulatedScenarioSource())
    agents: list[Agent] = [
        RandomAgent(seed=1),
        FixedAgent("no_action"),
        FixedAgent("alert"),
        FixedAgent("block"),
        FixedAgent("isolate"),
        BaselinePolicyAgent(BaselinePolicyEngine(ResponsePolicy())),
        GroundTruthAgent(env),
    ]
    return {agent.name: evaluate(env, agent, episodes=EPISODES, seed=SEED) for agent in agents}


@pytest.mark.parametrize(
    "weaker", ["random", "always_no_action", "always_alert", "always_block", "always_isolate"]
)
def test_the_baseline_policy_beats_naive_agents(
    reports: dict[str, EvaluationReport], weaker: str
) -> None:
    assert reports["baseline"].mean_return > reports[weaker].mean_return


def test_acting_on_the_ground_truth_beats_the_baseline(
    reports: dict[str, EvaluationReport],
) -> None:
    best = reports["ground_truth"]

    assert all(
        best.mean_return > report.mean_return for report in reports.values() if report is not best
    )
    assert best.false_positive_steps == best.missed_attack_steps == 0


def test_indiscriminate_high_impact_responses_rank_last(
    reports: dict[str, EvaluationReport],
) -> None:
    ranked = sorted(reports.values(), key=lambda report: report.mean_return)

    assert {report.agent for report in ranked[:2]} == {"always_block", "always_isolate"}
    assert reports["always_isolate"].high_impact_false_positives > 0
    assert reports["baseline"].high_impact_false_positives < (
        reports["always_block"].high_impact_false_positives / 100
    )


def test_report_counts_are_consistent(reports: dict[str, EvaluationReport]) -> None:
    for report in reports.values():
        assert report.steps == report.attack_steps + report.benign_steps
        assert report.attack_steps == report.detected_attack_steps + report.missed_attack_steps
        assert sum(report.action_counts.values()) == report.steps
        assert set(report.action_counts) == set(ACTIONS)
        assert report.high_impact_false_positives <= report.false_positive_steps
        assert report.mitigated_episodes <= report.attack_episodes <= report.episodes == EPISODES
        assert report.source == "simulated"
        assert report.seed == SEED


def test_fixed_agents_are_counted_exactly(reports: dict[str, EvaluationReport]) -> None:
    silent, alerting = reports["always_no_action"], reports["always_alert"]

    assert silent.action_counts["no_action"] == silent.steps
    assert silent.detection_rate == 0
    assert silent.false_positive_rate == 0
    assert silent.mitigated_episodes == 0
    assert alerting.detection_rate == alerting.false_positive_rate == 1
    assert alerting.high_impact_false_positives == 0
    assert alerting.mitigated_episodes == 0


def test_evaluation_is_reproducible() -> None:
    env = ResponseEnvironment(SimulatedScenarioSource())

    first = evaluate(env, RandomAgent(seed=4), episodes=20, seed=9)
    second = evaluate(env, RandomAgent(seed=4), episodes=20, seed=9)

    assert first == second
    assert evaluate(env, RandomAgent(seed=4), episodes=20, seed=10) != first


def test_rates_are_undefined_without_attacks_or_benign_steps() -> None:
    quiet = ResponseEnvironment(simulation(attack_probability=0.0))
    hostile = ResponseEnvironment(replay(ATTACK, ATTACK))

    assert evaluate(quiet, FixedAgent("alert"), episodes=3, seed=0).detection_rate is None
    assert evaluate(hostile, FixedAgent("alert"), episodes=3, seed=0).false_positive_rate is None


@pytest.mark.parametrize("episodes", [0, -1, True])
def test_evaluate_needs_a_positive_episode_count(episodes: int) -> None:
    env = ResponseEnvironment(SimulatedScenarioSource())

    with pytest.raises(ValueError, match="positive integer"):
        evaluate(env, FixedAgent("monitor"), episodes=episodes, seed=0)


# -------------------------------------------------------------------------- the agents


def observe(**fields: object) -> Observation:
    return encode_observation(
        situation(**fields),
        response_success_rate=0.5,
        resource_pressure=0.0,
        previous_response=None,
        config=EnvironmentConfig(),
    )


@pytest.mark.parametrize(
    ("fields", "criticality"),
    [
        ({"anomaly_score": 0.1, "confidence": 0.9}, "low"),
        ({"anomaly_score": 0.55, "confidence": 0.9}, "medium"),
        ({"anomaly_score": 0.75, "confidence": 0.6}, "high"),
        ({"anomaly_score": 0.85, "confidence": 0.8, "known_threat": True}, "critical"),
        ({"anomaly_score": 0.95, "confidence": 0.95, "known_threat": True}, "medium"),
    ],
)
def test_baseline_agent_follows_the_baseline_policy(
    fields: dict[str, object], criticality: str
) -> None:
    engine = BaselinePolicyEngine(ResponsePolicy())
    observation = observe(**fields, asset_criticality=criticality)
    expected = engine.recommend(
        PolicyInput(
            anomaly_score=float(observation[0]),
            confidence=float(observation[1]),
            known_threat=bool(fields.get("known_threat", False)),
            asset_criticality=criticality,  # type: ignore[arg-type]
            recent_alert_count=0,
        )
    ).decision

    assert BaselinePolicyAgent(engine).act(observation) == ACTION_INDEX[expected]


def test_baseline_agent_counts_its_own_recent_alerts() -> None:
    engine = BaselinePolicyEngine(ResponsePolicy(repeat_alert_count=3))
    agent = BaselinePolicyAgent(engine, alert_window=4)
    alerting = observe(anomaly_score=0.55, confidence=0.9)

    decisions = [ACTIONS[agent.act(alerting)] for _ in range(4)]

    assert decisions == ["alert", "alert", "alert", "rate_limit"]  # escalated on repeats
    agent.reset()
    assert ACTIONS[agent.act(alerting)] == "alert"


def test_baseline_agent_forgets_alerts_outside_its_window() -> None:
    engine = BaselinePolicyEngine(ResponsePolicy(repeat_alert_count=2))
    agent = BaselinePolicyAgent(engine, alert_window=2)
    alerting = observe(anomaly_score=0.55, confidence=0.9)
    quiet = observe(anomaly_score=0.05)

    agent.act(alerting)
    agent.act(quiet)
    agent.act(quiet)

    assert ACTIONS[agent.act(alerting)] == "alert"


@pytest.mark.parametrize("window", [0, -3, True])
def test_baseline_agent_window_must_be_positive(window: int) -> None:
    with pytest.raises(ValueError, match="alert_window"):
        BaselinePolicyAgent(BaselinePolicyEngine(ResponsePolicy()), alert_window=window)


def test_random_agent_is_seeded_and_covers_every_action() -> None:
    observation = np.zeros(16, dtype=np.float32)
    first, second = RandomAgent(seed=3), RandomAgent(seed=3)

    picks = [first.act(observation) for _ in range(300)]

    assert picks == [second.act(observation) for _ in range(300)]
    assert set(picks) == set(range(len(ACTIONS)))


@pytest.mark.parametrize("action", ACTIONS)
def test_fixed_agent(action: str) -> None:
    agent = FixedAgent(action)  # type: ignore[arg-type]

    assert agent.name == f"always_{action}"
    assert agent.act(np.zeros(16, dtype=np.float32)) == ACTION_INDEX[action]  # type: ignore[index]
