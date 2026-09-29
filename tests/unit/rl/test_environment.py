"""The Gym-like environment: API contract, state encoding, dynamics and episode ends."""

import math
from typing import Any

import numpy as np
import pytest

from ml.rl import (
    ACTION_INDEX,
    ACTIONS,
    OBSERVATION_FIELDS,
    OBSERVATION_SIZE,
    EnvironmentConfig,
    ResponseEnvironment,
    RewardBreakdown,
    RewardConfig,
    SimulatedScenarioSource,
    encode_observation,
    score_response,
)
from packages.response import Decision
from tests.unit.rl.support import (
    ATTACK,
    BENIGN,
    always_attacking,
    certain,
    replay,
    simulation,
    situation,
)


def act(env: ResponseEnvironment, action: Decision) -> tuple[Any, ...]:
    return env.step(ACTION_INDEX[action])


def run(env: ResponseEnvironment, seed: int, actions: list[Decision]) -> list[tuple[Any, ...]]:
    """Every step result of one episode, repeating the last action to the end."""
    results: list[tuple[Any, ...]] = [env.reset(seed=seed)]
    index = 0
    while True:
        result = act(env, actions[min(index, len(actions) - 1)])
        results.append(result)
        index += 1
        if result[2] or result[3]:
            return results


# ------------------------------------------------------------------------------ contract


def test_spaces() -> None:
    env = ResponseEnvironment(SimulatedScenarioSource())

    assert env.action_space.n == len(ACTIONS) == 7
    assert env.observation_space.shape == (OBSERVATION_SIZE,) == (16,)
    assert env.observation_space.dtype == np.float32
    assert OBSERVATION_FIELDS[:9] == (
        "anomaly_score",
        "confidence",
        "known_threat",
        "asset_criticality",
        "failed_login_rate",
        "connection_rate",
        "event_rate",
        "response_success_rate",
        "resource_pressure",
    )
    assert OBSERVATION_FIELDS[9:] == tuple(f"previous_response.{name}" for name in ACTIONS)
    assert env.metadata == {"render_modes": []}
    assert env.render_mode is None


def test_reset_starts_an_episode() -> None:
    env = ResponseEnvironment(SimulatedScenarioSource())

    observation, info = env.reset(seed=3)

    assert env.observation_space.contains(observation)
    assert info == {"source": "simulated", "reward_version": RewardConfig().version}
    assert observation[7] == 0.5  # no containment yet: the Laplace prior
    assert not observation[9:].any()  # no previous response


def test_every_observation_lies_in_the_observation_space() -> None:
    env = ResponseEnvironment(SimulatedScenarioSource())
    space = env.action_space
    space.seed(0)
    for seed in range(40):
        observation, _ = env.reset(seed=seed)
        done = False
        while not done:
            assert env.observation_space.contains(observation)
            observation, reward, terminated, truncated, _ = env.step(space.sample())
            assert isinstance(reward, float)
            assert math.isfinite(reward)
            done = terminated or truncated


def test_step_before_reset_is_refused() -> None:
    env = ResponseEnvironment(SimulatedScenarioSource())

    with pytest.raises(RuntimeError, match="reset"):
        env.step(0)


@pytest.mark.parametrize("action", [-1, 7, True, 1.0, "1", None, np.float32(1)])
def test_invalid_actions_are_refused(action: Any) -> None:  # noqa: ANN401
    env = ResponseEnvironment(SimulatedScenarioSource())
    env.reset(seed=0)

    with pytest.raises(ValueError, match="action must be an integer"):
        env.step(action)


def test_numpy_integer_actions_are_accepted() -> None:
    env = ResponseEnvironment(SimulatedScenarioSource())
    env.reset(seed=0)

    assert env.step(np.int64(ACTION_INDEX["alert"]))[4]["action"] == "alert"  # type: ignore[arg-type]


def test_step_after_the_episode_ends_is_refused() -> None:
    env = ResponseEnvironment(always_attacking(episode_length=2))
    run(env, 0, ["no_action"])

    with pytest.raises(RuntimeError, match="reset"):
        env.step(0)
    env.reset()
    env.step(0)


def test_close_ends_the_episode() -> None:
    env = ResponseEnvironment(SimulatedScenarioSource())
    env.reset(seed=0)
    env.close()

    with pytest.raises(RuntimeError, match="reset"):
        env.step(0)


def test_reset_options_are_refused() -> None:
    env = ResponseEnvironment(SimulatedScenarioSource())
    env.reset(options={})

    with pytest.raises(ValueError, match="options"):
        env.reset(options={"episode": "x"})


# --------------------------------------------------------------------------- determinism


def test_same_seed_and_actions_give_the_same_episode() -> None:
    env = ResponseEnvironment(SimulatedScenarioSource())
    actions: list[Decision] = ["monitor", "alert", "rate_limit", "block", "no_action"]

    first, second = run(env, 11, actions), run(env, 11, actions)
    other = run(env, 12, actions)

    def flat(results: list[tuple[Any, ...]]) -> list[Any]:
        return [
            [item.tolist() if isinstance(item, np.ndarray) else item for item in r] for r in results
        ]

    assert flat(first) == flat(second)
    assert flat(first) != flat(other)


def test_unseeded_reset_continues_the_generator() -> None:
    env = ResponseEnvironment(SimulatedScenarioSource())
    env.reset(seed=5)
    continued = env.reset()[0]
    env.reset(seed=5)

    assert np.array_equal(env.reset()[0], continued)


def test_np_random_is_available_without_a_seed() -> None:
    env = ResponseEnvironment(SimulatedScenarioSource())

    assert isinstance(env.np_random, np.random.Generator)
    env.reset()


# ------------------------------------------------------------------------------ rewards


def test_reward_is_the_breakdown_of_the_ground_truth() -> None:
    env = ResponseEnvironment(SimulatedScenarioSource())
    for seed in range(15):
        for _, reward, _, _, info in run(env, seed, ["alert", "no_action", "rate_limit"])[1:]:
            breakdown = RewardBreakdown(**info["reward_breakdown"])
            assert reward == breakdown.total
            assert info["reward_version"] == env.config.reward.version


def test_reward_matches_score_response() -> None:
    env = ResponseEnvironment(replay(BENIGN, ATTACK, efficacy=certain(block=0.0)))
    env.reset(seed=0)

    _, benign_reward, *_ = act(env, "block")
    _, attack_reward, *_ = act(env, "block")

    def expected(attack_active: bool, severity: float) -> float:
        return score_response(
            "block",
            attack_active=attack_active,
            severity=severity,
            asset_criticality="medium",
            mitigated=False,
            previously_detected=False,
            config=env.config.reward,
        ).total

    assert benign_reward == expected(False, 0.0)
    assert attack_reward == expected(True, 0.5)


def test_detection_is_rewarded_once_per_attack() -> None:
    env = ResponseEnvironment(replay(ATTACK, ATTACK, BENIGN, ATTACK, ATTACK))
    env.reset(seed=0)

    detections = [act(env, "alert")[4]["reward_breakdown"]["detection"] for _ in range(5)]

    assert detections == [1.0, 0.0, 0.0, 1.0, 0.0]  # a new attack after benign activity


def test_missing_an_attack_resets_nothing_but_is_penalized() -> None:
    env = ResponseEnvironment(replay(ATTACK, ATTACK, ATTACK))
    env.reset(seed=0)

    first = act(env, "no_action")[4]["reward_breakdown"]
    second = act(env, "alert")[4]["reward_breakdown"]
    third = act(env, "alert")[4]["reward_breakdown"]

    assert first["missed"] < 0
    assert second["detection"] == 1.0
    assert third["detection"] == 0.0


def test_reward_follows_the_configuration() -> None:
    reward = RewardConfig(false_positive=2.0, unnecessary_high_impact=10.0)
    env = ResponseEnvironment(replay(BENIGN, BENIGN), EnvironmentConfig(reward=reward))
    env.reset(seed=0)

    assert act(env, "alert")[1] == pytest.approx(-2.0 - 0.2 * 0.1)
    assert act(env, "isolate")[1] == pytest.approx(-10.0 - 0.2 * 1.0)


# ------------------------------------------------------------------------------- state


def test_previous_response_is_one_hot() -> None:
    env = ResponseEnvironment(SimulatedScenarioSource())
    env.reset(seed=1)
    for action in ACTIONS:
        observation = act(env, action)[0]
        assert observation[9:].tolist() == [float(name == action) for name in ACTIONS]


def test_response_success_rate_tracks_containment_outcomes() -> None:
    source = replay(ATTACK, ATTACK, ATTACK, ATTACK, efficacy=certain(rate_limit=0.0))
    env = ResponseEnvironment(source)
    env.reset(seed=0)

    rates = [float(act(env, action)[0][7]) for action in ("alert", "rate_limit", "rate_limit")]

    assert rates == pytest.approx([1 / 2, 1 / 3, 1 / 4])


def test_success_rate_rises_after_a_mitigation() -> None:
    env = ResponseEnvironment(always_attacking(mitigation_efficacy=certain(block=1.0)))
    env.reset(seed=0)

    observation, _, _, _, info = act(env, "block")

    assert info["mitigated"] is True
    assert observation[7] == pytest.approx(2 / 3)
    assert info["reward_breakdown"]["mitigation"] > 0


def test_resource_pressure_follows_recent_actions() -> None:
    config = EnvironmentConfig(pressure_window=2, pressure_capacity=2.0)
    env = ResponseEnvironment(replay(*[BENIGN] * 6), config)
    env.reset(seed=0)

    pressures = [
        float(act(env, action)[0][8])
        for action in ("rate_limit", "isolate", "isolate", "no_action", "no_action")
    ]

    assert pressures == pytest.approx([0.15, 0.65, 1.0, 0.5, 0.0])


def test_resource_pressure_includes_the_base_load() -> None:
    env = ResponseEnvironment(replay({**BENIGN, "base_pressure": 0.4}, BENIGN))
    observation, _ = env.reset(seed=0)

    assert observation[8] == pytest.approx(0.4)


def test_encoding() -> None:
    config = EnvironmentConfig(failed_login_rate_cap=999.0, event_rate_cap=9999.0)
    observed = situation(
        anomaly_score=0.25,
        confidence=0.75,
        known_threat=False,
        asset_criticality="high",
        failed_login_rate=999.0,
        connection_rate=0.0,
        event_rate=99.0,
    )

    vector = encode_observation(
        observed,
        response_success_rate=0.5,
        resource_pressure=0.2,
        previous_response="block",
        config=config,
    )

    assert vector.dtype == np.float32
    assert vector[:7].tolist() == pytest.approx([0.25, 0.75, 0.0, 2 / 3, 1.0, 0.0, 0.5])
    assert vector[7:9].tolist() == pytest.approx([0.5, 0.2])
    assert vector[9:].tolist() == [float(name == "block") for name in ACTIONS]


@pytest.mark.parametrize(
    ("criticality", "value"), [("low", 0.0), ("medium", 1 / 3), ("critical", 1.0)]
)
def test_criticality_encoding(criticality: str, value: float) -> None:
    vector = encode_observation(
        situation(asset_criticality=criticality),
        response_success_rate=0.5,
        resource_pressure=0.0,
        previous_response=None,
        config=EnvironmentConfig(),
    )

    assert vector[3] == pytest.approx(value)


def test_rates_above_their_cap_saturate() -> None:
    vector = encode_observation(
        situation(failed_login_rate=1e9, connection_rate=1e9, event_rate=1e9, known_threat=False),
        response_success_rate=0.5,
        resource_pressure=0.0,
        previous_response=None,
        config=EnvironmentConfig(),
    )

    assert vector[4:7].tolist() == [1.0, 1.0, 1.0]


def test_ground_truth_is_not_in_the_observation() -> None:
    """Two steps that differ only in hidden truth encode identically."""
    config = EnvironmentConfig()
    visible = {**ATTACK, "base_pressure": 0.0}
    benign = situation(
        **{**visible, "attack_active": False, "attack_type": "none", "severity": 0.0}
    )
    hostile = situation(**visible)

    def encoded(observed: Any) -> list[float]:  # noqa: ANN401
        values: list[float] = encode_observation(
            observed,
            response_success_rate=0.5,
            resource_pressure=0.0,
            previous_response=None,
            config=config,
        ).tolist()
        return values

    assert encoded(benign) == encoded(hostile)


# ---------------------------------------------------------------------------- episode ends


def test_the_simulated_horizon_is_a_truncation() -> None:
    """ADIS-P3-004: a time limit is not a terminal state (Gymnasium contract)."""
    env = ResponseEnvironment(always_attacking(episode_length=5))

    results = run(env, 0, ["alert"])

    assert len(results) == 6
    assert [result[3] for result in results[1:]] == [False, False, False, False, True]
    assert not any(result[2] for result in results[1:])
    assert results[-1][4]["truncation"] == "horizon"
    assert all("truncation" not in result[4] for result in results[1:-1])


def test_episode_is_truncated_at_max_episode_steps() -> None:
    env = ResponseEnvironment(
        always_attacking(episode_length=5), EnvironmentConfig(max_episode_steps=3)
    )

    results = run(env, 0, ["alert"])

    assert len(results) == 4
    assert [result[3] for result in results[1:]] == [False, False, True]
    assert not any(result[2] for result in results[1:])
    assert results[-1][4]["truncation"] == "max_episode_steps"


def test_the_end_of_a_recording_is_a_truncation() -> None:
    env = ResponseEnvironment(replay(BENIGN, ATTACK, BENIGN))

    results = run(env, 0, ["monitor"])

    assert len(results) == 4
    assert results[-1][2] is False
    assert results[-1][3] is True
    assert results[-1][4]["truncation"] == "recording_end"
    assert env.observation_space.contains(results[-1][0])
    assert [result[4]["attack_active"] for result in results[1:]] == [False, True, False]


def test_counterfactual_mitigation_ends_the_replay_and_is_flagged() -> None:
    env = ResponseEnvironment(replay(BENIGN, ATTACK, ATTACK, BENIGN, efficacy=certain(block=1.0)))
    env.reset(seed=0)

    assert act(env, "no_action")[2] is False
    _, reward, terminated, truncated, info = act(env, "block")

    assert terminated is False
    assert truncated is True
    assert info["truncation"] == "counterfactual_mitigation"
    assert info["mitigated"] is True
    assert info["mitigation_counterfactual"] is True
    assert info["source"] == "historical"
    assert reward > 0


def test_simulated_mitigation_is_not_counterfactual() -> None:
    env = ResponseEnvironment(always_attacking(mitigation_efficacy=certain(block=1.0)))
    env.reset(seed=0)

    _, _, terminated, _, info = act(env, "block")

    assert info["mitigated"] is True
    assert info["mitigation_counterfactual"] is False
    assert terminated is False
    assert act(env, "no_action")[4]["attack_active"] is False


def test_info_reports_the_ground_truth_of_the_step_taken() -> None:
    env = ResponseEnvironment(replay(BENIGN, {**ATTACK, "asset_criticality": "critical"}))
    env.reset(seed=0)

    first = act(env, "monitor")[4]
    second = act(env, "alert")[4]

    assert (first["step"], first["action"], first["attack_active"]) == (1, "monitor", False)
    assert (second["step"], second["attack_type"], second["severity"]) == (2, "brute_force", 0.5)
    assert second["asset_criticality"] == "critical"


def test_a_benign_simulation_rewards_doing_nothing() -> None:
    env = ResponseEnvironment(simulation(attack_probability=0.0, benign_burst_probability=0.0))

    results = run(env, 0, ["no_action"])[1:]

    assert all(result[1] == pytest.approx(RewardConfig().true_negative) for result in results)
