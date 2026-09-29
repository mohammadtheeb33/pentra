"""Experience replay, epsilon schedule, seed streams and tracked metrics."""

import math
from typing import Any

import numpy as np
import pytest

from ml.rl import FixedAgent
from ml.training.dqn.metrics import EpisodeTracker, summarize
from ml.training.dqn.replay import ReplayBuffer
from ml.training.dqn.trainer import (
    TEST_STREAM,
    TRAINING_STREAM,
    VALIDATION_STREAM,
    epsilon_at,
    learning_curve,
    play,
    stream_seed,
)
from packages.dqn.metadata import DQNParameters
from tests.unit.dqn.support import environment


def observation(value: float) -> np.ndarray[Any, np.dtype[np.float32]]:
    return np.full(16, value, dtype=np.float32)


# -------------------------------------------------------------------------------- replay


def test_replay_is_a_ring_buffer() -> None:
    buffer = ReplayBuffer(3)
    for index in range(5):
        buffer.add(observation(index / 10), index % 7, float(index), observation(0.9), index == 4)

    assert len(buffer) == 3
    assert sorted(buffer.rewards.tolist()) == [2.0, 3.0, 4.0]  # the oldest two were replaced
    assert buffer.position == 2
    assert buffer.terminals.tolist() == [0.0, 1.0, 0.0]


def test_replay_samples_only_stored_transitions() -> None:
    buffer = ReplayBuffer(100)
    for index in range(10):
        buffer.add(observation(0.5), 2, float(index), observation(0.1), False)

    batch = buffer.sample(10, np.random.default_rng(0))

    assert batch.observations.shape == (10, 16)
    assert set(batch.rewards.tolist()) <= set(map(float, range(10)))
    assert (batch.actions == 2).all()
    assert batch.terminals.dtype == np.float32
    with pytest.raises(ValueError, match="not enough"):
        buffer.sample(11, np.random.default_rng(0))
    with pytest.raises(ValueError, match="not enough"):
        ReplayBuffer(100).sample(1, np.random.default_rng(0))


def test_replay_sampling_is_reproducible() -> None:
    buffer = ReplayBuffer(50)
    for index in range(50):
        buffer.add(observation(index / 50), index % 7, float(index), observation(0.0), False)

    first = buffer.sample(8, np.random.default_rng(3)).rewards
    second = buffer.sample(8, np.random.default_rng(3)).rewards

    assert np.array_equal(first, second)


@pytest.mark.parametrize(
    ("change", "value"),
    [
        ("observation", np.zeros(15, dtype=np.float32)),
        ("observation", np.full(16, np.nan, dtype=np.float32)),
        ("action", 7),
        ("action", -1),
        ("reward", math.inf),
    ],
)
def test_replay_rejects_invalid_transitions(change: str, value: Any) -> None:  # noqa: ANN401
    fields: dict[str, Any] = {
        "observation": observation(0.1),
        "action": 1,
        "reward": 0.0,
        "next_observation": observation(0.2),
        "terminated": False,
    }
    fields[change] = value

    with pytest.raises(ValueError, match="invalid transition"):
        ReplayBuffer(4).add(**fields)


def test_replay_restore_checks_its_input() -> None:
    source = ReplayBuffer(4)
    source.add(observation(0.1), 1, 1.0, observation(0.2), True)
    target = ReplayBuffer(4)
    target.restore(source.arrays(), size=1, position=1)

    assert np.array_equal(target.observations, source.observations)
    assert (len(target), target.position) == (1, 1)
    bad_actions = {**source.arrays(), "actions": np.full(4, 9, dtype=np.int64)}
    for arrays, size, position in (
        (source.arrays(), 5, 1),
        (source.arrays(), 1, 3),
        (ReplayBuffer(5).arrays(), 1, 1),
        (bad_actions, 1, 1),
    ):
        with pytest.raises(ValueError, match="replay checkpoint"):
            target.restore(arrays, size=size, position=position)


@pytest.mark.parametrize("capacity", [0, -1, True])
def test_replay_capacity_must_be_positive(capacity: int) -> None:
    with pytest.raises(ValueError, match="capacity"):
        ReplayBuffer(capacity)


# --------------------------------------------------------------------- exploration, seeds


def test_epsilon_decays_linearly_then_holds() -> None:
    parameters = DQNParameters(epsilon_start=1.0, epsilon_end=0.1, epsilon_decay_steps=100)

    assert [epsilon_at(step, parameters) for step in (0, 50, 100, 1_000)] == pytest.approx(
        [1.0, 0.55, 0.1, 0.1]
    )


def test_constant_epsilon() -> None:
    parameters = DQNParameters(epsilon_start=0.2, epsilon_end=0.2)

    assert epsilon_at(0, parameters) == epsilon_at(10**6, parameters) == pytest.approx(0.2)


def test_seed_streams_are_disjoint_and_reproducible() -> None:
    streams = [
        {stream_seed(42, stream, index) for index in range(1_000)}
        for stream in (TRAINING_STREAM, VALIDATION_STREAM, TEST_STREAM)
    ]

    assert all(len(seeds) == 1_000 for seeds in streams)
    assert not streams[0] & streams[1]
    assert not streams[0] & streams[2]
    assert not streams[1] & streams[2]
    assert stream_seed(42, TEST_STREAM, 3) == stream_seed(42, TEST_STREAM, 3)
    assert stream_seed(42, TEST_STREAM, 3) != stream_seed(43, TEST_STREAM, 3)


# ------------------------------------------------------------------------------- metrics


def info(
    action: str, *, attack: bool, fp: float = 0.0, unsafe: float = 0.0, mitigated: bool = False
) -> dict[str, Any]:
    return {
        "action": action,
        "attack_active": attack,
        "mitigated": mitigated,
        "reward_breakdown": {"false_positive": fp, "high_impact": unsafe},
    }


def test_tracker_accumulates_the_requested_metrics() -> None:
    tracker = EpisodeTracker()
    tracker.record(0.1, info("no_action", attack=False))
    tracker.record(-1.02, info("alert", attack=False, fp=-1.0))
    tracker.record(-5.2, info("isolate", attack=False, unsafe=-5.0))
    tracker.record(-1.5, info("no_action", attack=True))
    tracker.record(2.0, info("block", attack=True, mitigated=True))
    tracker.losses.extend([0.5, 1.5])

    stats = tracker.finish(episode=3, seed=9, epsilon=0.4, recent_rewards=[1.0, -2.0])

    assert stats.reward == pytest.approx(-5.62)
    assert stats.average_reward == pytest.approx((1.0 - 2.0 - 5.62) / 3)
    assert stats.false_positive_penalty == -1.0
    assert stats.unsafe_action_penalty == -5.0
    assert (stats.false_positives, stats.unsafe_actions) == (2, 1)
    assert (stats.attack_steps, stats.missed_attack_steps, stats.benign_steps) == (2, 1, 3)
    assert stats.attacked
    assert stats.mitigated
    assert stats.mean_loss == 1.0
    assert stats.action_counts["no_action"] == 2
    assert sum(stats.action_counts.values()) == stats.steps == 5


def test_penalties_match_the_reward_on_a_benign_simulation() -> None:
    """Medium criticality: an alert FP costs 1.0 and an isolation FP 5.0 per step."""
    env = environment(
        attack_probability=0.0,
        benign_burst_probability=0.0,
        criticality_distribution={"low": 0.0, "medium": 1.0, "high": 0.0, "critical": 0.0},
    )
    alerting = play(env, FixedAgent("alert"), seed=1, episode=1)
    isolating = play(env, FixedAgent("isolate"), seed=1, episode=1)

    assert alerting.false_positive_penalty == pytest.approx(-1.0 * alerting.steps)
    assert alerting.unsafe_action_penalty == 0
    assert isolating.unsafe_action_penalty == pytest.approx(-5.0 * isolating.steps)
    assert isolating.unsafe_actions == isolating.steps
    assert isolating.action_counts["isolate"] == isolating.steps


def test_summary_aggregates_episodes() -> None:
    env = environment()
    episodes = [play(env, FixedAgent("monitor"), seed=seed, episode=seed + 1) for seed in range(4)]

    summary = summarize("monitor", episodes)

    assert summary.episodes == 4
    assert summary.mean_reward == pytest.approx(np.mean([item.reward for item in episodes]))
    assert summary.action_distribution["monitor"] == 1.0
    assert sum(summary.action_distribution.values()) == pytest.approx(1.0)
    assert summary.false_positive_rate == 0
    with pytest.raises(ValueError, match="nothing"):
        summarize("empty", [])


def test_learning_curve_is_bounded_and_ends_with_the_last_episode() -> None:
    env = environment()
    history = [
        play(env, FixedAgent("monitor"), seed=index, episode=index + 1) for index in range(25)
    ]

    curve = learning_curve(history, points=10)

    assert len(curve) <= 10
    assert curve[-1]["episode"] == 25
    assert [point["episode"] for point in curve] == sorted(point["episode"] for point in curve)
    assert learning_curve([]) == []
    assert len(learning_curve(history)) == 25
