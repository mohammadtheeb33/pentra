"""The action vocabulary and the Gymnasium-style spaces."""

from typing import Any

import numpy as np
import pytest

from ml.rl import ACTION_INDEX, ACTIONS, Box, Discrete, action_name
from ml.rl.actions import CONTAINMENT, DETECTING, HIGH_IMPACT, IMPACT_LADDER
from packages.response import DECISIONS, DISRUPTIVE_DECISIONS


def test_actions_are_the_specified_decisions_in_the_specified_order() -> None:
    assert ACTIONS == (
        "no_action",
        "monitor",
        "alert",
        "rate_limit",
        "block",
        "isolate",
        "deploy_honeypot",
    )
    assert set(ACTIONS) == set(DECISIONS)
    assert {ACTION_INDEX[name]: name for name in ACTIONS} == dict(enumerate(ACTIONS))


def test_the_impact_ladder_is_the_baseline_policy_disruption_order() -> None:
    assert IMPACT_LADDER == DECISIONS


def test_action_groups() -> None:
    assert HIGH_IMPACT < CONTAINMENT < DETECTING
    assert {"alert"} | CONTAINMENT == DETECTING
    assert DISRUPTIVE_DECISIONS < CONTAINMENT
    assert {"rate_limit"} == CONTAINMENT - DISRUPTIVE_DECISIONS


@pytest.mark.parametrize("index", range(7))
def test_action_name(index: int) -> None:
    assert action_name(index) == ACTIONS[index]


@pytest.mark.parametrize("index", [-1, 7, 100, True, False, 1.0, "1", None])
def test_action_name_rejects_non_indices(index: Any) -> None:  # noqa: ANN401
    with pytest.raises(ValueError, match="integer index"):
        action_name(index)


def test_discrete_space() -> None:
    space = Discrete(7, seed=3)

    assert space.n == 7
    assert repr(space) == "Discrete(7)"
    assert all(space.contains(value) for value in range(7))
    assert space.contains(np.int64(6))
    assert not any(space.contains(value) for value in (-1, 7, True, False, 1.0, "1", None))
    assert all(space.contains(space.sample()) for _ in range(200))


def test_discrete_sampling_is_reproducible() -> None:
    first, second = Discrete(7, seed=5), Discrete(7)
    second.seed(5)

    assert [first.sample() for _ in range(50)] == [second.sample() for _ in range(50)]
    assert len({first.sample() for _ in range(500)}) == 7


@pytest.mark.parametrize("n", [0, -1, True, 2.0])
def test_discrete_space_needs_a_positive_integer(n: Any) -> None:  # noqa: ANN401
    with pytest.raises(ValueError, match="at least one element"):
        Discrete(n)


def test_box_space() -> None:
    space = Box(0.0, 1.0, (3,), seed=1)

    assert space.shape == (3,)
    assert space.dtype == np.float32
    assert repr(space) == "Box(0.0, 1.0, (3,), float32)"
    assert space.contains(np.array([0.0, 0.5, 1.0], dtype=np.float32))
    samples = [space.sample() for _ in range(100)]
    assert all(space.contains(sample) for sample in samples)


@pytest.mark.parametrize(
    "value",
    [
        np.array([0.0, 0.5, 1.5], dtype=np.float32),
        np.array([-0.1, 0.5, 0.5], dtype=np.float32),
        np.array([0.0, np.nan, 0.5], dtype=np.float32),
        np.array([0.0, 0.5], dtype=np.float32),
        np.array([0.0, 0.5, 0.5], dtype=np.float64),
        [0.0, 0.5, 0.5],
        None,
    ],
)
def test_box_rejects_values_outside_it(value: Any) -> None:  # noqa: ANN401
    assert not Box(0.0, 1.0, (3,)).contains(value)


def test_box_sampling_is_reproducible() -> None:
    first, second = Box(0.0, 1.0, (4,), seed=9), Box(0.0, 1.0, (4,))
    second.seed(9)

    assert np.array_equal(first.sample(), second.sample())


@pytest.mark.parametrize(("low", "high"), [(1.0, 1.0), (1.0, 0.0)])
def test_box_needs_low_below_high(low: float, high: float) -> None:
    with pytest.raises(ValueError, match="below"):
        Box(low, high, (2,))
