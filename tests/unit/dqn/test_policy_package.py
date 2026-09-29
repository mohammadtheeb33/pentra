"""packages.dqn: contract, parameters, network, recommendation-only policy."""

import math
from datetime import datetime
from typing import Any, Final

import numpy as np
import pytest
import torch
from pydantic import ValidationError

import ml.rl
from packages.dqn.contract import (
    ACTION_COUNT,
    ACTIONS,
    OBSERVATION_FIELDS,
    OBSERVATION_SIZE,
    OBSERVATION_VERSION,
    PREPROCESSING_VERSION,
)
from packages.dqn.errors import DQNInputError
from packages.dqn.metadata import DQNMetadata, DQNParameters, DQNTrainingSummary
from packages.dqn.network import QNetwork, greedy_actions
from packages.dqn.policy import MAX_BATCH, DQNRecommendation
from packages.response import DISRUPTIVE_DECISIONS, Decision
from tests.unit.dqn.support import TINY, constant_network, linear, metadata, policy, summary

# ----------------------------------------------------------------------------- contract


def test_contract_matches_the_environment() -> None:
    assert ACTIONS == ml.rl.ACTIONS
    assert OBSERVATION_FIELDS == ml.rl.OBSERVATION_FIELDS
    assert OBSERVATION_SIZE == ml.rl.OBSERVATION_SIZE == 16
    assert ACTION_COUNT == 7
    assert (OBSERVATION_VERSION, PREPROCESSING_VERSION) == (
        "adis-rl-observation-v1",
        "dqn-identity-v1",
    )


# --------------------------------------------------------------------------- parameters


INVALID_PARAMETERS: Final[dict[str, tuple[dict[str, Any], str]]] = {
    "epsilon rises": ({"epsilon_start": 0.1, "epsilon_end": 0.5}, "epsilon_end"),
    "warmup below batch": ({"batch_size": 64, "warmup_steps": 32}, "batch_size <= warmup"),
    "warmup above capacity": ({"warmup_steps": 2_000, "replay_capacity": 1_000}, "warmup_steps"),
    "gamma of one": ({"gamma": 1.0}, "less than 1"),
    "too large": ({"hidden_dims": (1024, 1024, 1024)}, "parameter budget"),
    "no hidden layer": ({"hidden_dims": ()}, "at least 1"),
    "unknown device": ({"device": "tpu"}, "pattern"),
    "boolean episodes": ({"episodes": True}, "valid integer"),
    "string rate": ({"learning_rate": "0.1"}, "valid number"),
    "unknown field": ({"execute": True}, "Extra inputs"),
}


@pytest.mark.parametrize("case", sorted(INVALID_PARAMETERS))
def test_invalid_parameters_are_refused(case: str) -> None:
    fields, message = INVALID_PARAMETERS[case]

    with pytest.raises(ValidationError, match=message):
        DQNParameters(**fields)


def test_parameters_round_trip_through_json() -> None:
    assert DQNParameters.model_validate_json(TINY.model_dump_json()) == TINY


def test_summary_must_be_consistent() -> None:
    with pytest.raises(ValidationError, match="inconsistent"):
        summary(best_episode=TINY.episodes + 1)
    with pytest.raises(ValidationError, match="inconsistent"):
        summary(updates=1, target_syncs=2)


@pytest.mark.parametrize(
    ("field", "value", "message"),
    [
        ("execution", "execute", "recommendation_only"),
        ("execution", "dry_run", "recommendation_only"),
        ("actions", ("no_action", "monitor"), "contract differs"),
        ("observation_fields", ("anomaly_score",), "contract differs"),
        ("observation_version", "adis-rl-observation-v2", "adis-rl-observation-v1"),
        ("trained_at", datetime(2026, 9, 27), "timezone"),
        ("training", "episodes", "cover the configured episodes"),
    ],
)
def test_metadata_refuses_other_modes_and_contracts(field: str, value: Any, message: str) -> None:  # noqa: ANN401
    fields = metadata().model_dump()
    fields[field] = summary(episodes=TINY.episodes + 1) if value == "episodes" else value

    with pytest.raises(ValidationError, match=message):
        DQNMetadata.model_validate(fields)


# ------------------------------------------------------------------------------ network


def test_network_initialization_is_seeded_and_local() -> None:
    torch.manual_seed(0)
    expected = torch.rand(3)
    torch.manual_seed(0)
    first, second = QNetwork(TINY), QNetwork(TINY)
    after = torch.rand(3)
    other = QNetwork(TINY.model_copy(update={"seed": 12}))

    assert torch.equal(expected, after)  # the global generator was not consumed
    assert all(
        torch.equal(a, b)
        for a, b in zip(first.state_dict().values(), second.state_dict().values(), strict=True)
    )
    assert not torch.equal(linear(first, 0).weight, linear(other, 0).weight)


def test_network_shapes() -> None:
    network = QNetwork(DQNParameters(hidden_dims=(8, 4)))

    assert network(torch.zeros(5, OBSERVATION_SIZE)).shape == (5, ACTION_COUNT)
    with pytest.raises(DQNInputError):
        network(torch.zeros(5, OBSERVATION_SIZE - 1))
    with pytest.raises(DQNInputError):
        network(torch.zeros(OBSERVATION_SIZE))


def test_greedy_actions_pick_the_maximum() -> None:
    values = torch.tensor([[0.0, 1.0, 0.5, 0.2, 0.1, 0.0, 0.3], [5.0, 0, 0, 0, 0, 9.0, 0]])

    assert greedy_actions(values).tolist() == [1, 5]


@pytest.mark.parametrize(
    ("tied", "expected"),
    [
        (ACTIONS, "no_action"),
        (("block", "rate_limit"), "rate_limit"),
        (("isolate", "deploy_honeypot"), "deploy_honeypot"),
        (("isolate", "block"), "block"),
        (("alert", "monitor", "isolate"), "monitor"),
    ],
)
def test_exact_ties_go_to_the_least_disruptive_action(
    tied: tuple[Decision, ...], expected: Decision
) -> None:
    values = torch.tensor([[1.0 if action in tied else 0.0 for action in ACTIONS]])

    assert ACTIONS[int(greedy_actions(values)[0])] == expected


def test_greedy_actions_need_one_value_per_action() -> None:
    with pytest.raises(DQNInputError):
        greedy_actions(torch.zeros(2, ACTION_COUNT + 1))


# ------------------------------------------------------------------------------- policy


def test_recommendation_is_advice_only() -> None:
    values = [0.1, 0.2, 0.3, 0.4, 0.9, 0.5, 0.0]
    advice = policy(network=constant_network(values)).recommend(np.full(16, 0.5))

    assert advice.decision == "block"
    assert advice.action_index == ACTIONS.index("block")
    assert advice.execution == "recommendation_only"
    assert advice.disruptive is True
    assert advice.q_values == pytest.approx(dict(zip(ACTIONS, values, strict=True)))
    assert advice.margin == pytest.approx(0.4)
    assert advice.algorithm == "dqn-v1"
    assert advice.observation_version == OBSERVATION_VERSION


@pytest.mark.parametrize("action", ACTIONS)
def test_disruptive_flag_follows_the_decision(action: Decision) -> None:
    values = [1.0 if name == action else 0.0 for name in ACTIONS]
    advice = policy(network=constant_network(values)).recommend(np.zeros(16))

    assert advice.decision == action
    assert advice.disruptive == (action in DISRUPTIVE_DECISIONS)


def test_policy_version_identifies_model_and_weights() -> None:
    first, retrained = policy(), policy(TINY.model_copy(update={"seed": 3}))

    assert first.policy_version == f"dqn-v1:dqn:v1:{first.weights_sha256}"
    assert first.policy_version != retrained.policy_version
    assert policy().policy_version == first.policy_version


def test_policy_does_not_share_the_callers_network() -> None:
    network = QNetwork(TINY)
    loaded = policy(network=network)
    before = loaded.q_values(np.zeros((1, 16)))
    with torch.no_grad():
        linear(network, 0).weight.add_(1.0)

    assert np.array_equal(loaded.q_values(np.zeros((1, 16))), before)


@pytest.mark.parametrize(
    "observations",
    [
        np.zeros((1, 15)),
        np.zeros((0, 16)),
        np.full((1, 16), 1.5),
        np.full((1, 16), -0.1),
        np.array([[math.nan] * 16]),
        np.zeros((MAX_BATCH + 1, 16)),
        [["a"] * 16],
    ],
)
def test_q_values_refuse_inputs_outside_the_contract(observations: Any) -> None:  # noqa: ANN401
    with pytest.raises(DQNInputError):
        policy().q_values(observations)


def test_recommend_needs_exactly_one_observation() -> None:
    with pytest.raises(DQNInputError, match="16 components"):
        policy().recommend(np.zeros((2, 16)))


def test_recommendation_contract_is_enforced() -> None:
    advice = policy().recommend(np.zeros(16))
    fields = advice.model_dump()

    for change in (
        {"execution": "execute"},
        {"disruptive": not advice.disruptive},
        {"action_index": (advice.action_index + 1) % ACTION_COUNT},
        {"q_values": {"no_action": 1.0}},
        {"margin": -0.1},
    ):
        with pytest.raises(ValidationError):
            DQNRecommendation.model_validate({**fields, **change})


def test_training_summary_rejects_unknown_scenarios() -> None:
    with pytest.raises(ValidationError):
        DQNTrainingSummary.model_validate({**summary().model_dump(), "scenario_kind": "live"})
