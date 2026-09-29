"""Builders for DQN tests: tiny parameters, policies and offline environments."""

from datetime import UTC, datetime
from typing import Any, Final

import torch
from torch import nn

from ml.rl import EnvironmentConfig, ResponseEnvironment, SimulatedScenarioSource, SimulationConfig
from packages.dqn.artifacts import runtime_versions
from packages.dqn.metadata import DQNMetadata, DQNParameters, DQNTrainingSummary
from packages.dqn.network import QNetwork
from packages.dqn.policy import DQNPolicy

TINY: Final = DQNParameters(
    hidden_dims=(16,),
    batch_size=16,
    replay_capacity=400,
    warmup_steps=32,
    target_sync_interval=25,
    epsilon_decay_steps=200,
    episodes=6,
    evaluation_interval=3,
    evaluation_episodes=2,
    test_episodes=2,
    average_window=3,
    seed=11,
)
"""Seconds-scale training that still exercises every mechanism."""


def summary(parameters: DQNParameters = TINY, **overrides: Any) -> DQNTrainingSummary:  # noqa: ANN401
    """A consistent training summary for hand-built policies."""
    fields: dict[str, Any] = {
        "scenario_kind": "simulated",
        "environment_sha256": "0" * 64,
        "reward_version": "reward-v1:" + "a" * 64,
        "episodes": parameters.episodes,
        "steps": 30 * parameters.episodes,
        "updates": 10,
        "target_syncs": 1,
        "best_episode": parameters.episodes,
        "best_evaluation_reward": 1.0,
        "final_epsilon": 0.5,
    }
    fields.update(overrides)
    return DQNTrainingSummary(**fields)


def metadata(
    parameters: DQNParameters = TINY, *, name: str = "dqn", version: str = "v1"
) -> DQNMetadata:
    """Artifact metadata for a hand-built policy."""
    return DQNMetadata(
        model_name=name,
        model_version=version,
        trained_at=datetime(2026, 9, 27, tzinfo=UTC),
        parameters=parameters,
        training=summary(parameters),
        **runtime_versions(),
    )


def policy(
    parameters: DQNParameters = TINY,
    *,
    name: str = "dqn",
    version: str = "v1",
    network: QNetwork | None = None,
) -> DQNPolicy:
    """An untrained (seeded) policy."""
    return DQNPolicy(
        network or QNetwork(parameters), metadata(parameters, name=name, version=version)
    )


def constant_network(values: list[float], parameters: DQNParameters = TINY) -> QNetwork:
    """A network whose Q-values are ``values`` for every observation."""
    network = QNetwork(parameters)
    with torch.no_grad():
        for parameter in network.parameters():
            parameter.zero_()
        linear(network, -1).bias.copy_(torch.tensor(values))
    return network


def linear(network: QNetwork, index: int) -> nn.Linear:
    """The network's ``index``-th layer, which must be linear."""
    layer = network.layers[index]
    assert isinstance(layer, nn.Linear)
    return layer


def environment(**simulation: Any) -> ResponseEnvironment:  # noqa: ANN401
    """The offline simulated environment, optionally reconfigured."""
    return ResponseEnvironment(
        SimulatedScenarioSource(SimulationConfig(**simulation)), EnvironmentConfig()
    )
