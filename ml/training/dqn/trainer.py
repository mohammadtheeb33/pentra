"""DQN training: epsilon-greedy exploration, experience replay, a target network.

One :class:`DQNTrainer` trains one Q network in a :class:`~ml.rl.ResponseEnvironment`:

- **exploration**: epsilon decays linearly from ``epsilon_start`` to ``epsilon_end``
  over ``epsilon_decay_steps`` environment steps;
- **experience replay**: transitions go to a ring buffer; after ``warmup_steps``, every
  ``train_every`` steps one uniformly sampled minibatch trains the online network;
- **targets**: ``r + gamma * (1 - terminated) * Q_target(s', a')``, where ``a'`` is the
  online network's greedy action (Double DQN, default) or the target's own maximum.
  Loss is Huber, gradients are clipped;
- **target synchronization**: the target network copies the online weights every
  ``target_sync_interval`` updates;
- **model selection**: every ``evaluation_interval`` episodes (and after the last one)
  the greedy policy plays ``evaluation_episodes`` validation episodes; the best mean
  reward's weights are shipped. A separate test stream then compares the shipped policy
  with the baseline policy and a random agent;
- **seed control**: network initialization, exploration, replay sampling and every
  episode's scenario derive from ``parameters.seed`` through independent streams, so a
  run is reproducible and training, validation and test episodes never share seeds;
- **checkpoints**: optional, resumable, and bit-for-bit equivalent to an uninterrupted
  run.
"""

import hashlib
import json
import logging
import math
import re
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any, Final

import numpy as np
import torch
from pydantic import BaseModel, ConfigDict, Field, TypeAdapter
from torch import Tensor, nn
from torch.nn import functional

from ml.rl import (
    Agent,
    BaselinePolicyAgent,
    HistoricalScenarioSource,
    Observation,
    RandomAgent,
    ResponseEnvironment,
    SimulatedScenarioSource,
)
from ml.rl.scenarios import ScenarioSource
from ml.training.dqn.checkpoint import TrainingCheckpoint
from ml.training.dqn.metrics import EpisodeStats, EpisodeTracker, EvaluationSummary, summarize
from ml.training.dqn.replay import ReplayBuffer
from packages.dqn.artifacts import runtime_versions
from packages.dqn.contract import ACTION_COUNT, OBSERVATION_SIZE
from packages.dqn.errors import DQNArtifactError, DQNError
from packages.dqn.metadata import MAX_PARAMETERS, DQNMetadata, DQNParameters, DQNTrainingSummary
from packages.dqn.network import QNetwork, greedy_actions, resolve_device
from packages.dqn.observation import ObservationEncoding
from packages.dqn.policy import DQNPolicy
from packages.dqn.weights import copy_state
from packages.response import BaselinePolicyEngine, ResponsePolicy

logger = logging.getLogger("adis.dqn.training")

TRAINING_STREAM: Final = 0
VALIDATION_STREAM: Final = 1
TEST_STREAM: Final = 2
AGENT_STREAM: Final = 3
RANDOM_STREAM: Final = 4
_NAME: Final = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,63}")


class DQNTrainingError(DQNError):
    """Training diverged or was configured inconsistently."""


def stream_seed(seed: int, stream: int, index: int) -> int:
    """An episode seed, independent across ``(seed, stream, index)``."""
    return int(np.random.SeedSequence([seed, stream, index]).generate_state(1)[0])


def epsilon_at(step: int, parameters: DQNParameters) -> float:
    """The exploration rate after ``step`` environment steps (linear decay)."""
    fraction = min(1.0, step / parameters.epsilon_decay_steps)
    return parameters.epsilon_start + fraction * (parameters.epsilon_end - parameters.epsilon_start)


def describe_source(source: ScenarioSource) -> dict[str, Any]:
    """A JSON description of the episode source, fingerprinting historical records.

    Raises:
        DQNTrainingError: The source is not the simulator or a historical replay.
    """
    if isinstance(source, SimulatedScenarioSource):
        return {"kind": "simulated", "simulation": source.config.model_dump(mode="json")}
    if isinstance(source, HistoricalScenarioSource):
        digest = hashlib.sha256()
        for episode in source.episodes.values():
            for step in episode:
                digest.update(step.model_dump_json().encode())
                digest.update(b"\n")
        return {
            "kind": "historical",
            "episodes": len(source.episodes),
            "steps": sum(len(episode) for episode in source.episodes.values()),
            "records_sha256": digest.hexdigest(),
            "mitigation_efficacy": dict(source.mitigation_efficacy),
        }
    raise DQNTrainingError("DQN training accepts only the simulator or a historical replay")


def observation_encoding(env: ResponseEnvironment) -> ObservationEncoding:
    """The preprocessing parameters of ``env``, recorded in the artifact for runtimes."""
    config = env.config
    return ObservationEncoding(
        failed_login_rate_cap=config.failed_login_rate_cap,
        connection_rate_cap=config.connection_rate_cap,
        event_rate_cap=config.event_rate_cap,
        pressure_window=config.pressure_window,
        pressure_capacity=config.pressure_capacity,
        impacts=dict(config.reward.impacts),
    )


def describe_environment(env: ResponseEnvironment) -> dict[str, Any]:
    """The environment configuration and its episode source."""
    return {
        "environment": env.config.model_dump(mode="json"),
        "source": describe_source(env.source),
    }


def _sha256(value: object) -> str:
    encoded = json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False)
    return hashlib.sha256(encoded.encode()).hexdigest()


def bootstrap_targets(
    rewards: Tensor,
    terminals: Tensor,
    following: Tensor,
    *,
    online: QNetwork,
    target: QNetwork,
    gamma: float,
    double: bool,
) -> Tensor:
    """TD targets ``r + gamma * (1 - terminal) * Q_target(s', a')``, without gradients.

    ``a'`` is the online network's greedy action (Double DQN) or the target network's
    own best action. A terminal transition's target is its reward alone.
    """
    with torch.no_grad():
        if double:
            chosen = greedy_actions(online(following))
            future = target(following).gather(1, chosen.unsqueeze(1)).squeeze(1)
        else:
            future = target(following).max(dim=1).values
        targets: Tensor = rewards + gamma * (1 - terminals) * future
    return targets


class NetworkAgent:
    """The greedy policy of a Q network (for validation during training)."""

    name = "dqn"

    def __init__(self, network: QNetwork, device: torch.device) -> None:
        self._network = network
        self._device = device

    def reset(self) -> None:
        """Nothing to forget."""

    def act(self, observation: Observation) -> int:
        """The greedy action."""
        with torch.no_grad():
            values = self._network(torch.from_numpy(observation[np.newaxis, :]).to(self._device))
        return int(greedy_actions(values)[0])


class PolicyAgent:
    """The greedy action of a loaded :class:`DQNPolicy` (as it would recommend)."""

    name = "dqn"

    def __init__(self, policy: DQNPolicy) -> None:
        self._policy = policy

    def reset(self) -> None:
        """Nothing to forget."""

    def act(self, observation: Observation) -> int:
        """The recommended action's index."""
        values = self._policy.q_values(observation[np.newaxis, :])
        return int(greedy_actions(torch.from_numpy(values))[0])


def play(env: ResponseEnvironment, agent: Agent, *, seed: int, episode: int) -> EpisodeStats:
    """One episode of ``agent`` (no learning), seeded ``seed``."""
    observation, _ = env.reset(seed=seed)
    agent.reset()
    tracker = EpisodeTracker()
    done = False
    while not done:
        observation, reward, terminated, truncated, info = env.step(agent.act(observation))
        tracker.record(reward, info)
        done = terminated or truncated
    return tracker.finish(episode=episode, seed=seed, epsilon=0.0, recent_rewards=())


def evaluate_agent(
    env: ResponseEnvironment, agent: Agent, *, seed: int, stream: int, episodes: int
) -> EvaluationSummary:
    """``episodes`` episodes of ``agent`` on one seed stream, summarized."""
    stats = [
        play(env, agent, seed=stream_seed(seed, stream, index), episode=index + 1)
        for index in range(episodes)
    ]
    return summarize(agent.name, stats)


class EvaluationPoint(BaseModel):
    """A validation of the greedy policy during training."""

    model_config = ConfigDict(frozen=True, extra="forbid")
    episode: int = Field(ge=1)
    summary: EvaluationSummary
    selected: bool = Field(description="These weights became the best so far.")


_HISTORY = TypeAdapter(list[EpisodeStats])
_EVALUATIONS = TypeAdapter(list[EvaluationPoint])


@dataclass(frozen=True, slots=True)
class DQNTrainingResult:
    """The shipped policy and everything tracked while producing it."""

    policy: DQNPolicy
    history: tuple[EpisodeStats, ...]
    evaluations: tuple[EvaluationPoint, ...]
    training: EvaluationSummary
    test: dict[str, EvaluationSummary]
    baseline_policy_version: str

    @property
    def summary(self) -> DQNTrainingSummary:
        """The training summary recorded in the artifact."""
        return self.policy.metadata.training


class DQNTrainer:
    """Trains one Q network offline; see the module documentation for the algorithm."""

    def __init__(
        self,
        env: ResponseEnvironment,
        parameters: DQNParameters,
        *,
        model_name: str,
        model_version: str,
        checkpoint: TrainingCheckpoint | None = None,
        checkpoint_every: int = 0,
        baseline_policy: ResponsePolicy | None = None,
    ) -> None:
        if not isinstance(env, ResponseEnvironment):
            raise DQNTrainingError("DQN training requires the offline ResponseEnvironment")
        if not all(
            isinstance(name, str) and _NAME.fullmatch(name) for name in (model_name, model_version)
        ):
            raise DQNTrainingError("model name and version must be registry-safe labels")
        if isinstance(checkpoint_every, bool) or checkpoint_every < 0:
            raise DQNTrainingError("checkpoint_every must be a non-negative integer")
        self._parameters = parameters = DQNParameters.model_validate(parameters.model_dump())
        self._model_name, self._model_version = model_name, model_version
        self._env = env
        self._evaluation_env = ResponseEnvironment(env.source, env.config)
        self._environment_sha256 = _sha256(describe_environment(env))
        self._baseline_policy = baseline_policy or ResponsePolicy()
        self._device = resolve_device(parameters.device)
        self._online = QNetwork(parameters).to(self._device)
        self._target = QNetwork(parameters).to(self._device)
        self._target.load_state_dict(self._online.state_dict())
        self._target.requires_grad_(False)
        self._optimizer = torch.optim.Adam(self._online.parameters(), lr=parameters.learning_rate)
        self._replay = ReplayBuffer(parameters.replay_capacity)
        self._rng = np.random.default_rng(np.random.SeedSequence([parameters.seed, AGENT_STREAM]))
        self._episode = self._steps = self._updates = self._syncs = 0
        self._history: list[EpisodeStats] = []
        self._evaluations: list[EvaluationPoint] = []
        self._best: dict[str, Tensor] | None = None
        self._best_reward = -math.inf
        self._best_episode = 0
        self._trained_at: datetime | None = None
        self._checkpoint = checkpoint
        self._checkpoint_every = checkpoint_every
        self._fingerprint = _sha256(
            {
                "parameters": parameters.model_dump(mode="json"),
                "environment_sha256": self._environment_sha256,
                "model": [model_name, model_version],
            }
        )
        if checkpoint is not None and checkpoint.resume:
            self._restore(checkpoint.load(max_bytes=self._checkpoint_bound()))

    @property
    def environment_sha256(self) -> str:
        """Fingerprint of the environment configuration and episode source."""
        return self._environment_sha256

    @property
    def episodes_completed(self) -> int:
        """Training episodes finished so far (including restored ones)."""
        return self._episode

    @property
    def epsilon(self) -> float:
        """The current exploration rate."""
        return epsilon_at(self._steps, self._parameters)

    def train(self, *, stop_after: int | None = None) -> DQNTrainingResult | None:
        """Train to ``parameters.episodes`` and return the shipped policy.

        ``stop_after`` ends the call after that many completed episodes in total (for
        example to test resumption); it then returns ``None``.

        Raises:
            DQNTrainingError: The loss diverged.
            DQNArtifactError: A checkpoint could not be written.
        """
        episodes = self._parameters.episodes
        while self._episode < episodes:
            if stop_after is not None and self._episode >= stop_after:
                return None
            self._run_episode()
            last = self._episode == episodes
            if last or self._episode % self._parameters.evaluation_interval == 0:
                self._validate()
            if last:
                self._trained_at = datetime.now(UTC)
            due = self._checkpoint_every and self._episode % self._checkpoint_every == 0
            if self._checkpoint is not None and (last or due):
                self._checkpoint.save(self._snapshot())
                logger.info(
                    "DQN checkpoint saved",
                    extra={"action": "dqn_checkpoint_saved", "episode": self._episode},
                )
        return self._result()

    # ------------------------------------------------------------------ one episode

    def _greedy(self, observation: Observation) -> int:
        with torch.no_grad():
            values = self._online(torch.from_numpy(observation[np.newaxis, :]).to(self._device))
        return int(greedy_actions(values)[0])

    def _run_episode(self) -> None:
        parameters = self._parameters
        seed = stream_seed(parameters.seed, TRAINING_STREAM, self._episode)
        observation, _ = self._env.reset(seed=seed)
        tracker = EpisodeTracker()
        done = False
        while not done:
            explore = self._rng.random() < self.epsilon
            action = int(self._rng.integers(ACTION_COUNT)) if explore else self._greedy(observation)
            following, reward, terminated, truncated, info = self._env.step(action)
            self._replay.add(observation, action, reward, following, terminated)
            self._steps += 1
            tracker.record(reward, info)
            if (
                len(self._replay) >= parameters.warmup_steps
                and self._steps % parameters.train_every == 0
            ):
                tracker.losses.append(self._learn())
            observation = following
            done = terminated or truncated
        self._episode += 1
        window = parameters.average_window - 1
        recent = [item.reward for item in self._history[-window:]] if window else []
        self._history.append(
            tracker.finish(
                episode=self._episode, seed=seed, epsilon=self.epsilon, recent_rewards=recent
            )
        )

    def _learn(self) -> float:
        parameters = self._parameters
        batch = self._replay.sample(parameters.batch_size, self._rng)
        device = self._device
        observations = torch.from_numpy(batch.observations).to(device)
        actions = torch.from_numpy(batch.actions).to(device)
        rewards = torch.from_numpy(batch.rewards).to(device)
        following = torch.from_numpy(batch.next_observations).to(device)
        terminals = torch.from_numpy(batch.terminals).to(device)
        chosen = self._online(observations).gather(1, actions.unsqueeze(1)).squeeze(1)
        targets = bootstrap_targets(
            rewards,
            terminals,
            following,
            online=self._online,
            target=self._target,
            gamma=parameters.gamma,
            double=parameters.double_dqn,
        )
        loss = functional.smooth_l1_loss(chosen, targets, beta=parameters.huber_delta)
        self._optimizer.zero_grad(set_to_none=True)
        loss.backward()  # type: ignore[no-untyped-call]
        nn.utils.clip_grad_norm_(self._online.parameters(), parameters.gradient_clip_norm)
        self._optimizer.step()
        self._updates += 1
        if self._updates % parameters.target_sync_interval == 0:
            self._target.load_state_dict(self._online.state_dict())
            self._syncs += 1
        value = float(loss.item())
        if not math.isfinite(value):
            raise DQNTrainingError("the DQN loss diverged")
        return value

    def _validate(self) -> None:
        summary = evaluate_agent(
            self._evaluation_env,
            NetworkAgent(self._online, self._device),
            seed=self._parameters.seed,
            stream=VALIDATION_STREAM,
            episodes=self._parameters.evaluation_episodes,
        )
        selected = summary.mean_reward > self._best_reward
        if selected:
            self._best = copy_state(self._online.state_dict())
            self._best_reward = summary.mean_reward
            self._best_episode = self._episode
        self._evaluations.append(
            EvaluationPoint(episode=self._episode, summary=summary, selected=selected)
        )
        logger.info(
            "DQN validation",
            extra={
                "action": "dqn_validation",
                "episode": self._episode,
                "validation_reward": summary.mean_reward,
                "average_reward": self._history[-1].average_reward,
                "epsilon": self.epsilon,
                "selected": selected,
            },
        )

    # ---------------------------------------------------------------------- result

    def _result(self) -> DQNTrainingResult:
        parameters = self._parameters
        if self._best is None or self._trained_at is None:
            raise DQNTrainingError("training ended without a validated policy")
        network = QNetwork(parameters)
        network.load_state_dict(self._best, strict=True)
        metadata = DQNMetadata(
            model_name=self._model_name,
            model_version=self._model_version,
            trained_at=self._trained_at,
            parameters=parameters,
            training=DQNTrainingSummary(
                scenario_kind=self._env.source.kind,
                environment_sha256=self._environment_sha256,
                reward_version=self._env.config.reward.version,
                episodes=self._episode,
                steps=self._steps,
                updates=self._updates,
                target_syncs=self._syncs,
                best_episode=self._best_episode,
                best_evaluation_reward=self._best_reward,
                final_epsilon=self.epsilon,
            ),
            observation_encoding=observation_encoding(self._env),
            **runtime_versions(),
        )
        policy = DQNPolicy(network, metadata)
        agents: list[Agent] = [
            PolicyAgent(policy),
            BaselinePolicyAgent(BaselinePolicyEngine(self._baseline_policy)),
            RandomAgent(seed=stream_seed(parameters.seed, RANDOM_STREAM, 0)),
        ]
        test = {
            agent.name: evaluate_agent(
                self._evaluation_env,
                agent,
                seed=parameters.seed,
                stream=TEST_STREAM,
                episodes=parameters.test_episodes,
            )
            for agent in agents
        }
        logger.info(
            "DQN training finished",
            extra={
                "action": "dqn_training_finished",
                "episode": self._episode,
                "best_episode": self._best_episode,
                "test_reward": test["dqn"].mean_reward,
                "baseline_test_reward": test["baseline"].mean_reward,
            },
        )
        return DQNTrainingResult(
            policy=policy,
            history=tuple(self._history),
            evaluations=tuple(self._evaluations),
            training=summarize("dqn_training", self._history),
            test=test,
            baseline_policy_version=self._baseline_policy.version,
        )

    # ------------------------------------------------------------------ checkpoints

    def _checkpoint_bound(self) -> int:
        transition = 2 * OBSERVATION_SIZE * 4 + 8 + 4 + 4
        tensors = 5 * 4 * MAX_PARAMETERS
        return (
            self._parameters.replay_capacity * transition
            + tensors
            + self._parameters.episodes * 4_096
            + 16 * 1024 * 1024
        )

    def _snapshot(self) -> dict[str, Any]:
        return {
            "fingerprint": self._fingerprint,
            "counters": [
                self._episode,
                self._steps,
                self._updates,
                self._syncs,
                self._best_episode,
            ],
            "best_reward": self._best_reward,
            "trained_at": None if self._trained_at is None else self._trained_at.isoformat(),
            "online": copy_state(self._online.state_dict()),
            "target": copy_state(self._target.state_dict()),
            "best": {} if self._best is None else dict(self._best),
            "optimizer": self._optimizer.state_dict(),
            "replay": {
                **{
                    name: torch.from_numpy(value.copy())
                    for name, value in self._replay.arrays().items()
                },
                "size": self._replay.size,
                "position": self._replay.position,
            },
            "rng": json.dumps(self._rng.bit_generator.state),
            "history": _HISTORY.dump_json(self._history).decode(),
            "evaluations": _EVALUATIONS.dump_json(self._evaluations).decode(),
        }

    def _restore(self, payload: dict[str, Any]) -> None:
        try:
            if payload["fingerprint"] != self._fingerprint:
                raise ValueError("checkpoint belongs to another run")
            episode, steps, updates, syncs, best_episode = payload["counters"]
            if not 0 <= best_episode <= episode <= self._parameters.episodes or not (
                0 <= syncs <= updates <= steps
            ):
                raise ValueError("inconsistent counters")
            template = self._online.state_dict()
            self._online.load_state_dict(_checked_state(payload["online"], template), strict=True)
            self._target.load_state_dict(_checked_state(payload["target"], template), strict=True)
            best = payload["best"]
            self._best = None if not best else _checked_state(best, template)
            self._optimizer.load_state_dict(payload["optimizer"])
            replay = payload["replay"]
            self._replay.restore(
                {name: replay[name].numpy() for name in self._replay.arrays()},
                size=replay["size"],
                position=replay["position"],
            )
            self._rng.bit_generator.state = json.loads(payload["rng"])
            self._history = _HISTORY.validate_json(payload["history"])
            self._evaluations = _EVALUATIONS.validate_json(payload["evaluations"])
            if len(self._history) != episode:
                raise ValueError("history does not match the counters")
            self._best_reward = float(payload["best_reward"])
            trained_at = payload["trained_at"]
            self._trained_at = None if trained_at is None else datetime.fromisoformat(trained_at)
        except DQNError:
            raise
        except Exception:
            raise DQNArtifactError("the checkpoint does not match this training run") from None
        self._episode, self._steps, self._updates, self._syncs = episode, steps, updates, syncs
        self._best_episode = best_episode
        logger.info(
            "DQN checkpoint restored",
            extra={"action": "dqn_checkpoint_restored", "episode": episode},
        )


def _checked_state(value: object, template: dict[str, Tensor]) -> dict[str, Tensor]:
    if not isinstance(value, dict) or set(value) != set(template):
        raise ValueError("state keys differ from the architecture")
    for name, expected in template.items():
        tensor = value[name]
        if (
            type(tensor) is not Tensor
            or tensor.dtype != torch.float32
            or tensor.shape != expected.shape
            or not torch.isfinite(tensor).all()
        ):
            raise ValueError("invalid checkpoint tensor")
    return {name: value[name] for name in template}


def learning_curve(history: Sequence[EpisodeStats], *, points: int = 200) -> list[dict[str, Any]]:
    """At most ``points`` evenly spaced episodes (always including the last)."""
    if not history:
        return []
    step = max(1, math.ceil(len(history) / points))
    chosen = [*history[step - 1 :: step]]
    if chosen[-1] is not history[-1]:
        chosen.append(history[-1])
    return [
        {
            "episode": item.episode,
            "reward": item.reward,
            "average_reward": item.average_reward,
            "epsilon": item.epsilon,
            "false_positive_penalty": item.false_positive_penalty,
            "unsafe_action_penalty": item.unsafe_action_penalty,
        }
        for item in chosen[-points:]
    ]
