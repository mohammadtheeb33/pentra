"""The Gym-like response environment: offline, simulated or historical data only.

:class:`ResponseEnvironment` follows the Gymnasium 1.x ``Env`` API without depending on
it: ``reset(seed=, options=) -> (observation, info)`` and
``step(action) -> (observation, reward, terminated, truncated, info)``, with an
``action_space`` and an ``observation_space``.

An action is only a label. The environment scores it against the ground truth of a
simulated or replayed step and lets the scenario model its consequence; nothing is ever
executed. The constructor refuses any source that is not ``simulated`` or
``historical``, and the package imports nothing that could reach Kafka, a database or
the network.

``info`` carries the ground truth of the step just taken and the reward breakdown, for
evaluation and debugging. It must never be fed to an agent.
"""

import math
from collections import deque
from collections.abc import Mapping
from typing import Annotated, Any, Final

import numpy as np
import numpy.typing as npt
from pydantic import BaseModel, ConfigDict, Field, StrictInt

from ml.rl.actions import ACTION_INDEX, ACTIONS, CONTAINMENT, DETECTING, action_name
from ml.rl.rewards import RewardConfig, score_response
from ml.rl.scenarios import SCENARIO_KINDS, EpisodeWorld, ScenarioSource, Situation
from ml.rl.spaces import Box, Discrete
from packages.response import CRITICALITY_LEVELS, Decision

Observation = npt.NDArray[np.float32]

OBSERVATION_FIELDS: Final[tuple[str, ...]] = (
    "anomaly_score",
    "confidence",
    "known_threat",
    "asset_criticality",
    "failed_login_rate",
    "connection_rate",
    "event_rate",
    "response_success_rate",
    "resource_pressure",
    *(f"previous_response.{name}" for name in ACTIONS),
)
"""Meaning of each observation component, in order (part of the environment contract)."""

OBSERVATION_SIZE: Final = len(OBSERVATION_FIELDS)

Cap = Annotated[float, Field(strict=True, gt=0, le=1e9, allow_inf_nan=False)]


class EnvironmentConfig(BaseModel):
    """Episode limits, observation scaling and the reward."""

    model_config = ConfigDict(frozen=True, extra="forbid")
    max_episode_steps: Annotated[StrictInt, Field(ge=1, le=1_000_000)] = 1_000
    failed_login_rate_cap: Cap = Field(1_000.0, description="Failed logins/min encoded as 1.0.")
    connection_rate_cap: Cap = Field(10_000.0, description="Connections/min encoded as 1.0.")
    event_rate_cap: Cap = Field(10_000.0, description="Events/min encoded as 1.0.")
    pressure_window: Annotated[StrictInt, Field(ge=1, le=10_000)] = 5
    pressure_capacity: Cap = Field(
        2.0, description="Summed action impact over the window that saturates the defender."
    )
    reward: RewardConfig = Field(default_factory=RewardConfig)


class UnsafeScenarioSourceError(ValueError):
    """The scenario source is neither simulated nor historical."""


def _log_scaled(rate: float, cap: float) -> float:
    return min(1.0, math.log1p(rate) / math.log1p(cap))


def encode_observation(
    situation: Situation,
    *,
    response_success_rate: float,
    resource_pressure: float,
    previous_response: Decision | None,
    config: EnvironmentConfig,
) -> Observation:
    """The agent's view of ``situation``: observable fields only, each within ``[0, 1]``.

    Rates are ``log(1 + rate) / log(1 + cap)``, clipped at 1. Criticality is its rank
    over 3. ``previous_response`` is one-hot, all zeros before the first action.
    """
    vector = np.zeros(OBSERVATION_SIZE, dtype=np.float32)
    vector[0] = situation.anomaly_score
    vector[1] = situation.confidence
    vector[2] = 1.0 if situation.known_threat else 0.0
    vector[3] = CRITICALITY_LEVELS.index(situation.asset_criticality) / (
        len(CRITICALITY_LEVELS) - 1
    )
    vector[4] = _log_scaled(situation.failed_login_rate, config.failed_login_rate_cap)
    vector[5] = _log_scaled(situation.connection_rate, config.connection_rate_cap)
    vector[6] = _log_scaled(situation.event_rate, config.event_rate_cap)
    vector[7] = response_success_rate
    vector[8] = resource_pressure
    if previous_response is not None:
        vector[9 + ACTION_INDEX[previous_response]] = 1.0
    return vector


class ResponseEnvironment:
    """A Gym-like environment for learning response recommendations offline.

    One episode is one host's activity from a :class:`ScenarioSource`. The state
    (see :data:`OBSERVATION_FIELDS`) combines the step's telemetry with the agent's own
    history: the Laplace-smoothed success rate of its containment actions, the resource
    pressure of its recent actions and its previous action.

    No state of this environment is terminal: a host keeps running after the simulated
    horizon, after a recording ends, and after a replayed attack is counterfactually
    stopped. Every episode end is therefore reported as ``truncated``, with the cause in
    ``info["truncation"]`` (``horizon``, ``recording_end``, ``counterfactual_mitigation``
    or ``max_episode_steps``), and ``terminated`` is always ``False``. This follows the
    Gymnasium contract. Because the observation has no time index, a learner must keep
    bootstrapping through these ends: treating a time limit as terminal would give the
    same state conflicting targets (audit ADIS-P3-004).
    """

    metadata: Final[dict[str, Any]] = {"render_modes": []}
    render_mode: Final[None] = None

    def __init__(self, source: ScenarioSource, config: EnvironmentConfig | None = None) -> None:
        kind = getattr(source, "kind", None)
        if not isinstance(kind, str) or kind not in SCENARIO_KINDS:
            raise UnsafeScenarioSourceError(
                "the environment only accepts simulated or historical scenario sources"
            )
        self.source = source
        self.config = config if config is not None else EnvironmentConfig()
        self.action_space = Discrete(len(ACTIONS))
        self.observation_space = Box(0.0, 1.0, (OBSERVATION_SIZE,), np.float32)
        self._np_random: np.random.Generator | None = None
        self._world: EpisodeWorld | None = None
        self._done = True
        self._steps = 0
        self._previous: Decision | None = None
        self._containments = 0
        self._mitigations = 0
        self._recent_impacts: deque[float] = deque(maxlen=self.config.pressure_window)
        self._detected = False

    @property
    def np_random(self) -> np.random.Generator:
        """The environment's generator, seeded from entropy on first use if never seeded."""
        if self._np_random is None:
            self._np_random = np.random.default_rng()
        return self._np_random

    def _success_rate(self) -> float:
        return (self._mitigations + 1) / (self._containments + 2)

    def _pressure(self, situation: Situation) -> float:
        load = math.fsum(self._recent_impacts) / self.config.pressure_capacity
        return min(1.0, situation.base_pressure + load)

    def _observe(self, situation: Situation) -> Observation:
        return encode_observation(
            situation,
            response_success_rate=self._success_rate(),
            resource_pressure=self._pressure(situation),
            previous_response=self._previous,
            config=self.config,
        )

    def reset(
        self, *, seed: int | None = None, options: Mapping[str, object] | None = None
    ) -> tuple[Observation, dict[str, Any]]:
        """Start a new episode.

        Args:
            seed: Reseeds the environment (Gymnasium semantics); ``None`` continues the
                current generator.
            options: Not supported; must be ``None`` or empty.

        Raises:
            ValueError: ``options`` is not empty.
        """
        if options:
            raise ValueError("reset options are not supported")
        if seed is not None:
            self._np_random = np.random.default_rng(seed)
        self._world = self.source.episode(self.np_random)
        self._done = False
        self._steps = 0
        self._previous = None
        self._containments = 0
        self._mitigations = 0
        self._recent_impacts.clear()
        self._detected = False
        return self._observe(self._world.situation()), {
            "source": self.source.kind,
            "reward_version": self.config.reward.version,
        }

    def step(self, action: int) -> tuple[Observation, float, bool, bool, dict[str, Any]]:
        """Take ``action`` (an index into :data:`~ml.rl.actions.ACTIONS`) for one step.

        Raises:
            RuntimeError: The episode has not been reset or is over.
            ValueError: ``action`` is not an element of the action space.
        """
        if self._world is None or self._done:
            raise RuntimeError("call reset() before step() and after an episode ends")
        if not self.action_space.contains(action):
            raise ValueError(f"action must be an integer in [0, {len(ACTIONS)})")
        name = action_name(int(action))
        world = self._world
        situation = world.situation()
        mitigated = world.respond(name)
        breakdown = score_response(
            name,
            attack_active=situation.attack_active,
            severity=situation.severity,
            asset_criticality=situation.asset_criticality,
            mitigated=mitigated,
            previously_detected=self._detected and situation.attack_active,
            config=self.config.reward,
        )
        if name in CONTAINMENT:
            self._containments += 1
            self._mitigations += int(mitigated)
        self._detected = (
            situation.attack_active and not mitigated and (self._detected or name in DETECTING)
        )
        self._recent_impacts.append(self.config.reward.impacts[name])
        self._previous = name
        self._steps += 1
        more = world.advance()
        truncation: str | None = None
        if not more:
            if self.source.kind == "historical":
                truncation = "counterfactual_mitigation" if mitigated else "recording_end"
            else:
                truncation = "horizon"
        elif self._steps >= self.config.max_episode_steps:
            truncation = "max_episode_steps"
        truncated = truncation is not None
        self._done = truncated
        following = world.situation() if more else situation
        info: dict[str, Any] = {
            "step": self._steps,
            "action": name,
            "reward_breakdown": breakdown.model_dump(),
            "reward_version": self.config.reward.version,
            "source": self.source.kind,
            "attack_active": situation.attack_active,
            "attack_type": situation.attack_type,
            "severity": situation.severity,
            "asset_criticality": situation.asset_criticality,
            "mitigated": mitigated,
            "mitigation_counterfactual": mitigated and self.source.kind == "historical",
        }
        if truncation is not None:
            info["truncation"] = truncation
        return self._observe(following), breakdown.total, False, truncated, info

    def close(self) -> None:
        """Release nothing: the environment holds no external resources."""
        self._world = None
        self._done = True
