"""Reference agents and offline evaluation of any agent in a :class:`ResponseEnvironment`.

The reference agents give a learned policy something to beat:

- :class:`RandomAgent`: uniform over the actions;
- :class:`FixedAgent`: always the same action (for example ``no_action`` or ``isolate``);
- :class:`BaselinePolicyAgent`: the deterministic baseline policy
  (``packages.response``), reading the same observation a learned agent sees.

:func:`evaluate` plays seeded episodes and reports returns and decision-quality counts
from the environment's ground truth. The episode seeds are ``seed, seed + 1, ...``, so
agents evaluated with the same seed face the same scenario draws. On simulated data
these numbers describe the simulator, not real-world detection or response quality.
"""

import math
import statistics
from collections import deque
from typing import Annotated, Protocol

import numpy as np
from pydantic import BaseModel, ConfigDict, Field, StrictInt

from ml.rl.actions import ACTION_INDEX, ACTIONS, DETECTING, HIGH_IMPACT
from ml.rl.environment import Observation, ResponseEnvironment
from ml.rl.scenarios import ScenarioKind
from packages.response import CRITICALITY_LEVELS, Decision, PolicyInput, ResponsePolicyEngine


class Agent(Protocol):
    """Anything that maps an observation to an action index."""

    @property
    def name(self) -> str:
        """A short label for reports."""
        ...

    def reset(self) -> None:
        """Forget per-episode state."""
        ...

    def act(self, observation: Observation) -> int:
        """The action index for ``observation``."""
        ...


class RandomAgent:
    """Uniformly random actions from its own seeded generator."""

    def __init__(self, *, seed: int | None = None) -> None:
        self._rng = np.random.default_rng(seed)

    @property
    def name(self) -> str:
        """``random``."""
        return "random"

    def reset(self) -> None:
        """Nothing to forget."""

    def act(self, observation: Observation) -> int:
        """A random action."""
        return int(self._rng.integers(len(ACTIONS)))


class FixedAgent:
    """Always the same action."""

    def __init__(self, action: Decision) -> None:
        self._action = ACTION_INDEX[action]
        self._label = f"always_{action}"

    @property
    def name(self) -> str:
        """``always_<action>``."""
        return self._label

    def reset(self) -> None:
        """Nothing to forget."""

    def act(self, observation: Observation) -> int:
        """The fixed action."""
        return self._action


class BaselinePolicyAgent:
    """The baseline response policy, driven by the environment's observation.

    The policy's ``recent_alert_count`` is the number of this agent's own
    recommendations of ``alert`` or stronger within the last ``alert_window`` steps.
    """

    def __init__(self, engine: ResponsePolicyEngine, *, alert_window: int = 10) -> None:
        if isinstance(alert_window, bool) or alert_window < 1:
            raise ValueError("alert_window must be a positive integer")
        self._engine = engine
        self._recent: deque[bool] = deque(maxlen=alert_window)

    @property
    def name(self) -> str:
        """``baseline``."""
        return "baseline"

    def reset(self) -> None:
        """Forget the recent recommendations."""
        self._recent.clear()

    def act(self, observation: Observation) -> int:
        """The baseline recommendation for ``observation``."""
        level = round(float(observation[3]) * (len(CRITICALITY_LEVELS) - 1))
        inputs = PolicyInput(
            anomaly_score=float(observation[0]),
            confidence=float(observation[1]),
            known_threat=bool(observation[2] >= 0.5),
            asset_criticality=CRITICALITY_LEVELS[level],
            recent_alert_count=sum(self._recent),
        )
        decision = self._engine.recommend(inputs).decision
        self._recent.append(decision in DETECTING)
        return ACTION_INDEX[decision]


Count = Annotated[StrictInt, Field(ge=0)]


class EvaluationReport(BaseModel):
    """Returns and ground-truth decision counts of one agent over seeded episodes."""

    model_config = ConfigDict(frozen=True, extra="forbid")
    agent: str
    source: ScenarioKind
    reward_version: str
    seed: int
    episodes: Annotated[StrictInt, Field(ge=1)]
    steps: Count
    mean_return: float
    std_return: float
    attack_steps: Count
    detected_attack_steps: Count
    missed_attack_steps: Count
    benign_steps: Count
    false_positive_steps: Count
    high_impact_false_positives: Count
    attack_episodes: Count
    mitigated_episodes: Count
    action_counts: dict[Decision, Count]

    @property
    def detection_rate(self) -> float | None:
        """Share of attack steps answered with an alert or containment."""
        return self.detected_attack_steps / self.attack_steps if self.attack_steps else None

    @property
    def false_positive_rate(self) -> float | None:
        """Share of benign steps answered with an alert or containment."""
        return self.false_positive_steps / self.benign_steps if self.benign_steps else None


def evaluate(
    env: ResponseEnvironment, agent: Agent, *, episodes: int, seed: int
) -> EvaluationReport:
    """Play ``episodes`` episodes seeded ``seed, seed + 1, ...`` and summarize them.

    Raises:
        ValueError: ``episodes`` is not a positive integer.
    """
    if isinstance(episodes, bool) or episodes < 1:
        raise ValueError("episodes must be a positive integer")
    returns: list[float] = []
    counts = dict.fromkeys(ACTIONS, 0)
    tally = dict.fromkeys(
        ("steps", "attack", "detected", "missed", "benign", "false_positive", "high_impact"), 0
    )
    attack_episodes = mitigated_episodes = 0
    for index in range(episodes):
        observation, _ = env.reset(seed=seed + index)
        agent.reset()
        rewards: list[float] = []
        attacked = mitigated = False
        done = False
        while not done:
            observation, reward, terminated, truncated, info = env.step(agent.act(observation))
            rewards.append(reward)
            action: Decision = info["action"]
            counts[action] += 1
            tally["steps"] += 1
            if info["attack_active"]:
                attacked = True
                tally["attack"] += 1
                tally["detected" if action in DETECTING else "missed"] += 1
                mitigated = mitigated or bool(info["mitigated"])
            else:
                tally["benign"] += 1
                if action in DETECTING:
                    tally["false_positive"] += 1
                    tally["high_impact"] += action in HIGH_IMPACT
            done = terminated or truncated
        returns.append(math.fsum(rewards))
        attack_episodes += attacked
        mitigated_episodes += mitigated
    return EvaluationReport(
        agent=agent.name,
        source=env.source.kind,
        reward_version=env.config.reward.version,
        seed=seed,
        episodes=episodes,
        steps=tally["steps"],
        mean_return=statistics.fmean(returns),
        std_return=statistics.pstdev(returns),
        attack_steps=tally["attack"],
        detected_attack_steps=tally["detected"],
        missed_attack_steps=tally["missed"],
        benign_steps=tally["benign"],
        false_positive_steps=tally["false_positive"],
        high_impact_false_positives=tally["high_impact"],
        attack_episodes=attack_episodes,
        mitigated_episodes=mitigated_episodes,
        action_counts=counts,
    )
