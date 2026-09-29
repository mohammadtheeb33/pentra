"""What is tracked per episode and per evaluation.

Per episode: reward, moving average reward, action distribution, the false-positive
penalty (sum of the reward's ``false_positive`` component) and the unsafe-action
penalty (sum of its ``high_impact`` component: ``block`` or ``isolate`` on benign
activity), plus the counts behind them. The penalties are totals of reward components,
so they are zero or negative.
"""

import math
import statistics
from collections.abc import Mapping, Sequence
from typing import Annotated, Any

from pydantic import BaseModel, ConfigDict, Field

from ml.rl.actions import ACTIONS, DETECTING, HIGH_IMPACT
from packages.response import Decision

Count = Annotated[int, Field(ge=0)]
Finite = Annotated[float, Field(allow_inf_nan=False)]
Penalty = Annotated[float, Field(le=0, allow_inf_nan=False)]


class EpisodeStats(BaseModel):
    """One episode's outcome."""

    model_config = ConfigDict(frozen=True, extra="forbid")
    episode: Annotated[int, Field(ge=1)]
    seed: Annotated[int, Field(ge=0)]
    steps: Annotated[int, Field(ge=1)]
    reward: Finite
    average_reward: Finite = Field(description="Mean reward of the last window of episodes.")
    epsilon: Annotated[float, Field(ge=0, le=1)]
    mean_loss: Finite | None
    action_counts: dict[Decision, Count]
    false_positive_penalty: Penalty
    unsafe_action_penalty: Penalty
    false_positives: Count
    unsafe_actions: Count
    attack_steps: Count
    missed_attack_steps: Count
    benign_steps: Count
    attacked: bool
    mitigated: bool


class EpisodeTracker:
    """Accumulates one episode from the environment's step ``info``."""

    def __init__(self) -> None:
        self.rewards: list[float] = []
        self.losses: list[float] = []
        self.counts = dict.fromkeys(ACTIONS, 0)
        self.false_positive_penalty: list[float] = []
        self.unsafe_action_penalty: list[float] = []
        self.false_positives = self.unsafe_actions = 0
        self.attack_steps = self.missed = self.benign_steps = 0
        self.attacked = self.mitigated = False

    def record(self, reward: float, info: Mapping[str, Any]) -> None:
        """Add one step."""
        action: Decision = info["action"]
        breakdown = info["reward_breakdown"]
        self.rewards.append(reward)
        self.counts[action] += 1
        self.false_positive_penalty.append(breakdown["false_positive"])
        self.unsafe_action_penalty.append(breakdown["high_impact"])
        if info["attack_active"]:
            self.attacked = True
            self.attack_steps += 1
            self.missed += action not in DETECTING
            self.mitigated = self.mitigated or bool(info["mitigated"])
        else:
            self.benign_steps += 1
            self.false_positives += action in DETECTING
            self.unsafe_actions += action in HIGH_IMPACT

    def finish(
        self, *, episode: int, seed: int, epsilon: float, recent_rewards: Sequence[float]
    ) -> EpisodeStats:
        """The episode's stats; ``recent_rewards`` are earlier episodes in the window."""
        reward = math.fsum(self.rewards)
        window = [*recent_rewards, reward]
        return EpisodeStats(
            episode=episode,
            seed=seed,
            steps=len(self.rewards),
            reward=reward,
            average_reward=statistics.fmean(window),
            epsilon=epsilon,
            mean_loss=statistics.fmean(self.losses) if self.losses else None,
            action_counts=self.counts,
            false_positive_penalty=math.fsum(self.false_positive_penalty),
            unsafe_action_penalty=math.fsum(self.unsafe_action_penalty),
            false_positives=self.false_positives,
            unsafe_actions=self.unsafe_actions,
            attack_steps=self.attack_steps,
            missed_attack_steps=self.missed,
            benign_steps=self.benign_steps,
            attacked=self.attacked,
            mitigated=self.mitigated,
        )


class EvaluationSummary(BaseModel):
    """Aggregate of several episodes of one agent."""

    model_config = ConfigDict(frozen=True, extra="forbid")
    agent: str
    episodes: Annotated[int, Field(ge=1)]
    steps: Annotated[int, Field(ge=1)]
    mean_reward: Finite
    std_reward: Annotated[float, Field(ge=0, allow_inf_nan=False)]
    action_distribution: dict[Decision, Annotated[float, Field(ge=0, le=1)]]
    mean_false_positive_penalty: Penalty
    mean_unsafe_action_penalty: Penalty
    false_positives: Count
    unsafe_actions: Count
    false_positive_rate: Annotated[float, Field(ge=0, le=1)] | None
    detection_rate: Annotated[float, Field(ge=0, le=1)] | None
    attack_episodes: Count
    mitigated_episodes: Count


def summarize(agent: str, episodes: Sequence[EpisodeStats]) -> EvaluationSummary:
    """Aggregate ``episodes`` (at least one).

    Raises:
        ValueError: ``episodes`` is empty.
    """
    if not episodes:
        raise ValueError("nothing to summarize")
    rewards = [item.reward for item in episodes]
    steps = sum(item.steps for item in episodes)
    counts = {action: sum(item.action_counts[action] for item in episodes) for action in ACTIONS}
    attack = sum(item.attack_steps for item in episodes)
    missed = sum(item.missed_attack_steps for item in episodes)
    benign = sum(item.benign_steps for item in episodes)
    false_positives = sum(item.false_positives for item in episodes)
    return EvaluationSummary(
        agent=agent,
        episodes=len(episodes),
        steps=steps,
        mean_reward=statistics.fmean(rewards),
        std_reward=statistics.pstdev(rewards),
        action_distribution={action: counts[action] / steps for action in ACTIONS},
        mean_false_positive_penalty=statistics.fmean(
            item.false_positive_penalty for item in episodes
        ),
        mean_unsafe_action_penalty=statistics.fmean(
            item.unsafe_action_penalty for item in episodes
        ),
        false_positives=false_positives,
        unsafe_actions=sum(item.unsafe_actions for item in episodes),
        false_positive_rate=false_positives / benign if benign else None,
        detection_rate=(attack - missed) / attack if attack else None,
        attack_episodes=sum(item.attacked for item in episodes),
        mitigated_episodes=sum(item.mitigated for item in episodes),
    )
