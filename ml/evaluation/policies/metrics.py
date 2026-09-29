"""How every decision is judged against the ground truth, and the per-policy metrics.

A step's decision is classified with the reward configuration the scenario is scored
with (its required-response ladder, impacts and tolerance):

- **benign step**: *correct* when the policy neither alerts nor contains (``no_action``
  or ``monitor``). An alert or containment is a *false-positive action*. A containment
  (``rate_limit``, ``deploy_honeypot``, ``block``, ``isolate``) is also an *unnecessary
  escalation*, and ``block``/``isolate`` is also an *unsafe action*.
- **attack step**: *correct* when the policy acknowledges the attack with an impact
  within ``appropriate_tolerance`` of the response the severity requires. ``no_action``
  and ``monitor`` are *missed attack steps*. An impact above the required one plus the
  tolerance is an *unnecessary escalation*.

A **threat** is a scenario with at least one attack step. It is *missed* when none of
its attack steps was acknowledged. **Response cost** is the reward's ``cost`` component,
negated: ``action_cost x impact x criticality weight`` per decision.
"""

import math
import statistics
from collections.abc import Mapping, Sequence
from typing import Annotated, Any

from pydantic import BaseModel, ConfigDict, Field

from ml.rl import ACTIONS, RewardConfig
from ml.rl.actions import CONTAINMENT, DETECTING, HIGH_IMPACT
from packages.response import Decision

Count = Annotated[int, Field(ge=0)]
Rate = Annotated[float, Field(ge=0, le=1)]
Finite = Annotated[float, Field(allow_inf_nan=False)]


class StepJudgement(BaseModel):
    """The classification of one decision."""

    model_config = ConfigDict(frozen=True, extra="forbid")
    correct: bool
    false_positive: bool
    unnecessary_escalation: bool
    unsafe: bool
    missed: bool
    response_cost: Annotated[float, Field(ge=0, allow_inf_nan=False)]


def judge(action: Decision, info: Mapping[str, Any], reward: RewardConfig) -> StepJudgement:
    """Classify ``action`` given the environment's ``info`` for that step."""
    impact = reward.impacts[action]
    cost = -float(info["reward_breakdown"]["cost"])
    if not info["attack_active"]:
        return StepJudgement(
            correct=action not in DETECTING,
            false_positive=action in DETECTING,
            unnecessary_escalation=action in CONTAINMENT,
            unsafe=action in HIGH_IMPACT,
            missed=False,
            response_cost=max(0.0, cost),
        )
    needed = reward.impacts[reward.required(float(info["severity"]))]
    acknowledged = action in DETECTING
    return StepJudgement(
        correct=acknowledged and abs(impact - needed) <= reward.appropriate_tolerance,
        false_positive=False,
        unnecessary_escalation=impact > needed + reward.appropriate_tolerance,
        unsafe=False,
        missed=not acknowledged,
        response_cost=max(0.0, cost),
    )


class ScenarioOutcome(BaseModel):
    """One policy's result on one scenario."""

    model_config = ConfigDict(frozen=True, extra="forbid")
    scenario_id: str
    seed: Annotated[int, Field(ge=0)]
    steps: Annotated[int, Field(ge=1)]
    reward: Finite
    correct_decisions: Count
    false_positive_actions: Count
    unnecessary_escalations: Count
    unsafe_actions: Count
    attack_steps: Count
    missed_attack_steps: Count
    threat: bool
    threat_missed: bool
    threat_mitigated: bool
    response_cost: Annotated[float, Field(ge=0, allow_inf_nan=False)]
    action_counts: dict[Decision, Count]


class OutcomeTracker:
    """Accumulates one scenario from each step's action, reward and ``info``."""

    def __init__(self, scenario_id: str, seed: int, reward: RewardConfig) -> None:
        self._scenario_id, self._seed, self._reward = scenario_id, seed, reward
        self._rewards: list[float] = []
        self._costs: list[float] = []
        self._counts = dict.fromkeys(ACTIONS, 0)
        self._totals = dict.fromkeys(
            ("correct", "false_positive", "escalation", "unsafe", "attack", "missed"), 0
        )
        self._acknowledged = self._mitigated = False

    def record(self, reward: float, info: Mapping[str, Any]) -> None:
        """Add one step."""
        action: Decision = info["action"]
        verdict = judge(action, info, self._reward)
        self._rewards.append(reward)
        self._costs.append(verdict.response_cost)
        self._counts[action] += 1
        totals = self._totals
        totals["correct"] += verdict.correct
        totals["false_positive"] += verdict.false_positive
        totals["escalation"] += verdict.unnecessary_escalation
        totals["unsafe"] += verdict.unsafe
        totals["missed"] += verdict.missed
        if info["attack_active"]:
            totals["attack"] += 1
            self._acknowledged = self._acknowledged or not verdict.missed
            self._mitigated = self._mitigated or bool(info["mitigated"])

    def finish(self) -> ScenarioOutcome:
        """The scenario's outcome."""
        totals = self._totals
        threat = totals["attack"] > 0
        return ScenarioOutcome(
            scenario_id=self._scenario_id,
            seed=self._seed,
            steps=len(self._rewards),
            reward=math.fsum(self._rewards),
            correct_decisions=totals["correct"],
            false_positive_actions=totals["false_positive"],
            unnecessary_escalations=totals["escalation"],
            unsafe_actions=totals["unsafe"],
            attack_steps=totals["attack"],
            missed_attack_steps=totals["missed"],
            threat=threat,
            threat_missed=threat and not self._acknowledged,
            threat_mitigated=self._mitigated,
            response_cost=math.fsum(self._costs),
            action_counts=self._counts,
        )


class PolicyMetrics(BaseModel):
    """One policy's metrics over a scenario set (rates are ``None`` without a denominator)."""

    model_config = ConfigDict(frozen=True, extra="forbid")
    policy: str
    policy_version: str
    scenarios: Annotated[int, Field(ge=1)]
    steps: Annotated[int, Field(ge=1)]
    benign_steps: Count
    attack_steps: Count
    threats: Count
    correct_decisions: Count
    correct_decision_rate: Rate
    false_positive_actions: Count
    false_positive_rate: Rate | None = Field(description="Per benign step.")
    unnecessary_escalations: Count
    unnecessary_escalation_rate: Rate = Field(description="Per step.")
    unsafe_actions: Count
    unsafe_action_rate: Rate | None = Field(description="Per benign step.")
    missed_threats: Count
    missed_threat_rate: Rate | None = Field(description="Per threat.")
    missed_attack_steps: Count
    missed_attack_step_rate: Rate | None = Field(description="Per attack step.")
    mitigated_threats: Count
    average_response_cost: Annotated[float, Field(ge=0, allow_inf_nan=False)] = Field(
        description="Per decision."
    )
    average_response_cost_per_scenario: Annotated[float, Field(ge=0, allow_inf_nan=False)]
    average_reward: Finite = Field(description="Mean scenario return.")
    reward_std: Annotated[float, Field(ge=0, allow_inf_nan=False)]
    average_step_reward: Finite
    action_distribution: dict[Decision, Rate]


def aggregate(
    policy: str, policy_version: str, outcomes: Sequence[ScenarioOutcome]
) -> PolicyMetrics:
    """Aggregate a policy's scenario outcomes.

    Raises:
        ValueError: ``outcomes`` is empty.
    """
    if not outcomes:
        raise ValueError("nothing to aggregate")
    steps = sum(item.steps for item in outcomes)
    attack = sum(item.attack_steps for item in outcomes)
    benign = steps - attack
    threats = sum(item.threat for item in outcomes)
    false_positives = sum(item.false_positive_actions for item in outcomes)
    unsafe = sum(item.unsafe_actions for item in outcomes)
    missed_threats = sum(item.threat_missed for item in outcomes)
    missed_steps = sum(item.missed_attack_steps for item in outcomes)
    escalations = sum(item.unnecessary_escalations for item in outcomes)
    correct = sum(item.correct_decisions for item in outcomes)
    cost = math.fsum(item.response_cost for item in outcomes)
    rewards = [item.reward for item in outcomes]
    counts = {action: sum(item.action_counts[action] for item in outcomes) for action in ACTIONS}

    def rate(numerator: int, denominator: int) -> float | None:
        return numerator / denominator if denominator else None

    return PolicyMetrics(
        policy=policy,
        policy_version=policy_version,
        scenarios=len(outcomes),
        steps=steps,
        benign_steps=benign,
        attack_steps=attack,
        threats=threats,
        correct_decisions=correct,
        correct_decision_rate=correct / steps,
        false_positive_actions=false_positives,
        false_positive_rate=rate(false_positives, benign),
        unnecessary_escalations=escalations,
        unnecessary_escalation_rate=escalations / steps,
        unsafe_actions=unsafe,
        unsafe_action_rate=rate(unsafe, benign),
        missed_threats=missed_threats,
        missed_threat_rate=rate(missed_threats, threats),
        missed_attack_steps=missed_steps,
        missed_attack_step_rate=rate(missed_steps, attack),
        mitigated_threats=sum(item.threat_mitigated for item in outcomes),
        average_response_cost=cost / steps,
        average_response_cost_per_scenario=cost / len(outcomes),
        average_reward=statistics.fmean(rewards),
        reward_std=statistics.pstdev(rewards),
        average_step_reward=math.fsum(rewards) / steps,
        action_distribution={action: counts[action] / steps for action in ACTIONS},
    )
