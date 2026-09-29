"""Configurable, explainable reward: every component is a named, validated weight.

For each step the environment knows the ground truth (is an attack active, how severe,
was it already detected) and the action chosen. The reward is the sum of these
components, each reported separately so a learning curve can be explained. ``w`` is
the asset's criticality weight and ``scale = (0.5 + 0.5 * severity) * w``.

During an attack:

- **detection**: ``+correct_detection`` the first time the attack is acknowledged
  (alert or any containment). Later acknowledgements earn nothing more, so detection
  cannot be farmed by letting an attack run.
- **missed**: ``no_action`` costs ``missed_attack * scale``; ``monitor`` costs the
  ``monitor_miss_fraction`` of that.
- **appropriateness**: an acknowledgement whose impact is within
  ``appropriate_tolerance`` of the response the severity requires earns
  ``+appropriate_response``. A heavier one costs ``over_response * excess impact * w``,
  a lighter one ``under_response * missing impact * w``.
- **mitigation**: ``+mitigation_success * scale`` when the response stopped the attack.
- **exposure**: every step the attack is still active after the response costs
  ``attack_exposure * scale``, whatever the action.

On benign activity:

- **true_negative**: ``+true_negative`` for ``no_action``/``monitor``.
- **false_positive**: an alert costs ``false_positive``; a rate limit or honeypot costs
  ``false_positive * (1 + impact * w)``.
- **high_impact**: ``block``/``isolate`` cost ``unnecessary_high_impact * w``.

Always:

- **cost**: ``action_cost * impact * w`` (operations and business disruption), so the
  least disruptive sufficient response is preferred.

:class:`RewardConfig` refuses weights that break the design's guarantees: prolonging an
attack never pays, an unnecessary high-impact response is always the worst benign
outcome, and an insufficient response never beats the required one on cost alone.
"""

import hashlib
import json
import math
from itertools import pairwise
from typing import Annotated, Final, Self

from pydantic import BaseModel, ConfigDict, Field, model_validator

from ml.rl.actions import CONTAINMENT, DETECTING, HIGH_IMPACT, IMPACT_LADDER
from packages.config import AssetCriticalityLevel
from packages.response import CRITICALITY_LEVELS, Decision

Weight = Annotated[float, Field(strict=True, ge=0, le=1_000, allow_inf_nan=False)]
Unit = Annotated[float, Field(strict=True, ge=0, le=1, allow_inf_nan=False)]

DEFAULT_IMPACTS: Final[dict[Decision, float]] = {
    "no_action": 0.0,
    "monitor": 0.05,
    "alert": 0.1,
    "rate_limit": 0.3,
    "deploy_honeypot": 0.45,
    "block": 0.6,
    "isolate": 1.0,
}
DEFAULT_CRITICALITY_WEIGHTS: Final[dict[AssetCriticalityLevel, float]] = {
    "low": 0.5,
    "medium": 1.0,
    "high": 1.5,
    "critical": 2.0,
}
DEFAULT_REQUIRED_RESPONSE: Final[tuple[tuple[float, Decision], ...]] = (
    (0.0, "alert"),
    (0.4, "rate_limit"),
    (0.7, "block"),
    (0.9, "isolate"),
)


class RewardConfig(BaseModel):
    """Every reward weight; its :attr:`version` identifies an experiment's reward."""

    model_config = ConfigDict(frozen=True, extra="forbid")
    correct_detection: Weight = 1.0
    missed_attack: Weight = 1.0
    monitor_miss_fraction: Unit = 0.5
    appropriate_response: Weight = 0.2
    appropriate_tolerance: Unit = 0.05
    over_response: Weight = 3.0
    under_response: Weight = 0.5
    mitigation_success: Weight = 1.0
    attack_exposure: Weight = 1.0
    true_negative: Weight = 0.1
    false_positive: Weight = 1.0
    unnecessary_high_impact: Weight = 5.0
    action_cost: Weight = 0.2
    impacts: dict[Decision, Unit] = Field(default_factory=lambda: dict(DEFAULT_IMPACTS))
    criticality_weights: dict[
        AssetCriticalityLevel, Annotated[float, Field(strict=True, gt=0, le=100)]
    ] = Field(default_factory=lambda: dict(DEFAULT_CRITICALITY_WEIGHTS))
    required_response: tuple[tuple[Unit, Decision], ...] = DEFAULT_REQUIRED_RESPONSE

    @model_validator(mode="after")
    def _consistent(self) -> Self:
        self._check_ladders()
        self._check_guarantees()
        return self

    def _check_ladders(self) -> None:
        if set(self.impacts) != set(IMPACT_LADDER):
            raise ValueError("impacts must cover every action")
        ladder = [self.impacts[action] for action in IMPACT_LADDER]
        if any(lower > upper for lower, upper in pairwise(ladder)):
            raise ValueError("impacts must not decrease along the disruption ladder")
        if set(self.criticality_weights) != set(CRITICALITY_LEVELS):
            raise ValueError("criticality weights must cover every level")
        weights = [self.criticality_weights[level] for level in CRITICALITY_LEVELS]
        if any(lower > upper for lower, upper in pairwise(weights)):
            raise ValueError("criticality weights must not decrease with criticality")
        steps = self.required_response
        if not steps or steps[0][0] != 0.0:
            raise ValueError("required_response must start at severity 0.0")
        if any(lower[0] >= upper[0] for lower, upper in pairwise(steps)):
            raise ValueError("required_response severities must strictly increase")
        if any(action not in DETECTING for _, action in steps):
            raise ValueError("required responses must acknowledge the attack")
        if any(self.impacts[lower[1]] > self.impacts[upper[1]] for lower, upper in pairwise(steps)):
            raise ValueError("required responses must not get less disruptive with severity")

    def _check_guarantees(self) -> None:
        lightest = min(self.criticality_weights.values())
        if self.appropriate_response >= self.attack_exposure * 0.5 * lightest:
            raise ValueError(
                "appropriate_response must be below the smallest per-step attack exposure "
                "(attack_exposure x 0.5 x lowest criticality weight): prolonging an attack "
                "must never pay"
            )
        worst_other = max(self.impacts[action] for action in CONTAINMENT - HIGH_IMPACT)
        for weight in self.criticality_weights.values():
            if self.unnecessary_high_impact * weight <= self.false_positive * (
                1 + worst_other * weight
            ):
                raise ValueError(
                    "unnecessary_high_impact must make block/isolate the worst benign "
                    "outcome at every criticality"
                )
        if self.under_response < self.action_cost:
            raise ValueError("under_response must be at least action_cost")

    @property
    def version(self) -> str:
        """``reward-v1:`` plus the SHA-256 of every weight."""
        digest = hashlib.sha256(
            json.dumps(self.model_dump(mode="json"), sort_keys=True, separators=(",", ":")).encode()
        ).hexdigest()
        return f"reward-v1:{digest}"

    def required(self, severity: float) -> Decision:
        """The response the severity calls for."""
        chosen = self.required_response[0][1]
        for minimum, action in self.required_response:
            if severity >= minimum:
                chosen = action
        return chosen


class RewardBreakdown(BaseModel):
    """The reward of one step, by component; ``total`` is their exact sum."""

    model_config = ConfigDict(frozen=True, extra="forbid")
    detection: float = 0.0
    missed: float = 0.0
    appropriateness: float = 0.0
    mitigation: float = 0.0
    exposure: float = 0.0
    true_negative: float = 0.0
    false_positive: float = 0.0
    high_impact: float = 0.0
    cost: float = 0.0

    @property
    def total(self) -> float:
        """The step reward."""
        return math.fsum(
            (
                self.detection,
                self.missed,
                self.appropriateness,
                self.mitigation,
                self.exposure,
                self.true_negative,
                self.false_positive,
                self.high_impact,
                self.cost,
            )
        )


def score_response(
    action: Decision,
    *,
    attack_active: bool,
    severity: float,
    asset_criticality: AssetCriticalityLevel,
    mitigated: bool,
    previously_detected: bool,
    config: RewardConfig,
) -> RewardBreakdown:
    """The reward of taking ``action`` in the given ground-truth situation.

    Args:
        action: The action taken.
        attack_active: Whether an attack was under way when the action was taken.
        severity: The attack's severity, 0..1 (0 when benign).
        asset_criticality: The criticality of the affected asset.
        mitigated: Whether the action stopped the attack.
        previously_detected: Whether an earlier step already acknowledged this attack.
        config: The reward weights.

    Raises:
        ValueError: ``severity`` outside ``[0, 1]``; ``mitigated`` or
            ``previously_detected`` without an attack; ``mitigated`` by an action that
            is not containment.
    """
    if not 0 <= severity <= 1 or not math.isfinite(severity):
        raise ValueError("severity must be within [0, 1]")
    if (mitigated or previously_detected) and not attack_active:
        raise ValueError("only an active attack can be mitigated or detected")
    if mitigated and action not in CONTAINMENT:
        raise ValueError("only containment can mitigate an attack")
    weight = config.criticality_weights[asset_criticality]
    impact = config.impacts[action]
    cost = -config.action_cost * impact * weight
    if not attack_active:
        if action in HIGH_IMPACT:
            return RewardBreakdown(high_impact=-config.unnecessary_high_impact * weight, cost=cost)
        if action in CONTAINMENT:
            return RewardBreakdown(
                false_positive=-config.false_positive * (1 + impact * weight), cost=cost
            )
        if action == "alert":
            return RewardBreakdown(false_positive=-config.false_positive, cost=cost)
        return RewardBreakdown(true_negative=config.true_negative, cost=cost)
    scale = (0.5 + 0.5 * severity) * weight
    exposure = 0.0 if mitigated else -config.attack_exposure * scale
    if action not in DETECTING:
        fraction = config.monitor_miss_fraction if action == "monitor" else 1.0
        return RewardBreakdown(
            missed=-config.missed_attack * fraction * scale, exposure=exposure, cost=cost
        )
    needed = config.impacts[config.required(severity)]
    if abs(impact - needed) <= config.appropriate_tolerance:
        appropriateness = config.appropriate_response
    elif impact > needed:
        appropriateness = -config.over_response * (impact - needed) * weight
    else:
        appropriateness = -config.under_response * (needed - impact) * weight
    return RewardBreakdown(
        detection=0.0 if previously_detected else config.correct_detection,
        appropriateness=appropriateness,
        mitigation=config.mitigation_success * scale if mitigated else 0.0,
        exposure=exposure,
        cost=cost,
    )
