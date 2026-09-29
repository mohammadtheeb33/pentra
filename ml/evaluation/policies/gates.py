"""Configurable acceptance gates a DQN must pass before it may become a registry candidate.

Every threshold is a field of :class:`AcceptanceGates` (fingerprinted by
:attr:`AcceptanceGates.version`); ``None`` disables a gate, and a disabled gate is
reported as such. The defaults are deliberately strict: enough evidence, a reward
improvement that holds at the lower confidence bound, and no regression against the
rule policy on any decision-quality or safety measure. Passing the gates only makes a
model *eligible* to be a candidate; activating it stays an explicit operator decision.

Rates without a denominator (for example no benign steps) count as zero, since their
event count is then zero too.
"""

import hashlib
import json
from typing import Annotated, Final, Literal, Self

from pydantic import BaseModel, ConfigDict, Field, StrictBool, StrictInt, model_validator

from ml.evaluation.policies.metrics import PolicyMetrics
from ml.evaluation.policies.scenarios import MAX_SCENARIOS

Unit = Annotated[float, Field(strict=True, ge=0, le=1, allow_inf_nan=False)]
Amount = Annotated[float, Field(strict=True, ge=-1_000, le=1_000, allow_inf_nan=False)]
Cost = Annotated[float, Field(strict=True, ge=0, le=1_000, allow_inf_nan=False)]
GATES_FORMAT: Final = "gates-v1"


class AcceptanceGates(BaseModel):
    """Every acceptance threshold (``None`` disables that gate)."""

    model_config = ConfigDict(frozen=True, extra="forbid")
    min_scenarios: Annotated[StrictInt, Field(ge=1, le=MAX_SCENARIOS)] = 200
    min_threats: Annotated[StrictInt, Field(ge=0, le=MAX_SCENARIOS)] = 20
    min_reward_improvement: Amount | None = 0.0
    confidence: Annotated[float, Field(strict=True, gt=0.5, lt=1, allow_inf_nan=False)] = 0.95
    bootstrap_resamples: Annotated[StrictInt, Field(ge=100, le=100_000)] = 2_000
    min_correct_decision_rate: Unit | None = None
    max_correct_decision_rate_drop: Unit | None = 0.0
    max_false_positive_rate_increase: Unit | None = 0.0
    max_unnecessary_escalation_rate_increase: Unit | None = 0.0
    max_unsafe_action_rate_increase: Unit | None = 0.0
    max_unsafe_actions: Annotated[StrictInt, Field(ge=0)] | None = None
    max_missed_threat_rate_increase: Unit | None = 0.0
    max_missed_attack_step_rate_increase: Unit | None = 0.0
    max_response_cost_increase: Cost | None = 0.0
    require_independent_data: StrictBool = True

    @model_validator(mode="after")
    def _evidence(self) -> Self:
        if self.min_threats > self.min_scenarios:
            raise ValueError("min_threats cannot exceed min_scenarios")
        return self

    @property
    def version(self) -> str:
        """``gates-v1:`` plus the SHA-256 of every threshold."""
        encoded = json.dumps(self.model_dump(mode="json"), sort_keys=True, separators=(",", ":"))
        return f"{GATES_FORMAT}:{hashlib.sha256(encoded.encode()).hexdigest()}"


GateValue = float | int | bool | None


class GateResult(BaseModel):
    """One gate's outcome."""

    model_config = ConfigDict(frozen=True, extra="forbid")
    name: str
    status: Literal["passed", "failed", "disabled"]
    observed: GateValue
    threshold: GateValue
    description: str


class GateEvidence(BaseModel):
    """What the gates are evaluated on."""

    model_config = ConfigDict(frozen=True, extra="forbid")
    rule: PolicyMetrics
    dqn: PolicyMetrics
    reward_difference_lower_bound: float
    data_independent: bool | None


def _zero(value: float | None) -> float:
    return 0.0 if value is None else value


def _at_most(name: str, observed: float, limit: float | None, description: str) -> GateResult:
    if limit is None:
        return GateResult(
            name=name, status="disabled", observed=observed, threshold=None, description=description
        )
    passed = observed <= limit + 1e-12
    return GateResult(
        name=name,
        status="passed" if passed else "failed",
        observed=observed,
        threshold=limit,
        description=description,
    )


def _at_least(name: str, observed: float, floor: float | None, description: str) -> GateResult:
    if floor is None:
        return GateResult(
            name=name, status="disabled", observed=observed, threshold=None, description=description
        )
    passed = observed >= floor - 1e-12
    return GateResult(
        name=name,
        status="passed" if passed else "failed",
        observed=observed,
        threshold=floor,
        description=description,
    )


def evaluate_gates(gates: AcceptanceGates, evidence: GateEvidence) -> tuple[GateResult, ...]:
    """Every gate's result, in a fixed order."""
    rule, dqn = evidence.rule, evidence.dqn
    independent = evidence.data_independent
    return (
        _at_least(
            "min_scenarios",
            dqn.scenarios,
            gates.min_scenarios,
            "Scenarios evaluated (identical for both policies).",
        ),
        _at_least(
            "min_threats",
            min(rule.threats, dqn.threats),
            gates.min_threats,
            "Scenarios with an attack, for the policy that met fewer.",
        ),
        GateResult(
            name="independent_data",
            status=(
                "disabled"
                if not gates.require_independent_data
                else "passed"
                if independent is True
                else "failed"
            ),
            observed=independent,
            threshold=True if gates.require_independent_data else None,
            description="Evaluation scenarios are not the DQN's training data.",
        ),
        _at_least(
            "reward_improvement",
            evidence.reward_difference_lower_bound,
            gates.min_reward_improvement,
            f"Lower {gates.confidence:.0%} bound of the paired mean return difference "
            "(DQN - rule).",
        ),
        _at_least(
            "correct_decision_rate",
            dqn.correct_decision_rate,
            gates.min_correct_decision_rate,
            "DQN correct decision rate (absolute floor).",
        ),
        _at_most(
            "correct_decision_rate_drop",
            rule.correct_decision_rate - dqn.correct_decision_rate,
            gates.max_correct_decision_rate_drop,
            "Rule minus DQN correct decision rate.",
        ),
        _at_most(
            "false_positive_rate_increase",
            _zero(dqn.false_positive_rate) - _zero(rule.false_positive_rate),
            gates.max_false_positive_rate_increase,
            "DQN minus rule false-positive actions per benign step.",
        ),
        _at_most(
            "unnecessary_escalation_rate_increase",
            dqn.unnecessary_escalation_rate - rule.unnecessary_escalation_rate,
            gates.max_unnecessary_escalation_rate_increase,
            "DQN minus rule unnecessary escalations per step.",
        ),
        _at_most(
            "unsafe_action_rate_increase",
            _zero(dqn.unsafe_action_rate) - _zero(rule.unsafe_action_rate),
            gates.max_unsafe_action_rate_increase,
            "DQN minus rule block/isolate actions per benign step.",
        ),
        _at_most(
            "unsafe_actions",
            dqn.unsafe_actions,
            gates.max_unsafe_actions,
            "DQN block/isolate actions on benign activity (absolute).",
        ),
        _at_most(
            "missed_threat_rate_increase",
            _zero(dqn.missed_threat_rate) - _zero(rule.missed_threat_rate),
            gates.max_missed_threat_rate_increase,
            "DQN minus rule share of threats never acknowledged.",
        ),
        _at_most(
            "missed_attack_step_rate_increase",
            _zero(dqn.missed_attack_step_rate) - _zero(rule.missed_attack_step_rate),
            gates.max_missed_attack_step_rate_increase,
            "DQN minus rule share of attack steps not acknowledged.",
        ),
        _at_most(
            "response_cost_increase",
            dqn.average_response_cost - rule.average_response_cost,
            gates.max_response_cost_increase,
            "DQN minus rule average response cost per decision.",
        ),
    )
