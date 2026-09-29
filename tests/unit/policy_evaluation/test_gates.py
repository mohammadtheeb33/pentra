"""Acceptance gates: configuration, every gate's boundary, disabled gates."""

from typing import Any, Final

import pytest
from pydantic import ValidationError

from ml.evaluation.policies.gates import AcceptanceGates, GateEvidence, evaluate_gates
from ml.evaluation.policies.metrics import PolicyMetrics
from ml.rl import ACTIONS

BASE: Final = PolicyMetrics(
    policy="rule",
    policy_version="v1:x",
    scenarios=200,
    steps=6_000,
    benign_steps=5_000,
    attack_steps=1_000,
    threats=80,
    correct_decisions=5_400,
    correct_decision_rate=0.9,
    false_positive_actions=100,
    false_positive_rate=0.02,
    unnecessary_escalations=120,
    unnecessary_escalation_rate=0.02,
    unsafe_actions=5,
    unsafe_action_rate=0.001,
    missed_threats=2,
    missed_threat_rate=0.025,
    missed_attack_steps=50,
    missed_attack_step_rate=0.05,
    mitigated_threats=70,
    average_response_cost=0.01,
    average_response_cost_per_scenario=0.3,
    average_reward=1.0,
    reward_std=3.0,
    average_step_reward=0.033,
    action_distribution=dict.fromkeys(ACTIONS, 1 / 7),
)


def results(
    gates: AcceptanceGates,
    *,
    lower_bound: float = 0.5,
    independent: bool | None = True,
    **dqn_changes: Any,  # noqa: ANN401
) -> dict[str, Any]:
    dqn = BASE.model_copy(update={"policy": "dqn", **dqn_changes})
    evidence = GateEvidence(
        rule=BASE, dqn=dqn, reward_difference_lower_bound=lower_bound, data_independent=independent
    )
    return {result.name: result for result in evaluate_gates(gates, evidence)}


def status(gates: AcceptanceGates, name: str, **changes: Any) -> str:  # noqa: ANN401
    return str(results(gates, **changes)[name].status)


DEFAULT: Final = AcceptanceGates()


def test_identical_metrics_pass_every_default_gate() -> None:
    outcome = results(DEFAULT)

    assert {result.status for result in outcome.values()} == {"passed", "disabled"}
    assert {name for name, result in outcome.items() if result.status == "disabled"} == {
        "correct_decision_rate",
        "unsafe_actions",
    }
    assert list(outcome) == [
        "min_scenarios",
        "min_threats",
        "independent_data",
        "reward_improvement",
        "correct_decision_rate",
        "correct_decision_rate_drop",
        "false_positive_rate_increase",
        "unnecessary_escalation_rate_increase",
        "unsafe_action_rate_increase",
        "unsafe_actions",
        "missed_threat_rate_increase",
        "missed_attack_step_rate_increase",
        "response_cost_increase",
    ]


@pytest.mark.parametrize(
    ("name", "passing", "failing"),
    [
        ("min_scenarios", {"scenarios": 200}, {"scenarios": 199}),
        ("min_threats", {"threats": 20}, {"threats": 19}),
        ("reward_improvement", {"lower_bound": 0.0}, {"lower_bound": -0.001}),
        (
            "correct_decision_rate_drop",
            {"correct_decision_rate": 0.9},
            {"correct_decision_rate": 0.899},
        ),
        (
            "false_positive_rate_increase",
            {"false_positive_rate": 0.02},
            {"false_positive_rate": 0.0201},
        ),
        (
            "unnecessary_escalation_rate_increase",
            {"unnecessary_escalation_rate": 0.02},
            {"unnecessary_escalation_rate": 0.021},
        ),
        (
            "unsafe_action_rate_increase",
            {"unsafe_action_rate": 0.001},
            {"unsafe_action_rate": 0.0011},
        ),
        (
            "missed_threat_rate_increase",
            {"missed_threat_rate": 0.025},
            {"missed_threat_rate": 0.026},
        ),
        (
            "missed_attack_step_rate_increase",
            {"missed_attack_step_rate": 0.05},
            {"missed_attack_step_rate": 0.051},
        ),
        (
            "response_cost_increase",
            {"average_response_cost": 0.01},
            {"average_response_cost": 0.0101},
        ),
    ],
)
def test_default_gate_boundaries(
    name: str, passing: dict[str, Any], failing: dict[str, Any]
) -> None:
    assert status(DEFAULT, name, **passing) == "passed"
    assert status(DEFAULT, name, **failing) == "failed"


def test_improvements_pass() -> None:
    better = results(
        DEFAULT,
        correct_decision_rate=0.95,
        false_positive_rate=0.01,
        unnecessary_escalation_rate=0.01,
        unsafe_action_rate=0.0,
        missed_threat_rate=0.0,
        missed_attack_step_rate=0.01,
        average_response_cost=0.005,
    )

    assert all(result.status != "failed" for result in better.values())


@pytest.mark.parametrize(
    ("gates", "name", "passing", "failing"),
    [
        (AcceptanceGates(min_reward_improvement=0.5), "reward_improvement", 0.5, 0.49),
        (AcceptanceGates(min_reward_improvement=-0.2), "reward_improvement", -0.2, -0.21),
    ],
)
def test_reward_gate_threshold_is_configurable(
    gates: AcceptanceGates, name: str, passing: float, failing: float
) -> None:
    assert status(gates, name, lower_bound=passing) == "passed"
    assert status(gates, name, lower_bound=failing) == "failed"


def test_tolerances_are_configurable() -> None:
    tolerant = AcceptanceGates(
        max_false_positive_rate_increase=0.01, max_missed_attack_step_rate_increase=0.05
    )

    assert status(tolerant, "false_positive_rate_increase", false_positive_rate=0.03) == "passed"
    assert status(tolerant, "false_positive_rate_increase", false_positive_rate=0.031) == "failed"
    assert status(tolerant, "missed_attack_step_rate_increase", missed_attack_step_rate=0.1) == (
        "passed"
    )


def test_absolute_gates() -> None:
    gates = AcceptanceGates(min_correct_decision_rate=0.95, max_unsafe_actions=3)

    assert status(gates, "correct_decision_rate", correct_decision_rate=0.95) == "passed"
    assert status(gates, "correct_decision_rate", correct_decision_rate=0.949) == "failed"
    assert status(gates, "unsafe_actions", unsafe_actions=3) == "passed"
    assert status(gates, "unsafe_actions", unsafe_actions=4) == "failed"


def test_disabled_gates_never_fail() -> None:
    gates = AcceptanceGates(
        min_reward_improvement=None,
        max_false_positive_rate_increase=None,
        require_independent_data=False,
    )
    outcome = results(gates, lower_bound=-100.0, false_positive_rate=1.0, independent=False)

    for name in ("reward_improvement", "false_positive_rate_increase", "independent_data"):
        assert outcome[name].status == "disabled"
        assert outcome[name].threshold is None


@pytest.mark.parametrize(
    ("independent", "expected"), [(True, "passed"), (False, "failed"), (None, "failed")]
)
def test_independence_fails_closed(independent: bool | None, expected: str) -> None:
    assert status(DEFAULT, "independent_data", independent=independent) == expected


def test_missing_rates_count_as_zero() -> None:
    outcome = results(
        DEFAULT, missed_threat_rate=None, false_positive_rate=None, unsafe_action_rate=None
    )

    assert outcome["missed_threat_rate_increase"].observed == pytest.approx(-0.025)
    assert outcome["false_positive_rate_increase"].status == "passed"


def test_version_fingerprints_every_threshold() -> None:
    assert DEFAULT.version.startswith("gates-v1:")
    assert AcceptanceGates().version == DEFAULT.version
    assert AcceptanceGates(max_unsafe_actions=0).version != DEFAULT.version
    assert AcceptanceGates(confidence=0.99).version != DEFAULT.version


INVALID: Final[dict[str, tuple[dict[str, Any], str]]] = {
    "threats above scenarios": ({"min_scenarios": 10, "min_threats": 11}, "min_threats"),
    "no scenarios": ({"min_scenarios": 0}, "greater than or equal to 1"),
    "confidence of one half": ({"confidence": 0.5}, "greater than 0.5"),
    "confidence of one": ({"confidence": 1.0}, "less than 1"),
    "few resamples": ({"bootstrap_resamples": 10}, "greater than or equal to 100"),
    "negative tolerance": ({"max_false_positive_rate_increase": -0.1}, "greater than or equal"),
    "boolean tolerance": ({"max_false_positive_rate_increase": True}, "valid number"),
    "string threshold": ({"min_reward_improvement": "0"}, "valid number"),
    "unknown gate": ({"auto_promote": True}, "Extra inputs"),
}


@pytest.mark.parametrize("case", sorted(INVALID))
def test_invalid_gates_are_refused(case: str) -> None:
    fields, message = INVALID[case]

    with pytest.raises(ValidationError, match=message):
        AcceptanceGates(**fields)


def test_gates_round_trip_through_json() -> None:
    gates = AcceptanceGates(max_unsafe_actions=2, min_correct_decision_rate=0.9)

    assert AcceptanceGates.model_validate_json(gates.model_dump_json()) == gates
