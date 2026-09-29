"""Run the rule policy and a DQN on identical scenarios and judge the DQN.

:func:`compare` plays every scenario of a :class:`ScenarioSet` with both policies,
aggregates their metrics, pairs their returns scenario by scenario (with a seeded
bootstrap lower confidence bound on the mean difference), evaluates the acceptance
gates and returns a :class:`PolicyComparisonReport`. It never touches the registry.
"""

from collections.abc import Mapping
from datetime import UTC, datetime
from typing import Any, Final

import numpy as np

from ml.evaluation.policies.gates import AcceptanceGates, GateEvidence, evaluate_gates
from ml.evaluation.policies.metrics import OutcomeTracker, ScenarioOutcome, aggregate
from ml.evaluation.policies.report import (
    PairedComparison,
    PolicyComparisonReport,
    ScenarioRow,
    Subject,
)
from ml.evaluation.policies.scenarios import Scenario, ScenarioSet
from ml.rl import Agent, BaselinePolicyAgent
from ml.training.dqn.trainer import PolicyAgent
from packages.dqn.policy import DQNPolicy
from packages.response import BaselinePolicyEngine, ResponsePolicy

BOOTSTRAP_STREAM: Final = 101
_CHUNK_CELLS: Final = 4_000_000


def play(scenario: Scenario, agent: Agent) -> ScenarioOutcome:
    """One policy's closed-loop episode of ``scenario``."""
    env = scenario.env
    observation, _ = env.reset(seed=scenario.seed)
    agent.reset()
    tracker = OutcomeTracker(scenario.scenario_id, scenario.seed, env.config.reward)
    done = False
    while not done:
        observation, reward, terminated, truncated, info = env.step(agent.act(observation))
        tracker.record(reward, info)
        done = terminated or truncated
    return tracker.finish()


def paired_comparison(
    differences: np.ndarray[Any, np.dtype[np.float64]],
    *,
    confidence: float,
    resamples: int,
    seed: int,
) -> PairedComparison:
    """Mean of ``differences`` and its one-sided percentile-bootstrap lower bound."""
    count = len(differences)
    mean = float(differences.mean())
    rng = np.random.default_rng(np.random.SeedSequence([seed, BOOTSTRAP_STREAM]))
    rows = max(1, _CHUNK_CELLS // count)
    means: list[np.ndarray[Any, np.dtype[np.float64]]] = []
    remaining = resamples
    while remaining:
        size = min(rows, remaining)
        indices = rng.integers(0, count, size=(size, count))
        means.append(differences[indices].mean(axis=1))
        remaining -= size
    lower = float(np.quantile(np.concatenate(means), 1 - confidence))
    return PairedComparison(
        scenarios=count,
        mean_reward_difference=mean,
        reward_difference_lower_bound=min(lower, mean),
        confidence=confidence,
        resamples=resamples,
        dqn_better=int((differences > 0).sum()),
        rule_better=int((differences < 0).sum()),
        ties=int((differences == 0).sum()),
    )


def training_records(training_dataset: Mapping[str, Any] | None) -> str | None:
    """The historical-records fingerprint a DQN was trained on, if any."""
    if not training_dataset:
        return None
    source = training_dataset.get("source")
    if isinstance(source, Mapping) and source.get("kind") == "historical":
        value = source.get("records_sha256")
        return value if isinstance(value, str) else None
    return None


def data_independence(
    scenarios: ScenarioSet, training_dataset: Mapping[str, Any] | None
) -> bool | None:
    """Whether the scenarios are not the DQN's training data (``None``: unknown).

    Simulated scenarios come from a dedicated evaluation seed stream, disjoint from the
    trainer's streams. Historical scenarios are independent unless their records are
    exactly the records the DQN was trained on (a partial overlap cannot be detected
    from the recorded fingerprint and must be excluded by the operator's split).
    """
    if scenarios.kind == "simulated":
        return True
    if training_dataset is None:
        return None
    evaluated: object = scenarios.description["records_sha256"]
    return training_records(training_dataset) != evaluated


def compare(
    scenarios: ScenarioSet,
    dqn: DQNPolicy,
    *,
    rule_policy: ResponsePolicy,
    gates: AcceptanceGates,
    seed: int,
    subject: Subject,
    training_dataset: Mapping[str, Any] | None,
) -> PolicyComparisonReport:
    """Evaluate ``dqn`` against the rule policy on identical scenarios."""
    rule_agent = BaselinePolicyAgent(BaselinePolicyEngine(rule_policy))
    dqn_agent = PolicyAgent(dqn)
    rows: list[ScenarioRow] = []
    for scenario in scenarios:
        rule_outcome, dqn_outcome = play(scenario, rule_agent), play(scenario, dqn_agent)
        rows.append(
            ScenarioRow(
                scenario_id=scenario.scenario_id,
                seed=scenario.seed,
                rule=rule_outcome,
                dqn=dqn_outcome,
                reward_difference=dqn_outcome.reward - rule_outcome.reward,
            )
        )
    rule_metrics = aggregate("rule", rule_policy.version, [row.rule for row in rows])
    dqn_metrics = aggregate("dqn", dqn.policy_version, [row.dqn for row in rows])
    paired = paired_comparison(
        np.array([row.reward_difference for row in rows], dtype=np.float64),
        confidence=gates.confidence,
        resamples=gates.bootstrap_resamples,
        seed=seed,
    )
    independent = data_independence(scenarios, training_dataset)
    results = evaluate_gates(
        gates,
        GateEvidence(
            rule=rule_metrics,
            dqn=dqn_metrics,
            reward_difference_lower_bound=paired.reward_difference_lower_bound,
            data_independent=independent,
        ),
    )
    failed = tuple(result.name for result in results if result.status == "failed")
    return PolicyComparisonReport(
        generated_at=datetime.now(UTC),
        subject=subject,
        scenario_set={
            "kind": scenarios.kind,
            "count": len(scenarios),
            "fingerprint": scenarios.fingerprint,
            "description": scenarios.description,
        },
        seed=seed,
        reward_version=scenarios.reward_version,
        rule=rule_metrics,
        dqn=dqn_metrics,
        comparison=paired,
        gates=gates,
        gates_version=gates.version,
        gate_results=results,
        failed_gates=failed,
        eligible_for_candidate=not failed,
        data_independent=independent,
        scenarios=tuple(rows),
    )
