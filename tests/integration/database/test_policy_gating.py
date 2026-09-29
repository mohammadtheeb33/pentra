"""Acceptance gating through the real registry: candidacy or failure, never activation."""

from datetime import UTC, datetime
from typing import Any, Final

import pytest

from ml.evaluation.policies.gates import AcceptanceGates
from ml.evaluation.policies.registered import gate_version
from ml.evaluation.policies.scenarios import ScenarioSet
from ml.rl import (
    HistoricalScenarioSource,
    HistoricalStep,
    ResponseEnvironment,
    SimulatedScenarioSource,
)
from ml.training.dqn.registered import train_registered
from packages.database import Database
from packages.dqn.metadata import DQNParameters
from packages.model_registry.domain import AuditContext, ModelKey, TrainingRun
from packages.model_registry.dqn import DQNValidator
from packages.model_registry.errors import InvalidTransitionError, NoActiveModelError
from packages.model_registry.service import ModelRegistry
from packages.response import ResponsePolicy
from tests.unit.model_registry.helpers import MemoryStorage

pytestmark = pytest.mark.integration
AUDIT = AuditContext(actor="gate-test", reason="Synthetic simulator verification only")
PARAMETERS = DQNParameters(
    hidden_dims=(16,),
    batch_size=16,
    replay_capacity=400,
    warmup_steps=32,
    episodes=4,
    evaluation_interval=2,
    evaluation_episodes=2,
    test_episodes=2,
    seed=5,
)
OPEN: Final = AcceptanceGates(
    min_scenarios=10,
    min_threats=0,
    min_reward_improvement=None,
    max_correct_decision_rate_drop=None,
    max_false_positive_rate_increase=None,
    max_unnecessary_escalation_rate_increase=None,
    max_unsafe_action_rate_increase=None,
    max_missed_threat_rate_increase=None,
    max_missed_attack_step_rate_increase=None,
    max_response_cost_increase=None,
)
"""Gates that any policy passes (the mechanics are under test, not the model)."""

IMPOSSIBLE: Final = OPEN.model_copy(update={"min_reward_improvement": 1_000.0})
KEY: Final = ModelKey(model_type="dqn", model_name="dqn", version="v1")


@pytest.fixture
def registry(migrated_database: Database) -> ModelRegistry:
    """The real registry service with the DQN validator."""
    return ModelRegistry(migrated_database, MemoryStorage(), validators={"dqn": DQNValidator()})


async def sealed(registry: ModelRegistry, env: ResponseEnvironment | None = None) -> None:
    await train_registered(
        env or ResponseEnvironment(SimulatedScenarioSource()),
        registry,
        key=KEY,
        parameters=PARAMETERS,
        audit=AUDIT,
    )


async def gate(
    registry: ModelRegistry,
    gates: AcceptanceGates,
    **options: Any,  # noqa: ANN401
) -> Any:  # noqa: ANN401
    scenarios = options.pop("scenarios", ScenarioSet.simulated(count=10, seed=3))
    return await gate_version(
        registry,
        KEY,
        scenarios,
        rule_policy=ResponsePolicy(),
        gates=gates,
        seed=3,
        actor="gate-test",
        **options,
    )


async def test_passing_the_gates_makes_a_candidate_not_an_active_model(
    registry: ModelRegistry,
) -> None:
    await sealed(registry)

    report, entry = await gate(registry, OPEN)

    assert report.eligible_for_candidate
    assert report.promotion == "not_performed"
    assert report.subject.registry_status == "candidate"
    assert entry.status == "candidate"
    assert not entry.is_active
    metrics: dict[str, Any] = entry.metrics
    assert metrics["acceptance"]["gates_version"] == OPEN.version
    assert metrics["acceptance"]["eligible_for_candidate"] is True
    assert "summary" in metrics  # training metrics are kept
    history = [event.action for event in await registry.history(KEY)]
    assert history == [
        "model_registered",
        "model_artifact_registered",
        "model_metrics_stored",
        "model_candidate_created",
    ]
    with pytest.raises(NoActiveModelError):
        await registry.get_active_version("dqn")


async def test_activation_stays_an_explicit_operator_decision(registry: ModelRegistry) -> None:
    await sealed(registry)
    await gate(registry, OPEN)

    active = await registry.activate_version(KEY, audit=AUDIT)

    assert active.is_active
    assert [event.action for event in await registry.history(KEY)][-1] == "model_activated"


async def test_failing_a_gate_fails_the_version(registry: ModelRegistry) -> None:
    await sealed(registry)

    report, entry = await gate(registry, IMPOSSIBLE)

    assert not report.eligible_for_candidate
    assert report.failed_gates == ("reward_improvement",)
    assert entry.status == "failed"
    events = await registry.history(KEY)
    assert events[-1].action == "model_training_failed"
    assert events[-1].reason == "acceptance gates failed: reward_improvement"
    with pytest.raises(InvalidTransitionError):
        await registry.activate_version(KEY, audit=AUDIT)


async def test_report_only_changes_nothing(registry: ModelRegistry) -> None:
    await sealed(registry)
    before = await registry.get_version(KEY)
    events = await registry.history(KEY)

    report, entry = await gate(registry, IMPOSSIBLE, report_only=True)

    assert not report.eligible_for_candidate
    assert entry == before
    assert await registry.get_version(KEY) == before
    assert await registry.history(KEY) == events


async def test_a_version_is_gated_once(registry: ModelRegistry) -> None:
    await sealed(registry)
    await gate(registry, OPEN)

    with pytest.raises(InvalidTransitionError, match="only a sealed DQN"):
        await gate(registry, OPEN)
    report, entry = await gate(registry, OPEN, report_only=True)
    assert entry.status == "candidate"
    assert report.subject.registry_status == "candidate"


async def test_only_sealed_dqn_versions_are_evaluated(registry: ModelRegistry) -> None:
    await registry.register_training_run(
        TrainingRun(
            key=KEY,
            feature_schema_version="adis-rl-observation-v1",
            preprocessing_version="dqn-identity-v1",
            training_dataset={},
            hyperparameters=PARAMETERS.model_dump(mode="json"),
            training_started_at=datetime.now(UTC),
        ),
        audit=AUDIT,
    )

    with pytest.raises(InvalidTransitionError, match="no sealed artifact"):
        await gate(registry, OPEN)
    with pytest.raises(ValueError, match="model_type=dqn"):
        await gate_version(
            registry,
            ModelKey(model_type="autoencoder", model_name="dqn", version="v1"),
            ScenarioSet.simulated(count=1, seed=1),
            rule_policy=ResponsePolicy(),
            gates=OPEN,
            seed=1,
            actor="gate-test",
        )


async def test_evaluating_on_the_training_records_fails_independence(
    registry: ModelRegistry,
) -> None:
    fields: dict[str, Any] = {
        "anomaly_score": 0.9,
        "confidence": 0.9,
        "known_threat": False,
        "asset_criticality": "medium",
        "failed_login_rate": 400.0,
        "connection_rate": 10.0,
        "event_rate": 400.0,
        "attack_active": True,
        "attack_type": "brute_force",
        "severity": 0.5,
    }
    steps = [
        HistoricalStep(**fields, episode_id=f"e{episode:02d}", step=index)
        for episode in range(10)
        for index in range(8)
    ]
    source = HistoricalScenarioSource(steps)
    await sealed(registry, ResponseEnvironment(source))

    report, entry = await gate(
        registry,
        OPEN.model_copy(update={"require_independent_data": True}),
        scenarios=ScenarioSet.historical(source, seed=3),
    )

    assert report.data_independent is False
    assert report.failed_gates == ("independent_data",)
    assert entry.status == "failed"
