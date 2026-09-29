"""The runtime observation encoder matches training, and the DQN learns a known toy task."""

import json
from typing import Any, Final

import numpy as np
import pytest
from pydantic import ValidationError

from ml.rl import (
    ACTIONS,
    EnvironmentConfig,
    HistoricalScenarioSource,
    HistoricalStep,
    ResponseEnvironment,
    RewardConfig,
    SimulatedScenarioSource,
    Situation,
    encode_observation,
)
from ml.training.dqn.trainer import DQNTrainer, observation_encoding
from packages.dqn.artifacts import deserialize_policy, serialize_policy
from packages.dqn.metadata import DQNParameters
from packages.dqn.observation import ObservationEncoding, ObservationInputs, encode
from packages.response import CRITICALITY_LEVELS, Decision
from tests.unit.dqn.support import TINY, metadata

# ------------------------------------------------------------------------ encoder parity


def test_default_encoding_is_the_environments() -> None:
    config = EnvironmentConfig()

    assert observation_encoding(ResponseEnvironment(SimulatedScenarioSource(), config)) == (
        ObservationEncoding()
    )


def test_runtime_encoder_matches_the_training_encoder() -> None:
    """Random inputs through both encoders give identical float32 vectors."""
    rng = np.random.default_rng(7)
    config = EnvironmentConfig(
        failed_login_rate_cap=500.0,
        connection_rate_cap=2_000.0,
        event_rate_cap=50_000.0,
        pressure_window=3,
        pressure_capacity=1.5,
    )
    encoding = observation_encoding(ResponseEnvironment(SimulatedScenarioSource(), config))
    for _ in range(500):
        recent: tuple[Decision, ...] = tuple(
            ACTIONS[int(index)] for index in rng.integers(0, 7, size=int(rng.integers(0, 8)))
        )
        base = float(rng.random() * 0.3)
        fields: dict[str, Any] = {
            "anomaly_score": float(rng.random()),
            "confidence": float(rng.random()),
            "known_threat": bool(rng.random() < 0.3),
            "asset_criticality": CRITICALITY_LEVELS[int(rng.integers(4))],
            "failed_login_rate": float(rng.exponential(300)),
            "connection_rate": float(rng.exponential(3_000)),
            "event_rate": float(rng.exponential(5_000)),
        }
        success = float(rng.random())
        window = recent[-config.pressure_window :]
        pressure = min(
            1.0,
            base + sum(config.reward.impacts[a] for a in window) / config.pressure_capacity,
        )
        training = encode_observation(
            Situation(
                **fields,
                base_pressure=base,
                attack_active=False,
                attack_type="none",
                severity=0.0,
            ),
            response_success_rate=success,
            resource_pressure=pressure,
            previous_response=recent[-1] if recent else None,
            config=config,
        )
        runtime = encode(
            ObservationInputs(
                **fields,
                response_success_rate=success,
                base_pressure=base,
                recent_responses=recent,
            ),
            encoding,
        )
        assert np.array_equal(training, runtime)


def test_the_artifact_carries_the_training_encoding() -> None:
    config = EnvironmentConfig(event_rate_cap=123.0, pressure_window=2)
    env = ResponseEnvironment(SimulatedScenarioSource(), config)
    result = DQNTrainer(env, TINY, model_name="dqn", model_version="v1").train()
    assert result is not None

    loaded = deserialize_policy(serialize_policy(result.policy), expected_version="v1")

    assert loaded.metadata.observation_encoding == observation_encoding(env)
    assert loaded.metadata.observation_encoding.event_rate_cap == 123.0


def test_older_manifests_default_to_the_environment_encoding() -> None:
    fields = metadata().model_dump(mode="json")
    fields.pop("observation_encoding")

    parsed = type(metadata()).model_validate_json(json.dumps(fields))  # as manifests are read

    assert parsed.observation_encoding == ObservationEncoding()


@pytest.mark.parametrize(
    "fields",
    [
        {"impacts": {"no_action": 0.0}},
        {"impacts": {**ObservationEncoding().impacts, "block": 0.1}},
        {"pressure_window": 0},
        {"event_rate_cap": 0.0},
        {"unknown": 1},
    ],
)
def test_invalid_encodings_are_refused(fields: dict[str, Any]) -> None:
    with pytest.raises(ValidationError):
        ObservationEncoding(**fields)


def test_invalid_runtime_inputs_are_refused() -> None:
    valid: dict[str, Any] = {
        "anomaly_score": 0.5,
        "confidence": 0.5,
        "known_threat": False,
        "asset_criticality": "medium",
        "failed_login_rate": 0.0,
        "connection_rate": 0.0,
        "event_rate": 0.0,
        "response_success_rate": 0.5,
    }
    for change in (
        {"anomaly_score": 1.5},
        {"event_rate": -1.0},
        {"event_rate": float("nan")},
        {"known_threat": "yes"},
        {"recent_responses": ("reboot",)},
    ):
        with pytest.raises(ValidationError):
            ObservationInputs(**{**valid, **change})


# ------------------------------------------------------------------------------- toy task

BASE: Final[dict[str, Any]] = {
    "confidence": 0.9,
    "known_threat": False,
    "asset_criticality": "medium",
    "connection_rate": 10.0,
    "base_pressure": 0.0,
}
QUIET: Final[dict[str, Any]] = {
    **BASE,
    "anomaly_score": 0.05,
    "failed_login_rate": 0.0,
    "event_rate": 5.0,
    "attack_active": False,
    "attack_type": "none",
    "severity": 0.0,
}
SEVERE: Final[dict[str, Any]] = {
    **BASE,
    "anomaly_score": 0.98,
    "failed_login_rate": 900.0,
    "event_rate": 900.0,
    "attack_active": True,
    "attack_type": "brute_force",
    "severity": 0.95,
}


def toy_environment() -> ResponseEnvironment:
    """Deterministic replay: quiet hosts and severe attacks that cannot be mitigated.

    Every attack step's best action is ``isolate`` (the required response at severity
    0.95, by a margin of at least 0.3 per step); a quiet step's is ``no_action``, with
    ``monitor`` within 0.01 (both are non-acknowledging and count as correct here).
    """
    steps = [
        HistoricalStep(
            **(SEVERE if episode % 2 else QUIET), episode_id=f"toy-{episode:02d}", step=i
        )
        for episode in range(40)
        for i in range(5)
    ]
    return ResponseEnvironment(
        HistoricalScenarioSource(steps, mitigation_efficacy=dict.fromkeys(ACTIONS, 0.0))
    )


@pytest.mark.parametrize("seed", [3, 5])
def test_the_dqn_learns_the_toy_task(seed: int) -> None:
    """ADIS-P3-007: gamma 0.95, bootstrapping through truncated episode ends."""
    parameters = DQNParameters(
        hidden_dims=(32,),
        episodes=400,
        learning_rate=1e-3,
        warmup_steps=64,
        batch_size=32,
        replay_capacity=5_000,
        epsilon_decay_steps=1_200,
        target_sync_interval=50,
        evaluation_interval=80,
        evaluation_episodes=10,
        test_episodes=40,
        seed=seed,
    )
    assert parameters.gamma == 0.95
    result = DQNTrainer(toy_environment(), parameters, model_name="toy", model_version="v1").train()
    assert result is not None
    test = result.test["dqn"]

    assert test.detection_rate == 1.0  # every attack step acknowledged ...
    distribution = test.action_distribution
    assert distribution["isolate"] > 0  # ... with the required response only
    assert all(distribution[action] == 0 for action in ("alert", "rate_limit", "block"))
    assert distribution["deploy_honeypot"] == 0
    assert test.false_positive_rate == 0  # quiet steps: no_action or monitor
    assert RewardConfig().required(SEVERE["severity"]) == "isolate"
