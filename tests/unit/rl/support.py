"""Builders for RL environment tests: situations, recorded episodes and short simulations."""

from typing import Any, Final, cast

from ml.rl import (
    HistoricalScenarioSource,
    HistoricalStep,
    SimulatedScenarioSource,
    SimulationConfig,
    Situation,
)
from ml.rl.scenarios import DEFAULT_EFFICACY
from packages.response import Decision

BENIGN: Final[dict[str, Any]] = {
    "anomaly_score": 0.1,
    "confidence": 0.6,
    "known_threat": False,
    "asset_criticality": "medium",
    "failed_login_rate": 1.0,
    "connection_rate": 20.0,
    "event_rate": 10.0,
    "base_pressure": 0.0,
    "attack_active": False,
    "attack_type": "none",
    "severity": 0.0,
}
"""A quiet, benign step."""

ATTACK: Final[dict[str, Any]] = {
    **BENIGN,
    "anomaly_score": 0.9,
    "confidence": 0.9,
    "failed_login_rate": 500.0,
    "attack_active": True,
    "attack_type": "brute_force",
    "severity": 0.5,
}
"""A brute-force step of severity 0.5."""


def situation(**overrides: Any) -> Situation:  # noqa: ANN401 - field values of any type
    """A benign situation with ``overrides``."""
    return Situation(**{**BENIGN, **overrides})


def recorded(*steps: dict[str, Any], episode_id: str = "ep") -> list[HistoricalStep]:
    """One recorded episode made of ``steps`` (each a full field mapping)."""
    return [
        HistoricalStep(**fields, episode_id=episode_id, step=index)
        for index, fields in enumerate(steps)
    ]


def replay(
    *steps: dict[str, Any], efficacy: dict[Decision, float] | None = None
) -> HistoricalScenarioSource:
    """A historical source holding one episode made of ``steps``."""
    return HistoricalScenarioSource(recorded(*steps), mitigation_efficacy=efficacy)


def certain(**efficacy: float) -> dict[Decision, float]:
    """Default efficacies with some overridden (for example ``block=1.0``)."""
    chosen: dict[Decision, float] = dict(DEFAULT_EFFICACY)
    for action, value in efficacy.items():
        chosen[cast(Decision, action)] = value
    return chosen


def simulation(**overrides: Any) -> SimulatedScenarioSource:  # noqa: ANN401
    """A simulated source with the config ``overrides``."""
    return SimulatedScenarioSource(SimulationConfig(**overrides))


def always_attacking(**overrides: Any) -> SimulatedScenarioSource:  # noqa: ANN401
    """Every episode attacks from its first step on a medium-criticality host."""
    settings: dict[str, Any] = {
        "attack_probability": 1.0,
        "criticality_distribution": {"low": 0.0, "medium": 1.0, "high": 0.0, "critical": 0.0},
        "episode_length": 10,
        "observation_noise": 0.0,
        "base_pressure": (0.0, 0.0),
        "start_window": 0.0,
    }
    settings.update(overrides)
    return simulation(**settings)
