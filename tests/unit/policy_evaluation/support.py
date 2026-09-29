"""Builders for policy-evaluation tests: scripted episodes and fixed-choice DQNs."""

from typing import Any, Final

from ml.evaluation.policies.report import Subject
from ml.rl import HistoricalScenarioSource, HistoricalStep
from ml.rl.scenarios import DEFAULT_EFFICACY
from packages.dqn.contract import ACTIONS
from packages.dqn.policy import DQNPolicy
from packages.response import Decision
from tests.unit.dqn.support import constant_network, policy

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
ATTACK: Final[dict[str, Any]] = {
    **BENIGN,
    "anomaly_score": 0.9,
    "confidence": 0.9,
    "failed_login_rate": 500.0,
    "attack_active": True,
    "attack_type": "brute_force",
    "severity": 0.5,
}
NO_MITIGATION: Final[dict[Decision, float]] = dict.fromkeys(DEFAULT_EFFICACY, 0.0)


def recorded(episodes: dict[str, list[dict[str, Any]]], **options: Any) -> HistoricalScenarioSource:  # noqa: ANN401
    """A historical source; mitigation never succeeds unless efficacies are given."""
    steps = [
        HistoricalStep(**fields, episode_id=episode_id, step=index)
        for episode_id, rows in episodes.items()
        for index, fields in enumerate(rows)
    ]
    return HistoricalScenarioSource(
        steps, mitigation_efficacy=options.get("efficacy", NO_MITIGATION)
    )


def always(action: Decision) -> DQNPolicy:
    """A DQN whose greedy choice is always ``action``."""
    values = [1.0 if name == action else 0.0 for name in ACTIONS]
    return policy(network=constant_network(values), version=f"always-{action.replace('_', '-')}")


def subject(dqn: DQNPolicy) -> Subject:
    """The report subject for a hand-built DQN."""
    return Subject(
        model_name=dqn.metadata.model_name,
        model_version=dqn.metadata.model_version,
        registry_version_id=None,
        registry_status=None,
        policy_version=dqn.policy_version,
        trained_reward_version=dqn.metadata.training.reward_version,
        trained_scenario_kind=dqn.metadata.training.scenario_kind,
    )
