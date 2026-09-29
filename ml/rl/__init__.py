"""Offline reinforcement-learning environment for response recommendations.

A Gym-like environment (:class:`ResponseEnvironment`) in which an agent chooses among
the baseline policy's decisions and is scored by a configurable, explainable reward.
Episodes come only from a seeded simulator or labelled historical records. Nothing in
this package executes a response, reaches Kafka, a database or the network, or is
imported by any ADIS service. No agent is trained here yet (the DQN is future work).
"""

from ml.rl.actions import ACTION_INDEX, ACTIONS, action_name
from ml.rl.environment import (
    OBSERVATION_FIELDS,
    OBSERVATION_SIZE,
    EnvironmentConfig,
    Observation,
    ResponseEnvironment,
    UnsafeScenarioSourceError,
    encode_observation,
)
from ml.rl.evaluation import (
    Agent,
    BaselinePolicyAgent,
    EvaluationReport,
    FixedAgent,
    RandomAgent,
    evaluate,
)
from ml.rl.rewards import RewardBreakdown, RewardConfig, score_response
from ml.rl.scenarios import (
    HistoricalScenarioSource,
    HistoricalStep,
    ScenarioSource,
    SimulatedScenarioSource,
    SimulationConfig,
    Situation,
    load_historical_jsonl,
)
from ml.rl.spaces import Box, Discrete

__all__ = [
    "ACTIONS",
    "ACTION_INDEX",
    "OBSERVATION_FIELDS",
    "OBSERVATION_SIZE",
    "Agent",
    "BaselinePolicyAgent",
    "Box",
    "Discrete",
    "EnvironmentConfig",
    "EvaluationReport",
    "FixedAgent",
    "HistoricalScenarioSource",
    "HistoricalStep",
    "Observation",
    "RandomAgent",
    "ResponseEnvironment",
    "RewardBreakdown",
    "RewardConfig",
    "ScenarioSource",
    "SimulatedScenarioSource",
    "SimulationConfig",
    "Situation",
    "UnsafeScenarioSourceError",
    "action_name",
    "encode_observation",
    "evaluate",
    "load_historical_jsonl",
    "score_response",
]
