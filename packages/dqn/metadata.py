"""Validated DQN hyperparameters, training summary and artifact manifest."""

from itertools import pairwise
from typing import Annotated, Literal, Self

from pydantic import AwareDatetime, BaseModel, ConfigDict, Field, model_validator

from packages.dqn.contract import (
    ACTION_COUNT,
    ACTIONS,
    OBSERVATION_FIELDS,
    OBSERVATION_SIZE,
    OBSERVATION_VERSION,
    PREPROCESSING_VERSION,
)
from packages.dqn.observation import ObservationEncoding
from packages.response import Decision

Name = Annotated[str, Field(pattern=r"^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$")]
Width = Annotated[int, Field(ge=1, le=1024)]
Unit = Annotated[float, Field(ge=0, le=1, allow_inf_nan=False)]
Count = Annotated[int, Field(ge=0, le=10**12)]
Sha256 = Annotated[str, Field(pattern=r"^[a-f0-9]{64}$")]
MAX_PARAMETERS = 2_000_000
ALGORITHM: Literal["dqn-v1"] = "dqn-v1"


class DQNParameters(BaseModel):
    """Every value that shapes the network, its training and its model selection."""

    model_config = ConfigDict(frozen=True, extra="forbid", strict=True)
    hidden_dims: Annotated[tuple[Width, ...], Field(min_length=1, max_length=4)] = (64, 64)
    gamma: Annotated[float, Field(ge=0, lt=1, allow_inf_nan=False)] = 0.95
    learning_rate: Annotated[float, Field(gt=0, le=1, allow_inf_nan=False)] = 5e-4
    batch_size: Annotated[int, Field(ge=1, le=4096)] = 64
    replay_capacity: Annotated[int, Field(ge=1, le=1_000_000)] = 50_000
    warmup_steps: Annotated[int, Field(ge=1, le=1_000_000)] = 1_000
    train_every: Annotated[int, Field(ge=1, le=1_000)] = 1
    target_sync_interval: Annotated[int, Field(ge=1, le=10_000_000)] = 500
    epsilon_start: Unit = 1.0
    epsilon_end: Unit = 0.05
    epsilon_decay_steps: Annotated[int, Field(ge=1, le=100_000_000)] = 10_000
    double_dqn: bool = True
    huber_delta: Annotated[float, Field(gt=0, le=100, allow_inf_nan=False)] = 1.0
    gradient_clip_norm: Annotated[float, Field(gt=0, le=1_000, allow_inf_nan=False)] = 10.0
    episodes: Annotated[int, Field(ge=1, le=1_000_000)] = 500
    evaluation_interval: Annotated[int, Field(ge=1, le=1_000_000)] = 25
    evaluation_episodes: Annotated[int, Field(ge=1, le=10_000)] = 20
    test_episodes: Annotated[int, Field(ge=1, le=100_000)] = 100
    average_window: Annotated[int, Field(ge=1, le=10_000)] = 20
    seed: Annotated[int, Field(ge=0, le=2**32 - 1)] = 42
    device: Annotated[str, Field(pattern=r"^(cpu|cuda(?::[0-9]+)?)$")] = "cpu"

    @model_validator(mode="after")
    def _consistent(self) -> Self:
        if self.epsilon_end > self.epsilon_start:
            raise ValueError("epsilon_end must not exceed epsilon_start")
        if not self.batch_size <= self.warmup_steps <= self.replay_capacity:
            raise ValueError("need batch_size <= warmup_steps <= replay_capacity")
        dims = (OBSERVATION_SIZE, *self.hidden_dims, ACTION_COUNT)
        if sum(left * right + right for left, right in pairwise(dims)) > MAX_PARAMETERS:
            raise ValueError("Q network exceeds the parameter budget")
        return self


class DQNTrainingSummary(BaseModel):
    """How the shipped weights were obtained."""

    model_config = ConfigDict(frozen=True, extra="forbid")
    scenario_kind: Literal["simulated", "historical"]
    environment_sha256: Sha256
    reward_version: Annotated[str, Field(pattern=r"^reward-v1:[a-f0-9]{64}$")]
    episodes: Annotated[int, Field(ge=1, le=1_000_000)]
    steps: Annotated[int, Field(ge=1, le=10**12)]
    updates: Count
    target_syncs: Count
    best_episode: Annotated[int, Field(ge=1, le=1_000_000)]
    best_evaluation_reward: Annotated[float, Field(allow_inf_nan=False)]
    final_epsilon: Unit

    @model_validator(mode="after")
    def _consistent(self) -> Self:
        if self.best_episode > self.episodes or self.target_syncs > self.updates:
            raise ValueError("training summary counts are inconsistent")
        return self


class DQNMetadata(BaseModel):
    """The complete, immutable description of a DQN artifact.

    ``execution`` is fixed to ``recommendation_only``: an artifact cannot declare any
    other mode, so no loaded DQN can claim permission to act.
    """

    model_config = ConfigDict(frozen=True, extra="forbid", hide_input_in_errors=True)
    artifact_format_version: Literal[1] = 1
    model_type: Literal["dqn"] = "dqn"
    model_name: Name
    model_version: Name
    algorithm: Literal["dqn-v1"] = ALGORITHM
    architecture_version: Literal["mlp-relu-linear-v1"] = "mlp-relu-linear-v1"
    execution: Literal["recommendation_only"] = "recommendation_only"
    observation_version: Literal["adis-rl-observation-v1"] = OBSERVATION_VERSION
    preprocessing_version: Literal["dqn-identity-v1"] = PREPROCESSING_VERSION
    observation_fields: tuple[str, ...] = OBSERVATION_FIELDS
    actions: tuple[Decision, ...] = ACTIONS
    trained_at: AwareDatetime
    parameters: DQNParameters
    training: DQNTrainingSummary
    observation_encoding: ObservationEncoding = Field(
        default_factory=ObservationEncoding,
        description="Preprocessing the network was trained with; a runtime must reuse it.",
    )
    torch_version: Annotated[str, Field(min_length=1, max_length=64)]
    numpy_version: Annotated[str, Field(min_length=1, max_length=64)]
    python_version: Annotated[str, Field(min_length=1, max_length=64)]

    @model_validator(mode="after")
    def _consistent(self) -> Self:
        if self.observation_fields != OBSERVATION_FIELDS or self.actions != ACTIONS:
            raise ValueError("observation or action contract differs from this runtime")
        if self.training.episodes != self.parameters.episodes:
            raise ValueError("training summary does not cover the configured episodes")
        if self.trained_at.utcoffset() is None:
            raise ValueError("trained_at must carry a UTC offset")
        return self
