"""Recommendation-only DQN inference.

:class:`DQNPolicy` maps one observation to a :class:`DQNRecommendation`: the greedy
decision, every action's Q-value and the margin to the runner-up. It has no method that
acts, imports nothing that could, and every recommendation carries
``execution="recommendation_only"``. Executing a recommendation would be the response
engine's separate responsibility, behind ``DRY_RUN`` and the lab allowlist.
"""

import hashlib
from typing import Annotated, Literal, Self

import numpy as np
import numpy.typing as npt
import torch
from pydantic import BaseModel, ConfigDict, Field, model_validator

from packages.dqn.contract import ACTION_COUNT, ACTIONS, OBSERVATION_SIZE
from packages.dqn.errors import DQNInputError
from packages.dqn.metadata import DQNMetadata
from packages.dqn.network import QNetwork, greedy_actions, resolve_device
from packages.dqn.weights import copy_state, dump_weights
from packages.response import DISRUPTIVE_DECISIONS, Decision

MAX_BATCH = 4_096


class DQNRecommendation(BaseModel):
    """A learned policy's advice for one observation. Nothing is executed.

    ``q_values`` explain the choice: the decision has the highest estimated return,
    ``margin`` is its lead over the runner-up, and exact ties go to the least
    disruptive action. ``disruptive`` marks decisions that would change hosts or the
    network if they were ever executed.
    """

    model_config = ConfigDict(frozen=True, extra="forbid")
    decision: Decision
    action_index: Annotated[int, Field(ge=0, lt=ACTION_COUNT)]
    q_values: dict[Decision, Annotated[float, Field(allow_inf_nan=False)]]
    margin: Annotated[float, Field(ge=0, allow_inf_nan=False)]
    disruptive: bool
    execution: Literal["recommendation_only"] = "recommendation_only"
    algorithm: Literal["dqn-v1"]
    policy_version: str
    observation_version: str

    @model_validator(mode="after")
    def _consistent(self) -> Self:
        if self.decision != ACTIONS[self.action_index] or set(self.q_values) != set(ACTIONS):
            raise ValueError("decision, index and Q-values disagree")
        if self.disruptive != (self.decision in DISRUPTIVE_DECISIONS):
            raise ValueError("disruptive must be true exactly for block, isolate, deploy_honeypot")
        return self


class DQNPolicy:
    """A loaded Q network and its manifest, frozen for inference."""

    def __init__(self, network: QNetwork, metadata: DQNMetadata) -> None:
        self._metadata = DQNMetadata.model_validate(metadata.model_dump())
        self._device = resolve_device(self._metadata.parameters.device)
        state = copy_state(network.state_dict())
        self._weights = dump_weights(state)
        self._network = QNetwork(self._metadata.parameters)
        self._network.load_state_dict(state, strict=True)
        self._network.to(self._device).eval().requires_grad_(False)
        self._weights_sha256 = hashlib.sha256(self._weights).hexdigest()

    @property
    def metadata(self) -> DQNMetadata:
        """The artifact manifest."""
        return self._metadata

    @property
    def weights(self) -> bytes:
        """The serialized CPU state_dict (a copy of the loaded weights)."""
        return self._weights

    @property
    def weights_sha256(self) -> str:
        """SHA-256 of :attr:`weights`."""
        return self._weights_sha256

    @property
    def policy_version(self) -> str:
        """``dqn-v1:<model name>:<model version>:<weights SHA-256>``."""
        metadata = self._metadata
        return f"{metadata.algorithm}:{metadata.model_name}:{metadata.model_version}:" + (
            self._weights_sha256
        )

    def q_values(self, observations: npt.ArrayLike) -> npt.NDArray[np.float64]:
        """Q-values ``(batch, actions)`` for a batch of observations.

        Raises:
            DQNInputError: Not a ``(batch, 16)`` array of finite values in ``[0, 1]``, or
                more than :data:`MAX_BATCH` rows.
        """
        try:
            batch = np.asarray(observations, dtype=np.float32)
        except (TypeError, ValueError):
            raise DQNInputError("observations must be numeric") from None
        if (
            batch.ndim != 2
            or batch.shape[1] != OBSERVATION_SIZE
            or not 1 <= batch.shape[0] <= MAX_BATCH
            or not np.isfinite(batch).all()
            or (batch < 0).any()
            or (batch > 1).any()
        ):
            raise DQNInputError("observations do not match the observation contract")
        with torch.inference_mode():
            values = self._network(torch.from_numpy(batch).to(self._device))
        result: npt.NDArray[np.float64] = values.double().cpu().numpy()
        if not np.isfinite(result).all():
            raise DQNInputError("the network produced non-finite Q-values")
        return result

    def recommend(self, observation: npt.ArrayLike) -> DQNRecommendation:
        """The greedy recommendation for one observation.

        Raises:
            DQNInputError: The observation does not match the contract.
        """
        row = np.asarray(observation, dtype=np.float32)
        if row.shape != (OBSERVATION_SIZE,):
            raise DQNInputError("an observation has exactly 16 components")
        values = self.q_values(row[np.newaxis, :])
        index = int(greedy_actions(torch.from_numpy(values))[0])
        first, second = sorted((float(value) for value in values[0]), reverse=True)[:2]
        return DQNRecommendation(
            decision=ACTIONS[index],
            action_index=index,
            q_values={
                action: float(value) for action, value in zip(ACTIONS, values[0], strict=True)
            },
            margin=first - second,
            disruptive=ACTIONS[index] in DISRUPTIVE_DECISIONS,
            algorithm=self._metadata.algorithm,
            policy_version=self.policy_version,
            observation_version=self._metadata.observation_version,
        )
