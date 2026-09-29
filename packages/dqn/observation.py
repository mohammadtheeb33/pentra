"""Build a DQN observation from runtime facts, exactly as the offline environment does.

The training environment (``ml.rl``) encodes each step into the 16 components of
:data:`~packages.dqn.contract.OBSERVATION_FIELDS`. A service must never import ``ml``, so
the encoding is restated here. Its parameters (rate caps, pressure window and capacity,
action impacts) travel inside every DQN artifact as :class:`ObservationEncoding`, so a
runtime reproduces the preprocessing the network was trained with. A unit test checks
this encoder against the environment's on random inputs.
"""

import math
from collections.abc import Sequence
from itertools import pairwise
from typing import Annotated, Final, Self

import numpy as np
import numpy.typing as npt
from pydantic import BaseModel, ConfigDict, Field, StrictBool, model_validator

from packages.config import AssetCriticalityLevel
from packages.dqn.contract import ACTIONS, OBSERVATION_SIZE
from packages.response import CRITICALITY_LEVELS, DECISIONS, Decision

Cap = Annotated[float, Field(strict=True, gt=0, le=1e9, allow_inf_nan=False)]
Unit = Annotated[float, Field(strict=True, ge=0, le=1, allow_inf_nan=False)]
Rate = Annotated[float, Field(strict=True, ge=0, le=1e9, allow_inf_nan=False)]

DEFAULT_IMPACTS: Final[dict[Decision, float]] = {
    "no_action": 0.0,
    "monitor": 0.05,
    "alert": 0.1,
    "rate_limit": 0.3,
    "deploy_honeypot": 0.45,
    "block": 0.6,
    "isolate": 1.0,
}


class ObservationEncoding(BaseModel):
    """The preprocessing parameters a DQN was trained with (defaults: the environment's)."""

    model_config = ConfigDict(frozen=True, extra="forbid")
    failed_login_rate_cap: Cap = 1_000.0
    connection_rate_cap: Cap = 10_000.0
    event_rate_cap: Cap = 10_000.0
    pressure_window: Annotated[int, Field(strict=True, ge=1, le=10_000)] = 5
    pressure_capacity: Cap = 2.0
    impacts: dict[Decision, Unit] = Field(default_factory=lambda: dict(DEFAULT_IMPACTS))

    @model_validator(mode="after")
    def _impacts(self) -> Self:
        if set(self.impacts) != set(DECISIONS):
            raise ValueError("impacts must cover every action")
        ladder = [self.impacts[action] for action in DECISIONS]
        if any(lower > upper for lower, upper in pairwise(ladder)):
            raise ValueError("impacts must not decrease along the disruption order")
        return self


class ObservationInputs(BaseModel):
    """The runtime facts one observation is built from.

    ``recent_responses`` are the policy's own previous responses for the host, oldest
    first; the last one is the previous response, and the last ``pressure_window`` of
    them make up the resource pressure.
    """

    model_config = ConfigDict(frozen=True, extra="forbid")
    anomaly_score: Unit
    confidence: Unit
    known_threat: StrictBool
    asset_criticality: AssetCriticalityLevel
    failed_login_rate: Rate
    connection_rate: Rate
    event_rate: Rate
    response_success_rate: Unit
    base_pressure: Unit = 0.0
    recent_responses: Annotated[tuple[Decision, ...], Field(max_length=10_000)] = ()


def _log_scaled(rate: float, cap: float) -> float:
    return min(1.0, math.log1p(rate) / math.log1p(cap))


def resource_pressure(
    recent: Sequence[Decision], base_pressure: float, encoding: ObservationEncoding
) -> float:
    """``min(1, base + Σ impact of the last window responses / capacity)``."""
    window = list(recent)[-encoding.pressure_window :]
    load = math.fsum(encoding.impacts[action] for action in window) / encoding.pressure_capacity
    return min(1.0, base_pressure + load)


def encode(inputs: ObservationInputs, encoding: ObservationEncoding) -> npt.NDArray[np.float32]:
    """The 16-component observation of ``inputs``, each component in ``[0, 1]``."""
    vector = np.zeros(OBSERVATION_SIZE, dtype=np.float32)
    vector[0] = inputs.anomaly_score
    vector[1] = inputs.confidence
    vector[2] = 1.0 if inputs.known_threat else 0.0
    vector[3] = CRITICALITY_LEVELS.index(inputs.asset_criticality) / (len(CRITICALITY_LEVELS) - 1)
    vector[4] = _log_scaled(inputs.failed_login_rate, encoding.failed_login_rate_cap)
    vector[5] = _log_scaled(inputs.connection_rate, encoding.connection_rate_cap)
    vector[6] = _log_scaled(inputs.event_rate, encoding.event_rate_cap)
    vector[7] = inputs.response_success_rate
    vector[8] = resource_pressure(inputs.recent_responses, inputs.base_pressure, encoding)
    if inputs.recent_responses:
        vector[9 + ACTIONS.index(inputs.recent_responses[-1])] = 1.0
    return vector
