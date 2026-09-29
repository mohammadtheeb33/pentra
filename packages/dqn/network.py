"""The Q network: observation contract in, one Q-value per action out."""

import math
from itertools import pairwise
from typing import Final, cast

import torch
from torch import Tensor, nn

from packages.dqn.contract import ACTION_COUNT, ACTIONS, OBSERVATION_SIZE
from packages.dqn.errors import DQNCompatibilityError, DQNInputError
from packages.dqn.metadata import DQNParameters
from packages.response import disruption_rank

_DISRUPTION: Final[tuple[int, ...]] = tuple(disruption_rank(action) for action in ACTIONS)


def resolve_device(name: str) -> torch.device:
    """CPU or an explicitly configured, available CUDA device; never a silent fallback.

    Raises:
        DQNCompatibilityError: The device is unsupported or unavailable.
    """
    try:
        device = torch.device(name)
        if device.type not in ("cpu", "cuda"):
            raise ValueError("unsupported device")
        if device.type == "cuda" and (
            not torch.cuda.is_available()
            or (device.index is not None and device.index >= torch.cuda.device_count())
        ):
            raise ValueError("CUDA unavailable")
        return device
    except (RuntimeError, ValueError):
        raise DQNCompatibilityError("configured DQN device is unavailable or unsupported") from None


class QNetwork(nn.Module):
    """A ReLU multilayer perceptron with a linear output layer.

    Initialization uses a local generator seeded from ``parameters.seed``, so two
    networks built from the same parameters are identical and no process-global random
    state is consumed.
    """

    def __init__(self, parameters: DQNParameters) -> None:
        super().__init__()
        parameters = DQNParameters.model_validate(parameters.model_dump())
        dims = (OBSERVATION_SIZE, *parameters.hidden_dims, ACTION_COUNT)
        generator = torch.Generator(device="cpu").manual_seed(parameters.seed)
        layers: list[nn.Module] = []
        for index, (left, right) in enumerate(pairwise(dims)):
            linear = nn.Linear(left, right, device="meta", dtype=torch.float32).to_empty(
                device="cpu"
            )
            nn.init.kaiming_uniform_(linear.weight, a=math.sqrt(5), generator=generator)
            nn.init.uniform_(
                linear.bias, -1 / math.sqrt(left), 1 / math.sqrt(left), generator=generator
            )
            layers.append(linear)
            if index < len(dims) - 2:
                layers.append(nn.ReLU())
        self.layers = nn.Sequential(*layers)

    def forward(self, observations: Tensor) -> Tensor:
        """Q-values ``(batch, actions)`` for a ``(batch, observation size)`` batch.

        Raises:
            DQNInputError: The batch has the wrong shape.
        """
        if observations.ndim != 2 or observations.shape[1] != OBSERVATION_SIZE:
            raise DQNInputError("observation batch does not match the observation contract")
        return cast(Tensor, self.layers(observations))


def greedy_actions(q_values: Tensor) -> Tensor:
    """The best action per row; exact ties go to the least disruptive action.

    Raises:
        DQNInputError: ``q_values`` is not a ``(batch, actions)`` tensor.
    """
    if q_values.ndim != 2 or q_values.shape[1] != ACTION_COUNT:
        raise DQNInputError("Q-value batch does not match the action contract")
    best = q_values.max(dim=1, keepdim=True).values
    ranks = torch.tensor(_DISRUPTION, device=q_values.device).expand_as(q_values)
    return torch.where(q_values == best, ranks, ACTION_COUNT).argmin(dim=1)
