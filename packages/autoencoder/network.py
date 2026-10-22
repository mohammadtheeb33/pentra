"""Small mirrored PyTorch Autoencoder, with explicit device and local random generators."""

import math
from itertools import pairwise
from typing import cast

import torch
from torch import Tensor, nn

from packages.autoencoder.errors import DeviceError
from packages.autoencoder.metadata import AEParameters
from packages.detection.preprocessing import MATRIX_FEATURE_NAMES


def resolve_device(name: str) -> torch.device:
    """Resolve CPU or explicitly configured CUDA; never silently fall back on a failure."""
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
        raise DeviceError("configured Autoencoder device is unavailable or unsupported") from None


class DenseAutoencoder(nn.Module):
    """Schema-derived input/output, ReLU hidden layers and an unconstrained linear output."""

    def __init__(self, parameters: AEParameters, *, width: int = len(MATRIX_FEATURE_NAMES)) -> None:
        super().__init__()
        parameters = AEParameters.model_validate(parameters.model_dump())
        if width <= parameters.latent_dim:
            raise ValueError("the input must be wider than the latent dimension")
        dims = (
            width,
            *parameters.hidden_dims,
            parameters.latent_dim,
            *reversed(parameters.hidden_dims),
            width,
        )
        generator = torch.Generator(device="cpu").manual_seed(parameters.seed)
        layers: list[nn.Module] = []
        for index, (left, right) in enumerate(pairwise(dims)):
            # Meta allocation avoids consuming process-global RNG during nn.Linear init.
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
        self.input_dim = width

    def forward(self, inputs: Tensor) -> Tensor:
        """Reconstruct a finite batch of the exact encoded feature width."""
        if inputs.ndim != 2 or inputs.shape[1] != self.input_dim:
            raise ValueError("Autoencoder input shape does not match the feature schema")
        return cast(Tensor, self.layers(inputs))


def reconstruction_errors(inputs: Tensor, reconstructed: Tensor) -> Tensor:
    """Per-row MSE in normalized space; float64 accumulation avoids float32 overflow."""
    if reconstructed.shape != inputs.shape or inputs.ndim != 2:
        raise ValueError("Autoencoder reconstruction shape mismatch")
    if not torch.isfinite(inputs).all() or not torch.isfinite(reconstructed).all():
        raise ValueError("non-finite Autoencoder input or reconstruction")
    return torch.mean((inputs.double() - reconstructed.double()).square(), dim=1)
