"""Explicit, value-free Autoencoder execution failures."""

from packages.detection.errors import DetectionError


class DeviceError(DetectionError):
    """The configured device is unavailable or could not execute the model."""


class TrainingError(DetectionError):
    """Training or validation failed; no usable model score may be fabricated."""
