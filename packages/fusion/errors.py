"""Explicit failures; valid telemetry is never discarded for fusion/model failures."""

from packages.detection.errors import DetectionError


class FusionError(DetectionError):
    """Fusion cannot produce or deliver an authoritative result."""


class DetectorUnavailableError(FusionError):
    """Required signals are absent or have no positive effective weight."""


class InvalidDetectorResultError(FusionError):
    """An upstream result violates its score, identity or version contract."""


class FusionPersistenceError(FusionError):
    """Persisted state disagrees with its canonical input or immutable result."""


class FeatureNotCommittedError(FusionError):
    """Feature publication preceded its database commit; retry without acknowledging."""
