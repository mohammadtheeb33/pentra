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


class SourceNotCommittedError(FusionError):
    """The input's source event or feature vector never became visible within the bound.

    Permanent for this input: it is quarantined instead of blocking its partition.
    """


class TransientRetryExhaustedError(FusionError):
    """A dependency stayed unavailable for the bounded retry budget.

    The input is left uncommitted (replayable); the worker stops for its supervisor.
    """


class ScoreHistoryUnavailableError(FusionError):
    """The host's earlier final scores cannot be read now (database outage); retry.

    Never converted into base thresholds: a level is computed only from the real history.
    """


class ScoreHistoryIntegrityError(FusionError):
    """A stored earlier final score is invalid. Input-scoped: the input is quarantined."""


class NoveltyBaselineError(FusionError):
    """The novelty baseline is missing, invalid, or not the one the operator approved.

    Raised at startup only: ``weighted-mean-v5`` never runs on an unapproved baseline.
    """
