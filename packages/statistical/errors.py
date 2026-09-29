"""Value-free baseline failures, distinct from invalid current feature input."""

from packages.detection.errors import DetectionError


class BaselineError(DetectionError):
    """Historical data cannot safely produce a baseline; never fabricate a normal score."""


class BaselineUnavailableError(BaselineError):
    """Database unavailable or the published current vector is not committed yet; retry."""


class BaselineSourceNotCommittedError(BaselineUnavailableError):
    """The published current vector is not committed (yet) or no longer retained.

    Retried like any unavailability, but only for a bounded time: a vector that never
    becomes visible (retention, a forged or foreign message) must not block its partition.
    """


class BaselineIntegrityError(BaselineError):
    """Stored history, its source provenance or the input's agreement with it is invalid.

    Input-scoped: the affected input is quarantined, never scored and never retried.
    """
