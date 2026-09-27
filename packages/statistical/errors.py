"""Value-free baseline failures, distinct from invalid current feature input."""

from packages.detection.errors import DetectionError


class BaselineError(DetectionError):
    """Historical data cannot safely produce a baseline; never fabricate a normal score."""


class BaselineUnavailableError(BaselineError):
    """Database unavailable or the published current vector is not committed yet; retry."""


class BaselineIntegrityError(BaselineError):
    """Stored history or its source provenance is invalid; stop with offsets uncommitted."""
