"""Value-free threat errors: messages name no identifiers or payload values."""


class ThreatError(Exception):
    """Base class of threat failures."""


class ThreatNotFoundError(ThreatError):
    """No threat has the requested id."""


class ThreatEventNotFoundError(ThreatError):
    """A security event to link is not stored (never ingested, or removed by retention)."""


class ThreatIntegrityError(ThreatError):
    """The request would make the threat inconsistent with its stored events."""
