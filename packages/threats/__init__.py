"""Threats: security events grouped into one assessed, tracked incident.

A threat starts from its first stored security event and may gather more events (a
security event may also belong to several threats). This package holds the shared
contracts (statuses, severities, request and response schemas, cursors, errors) used
by the repository (``packages.database.repositories.ThreatRepository``), the future
immune engine and the future dashboard API. Persistence: ``adis.threats`` and
``adis.threat_events``. See docs/THREATS.md.
"""

from packages.threats.errors import (
    ThreatError,
    ThreatEventNotFoundError,
    ThreatIntegrityError,
    ThreatNotFoundError,
)
from packages.threats.pagination import InvalidCursorError, PageCursor
from packages.threats.schemas import (
    MAX_EVENTS_PER_REQUEST,
    MAX_METADATA_BYTES,
    MAX_METADATA_KEYS,
    THREAT_TYPE_PATTERN,
    Threat,
    ThreatCreate,
    ThreatEventsAdd,
    ThreatEventsPage,
    ThreatPage,
    ThreatSeverity,
    ThreatStatus,
    ThreatStatusUpdate,
    ThreatUpdate,
)

__all__ = [
    "MAX_EVENTS_PER_REQUEST",
    "MAX_METADATA_BYTES",
    "MAX_METADATA_KEYS",
    "THREAT_TYPE_PATTERN",
    "InvalidCursorError",
    "PageCursor",
    "Threat",
    "ThreatCreate",
    "ThreatError",
    "ThreatEventNotFoundError",
    "ThreatEventsAdd",
    "ThreatEventsPage",
    "ThreatIntegrityError",
    "ThreatNotFoundError",
    "ThreatPage",
    "ThreatSeverity",
    "ThreatStatus",
    "ThreatStatusUpdate",
    "ThreatUpdate",
]
