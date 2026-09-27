"""Feature set extraction: binds each catalog feature to its function and window."""

from collections.abc import Callable, Iterable, Mapping
from datetime import timedelta
from types import MappingProxyType
from typing import Final

from packages.events.canonical import CanonicalEvent
from packages.features import functions
from packages.features.catalog import FEATURE_CATALOG, FEATURE_SET_VERSION, MAX_AGGREGATION_WINDOW
from packages.features.observation import ObservationPoint, window_events
from packages.features.spec import FeatureSpec
from packages.features.vector import FeatureVector

type WindowedFeatureFunction = Callable[
    [Iterable[CanonicalEvent], ObservationPoint, timedelta], int | float
]
type CalendarFeatureFunction = Callable[[ObservationPoint], int]

WINDOWED_FUNCTIONS: Final[Mapping[str, WindowedFeatureFunction]] = MappingProxyType(
    {
        "failed_logins_1m": functions.failed_logins,
        "failed_logins_5m": functions.failed_logins,
        "successful_logins_5m": functions.successful_logins,
        "unique_source_ips_5m": functions.unique_source_ips,
        "unique_destination_ports_5m": functions.unique_destination_ports,
        "connection_count_1m": functions.connection_count,
        "connection_count_5m": functions.connection_count,
        "bytes_sent_5m": functions.bytes_sent,
        "bytes_received_5m": functions.bytes_received,
        "process_spawn_count_5m": functions.process_spawn_count,
        "unique_processes_5m": functions.unique_processes,
        "event_rate": functions.event_rate,
    }
)
"""Windowed features by name; the window comes from the feature's spec."""

CALENDAR_FUNCTIONS: Final[Mapping[str, CalendarFeatureFunction]] = MappingProxyType(
    {"hour_of_day": functions.hour_of_day, "day_of_week": functions.day_of_week}
)
"""Calendar features by name."""


def compute_feature(
    spec: FeatureSpec, events: Iterable[CanonicalEvent], at: ObservationPoint
) -> int | float:
    """Compute one catalog feature for ``at``, with the window its spec defines.

    Raises:
        KeyError: When ``spec`` is not a feature of the catalog.
    """
    if spec.aggregation_window is None:
        return CALENDAR_FUNCTIONS[spec.name](at)
    return WINDOWED_FUNCTIONS[spec.name](events, at, spec.aggregation_window)


def extract_feature_vector(events: Iterable[CanonicalEvent], at: ObservationPoint) -> FeatureVector:
    """Compute the whole feature set for ``at`` from ``events``.

    ``events`` may hold any events: other hosts', duplicates, and events after ``as_of``
    or received after ``known_at`` are ignored, so passing more history than needed never
    changes the result. The events read are those in the longest window
    (``MAX_AGGREGATION_WINDOW``).
    """
    relevant = tuple(window_events(events, at, MAX_AGGREGATION_WINDOW))
    values = {spec.name: compute_feature(spec, relevant, at) for spec in FEATURE_CATALOG}
    return FeatureVector.model_validate(
        {
            "feature_set_version": FEATURE_SET_VERSION,
            "host_id": at.host_id,
            "as_of": at.as_of,
            "known_at": at.known_at,
            **values,
        }
    )
