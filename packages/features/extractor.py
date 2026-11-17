"""Feature set extraction: binds each catalog feature to its function and window."""

from collections.abc import Callable, Iterable, Mapping
from datetime import timedelta
from types import MappingProxyType
from typing import Final

from packages.events.canonical import CanonicalEvent
from packages.features import functions
from packages.features.catalog import FEATURE_SET_VERSION, MAX_AGGREGATION_WINDOW, feature_catalog
from packages.features.observation import ObservationPoint, window_events
from packages.features.spec import FeatureSpec
from packages.features.vector import FeatureVector, vector_type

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
        "failed_logins_external_5m": functions.failed_logins_external,
        "failed_login_usernames_5m": functions.failed_login_usernames,
        "login_failure_ratio_5m": functions.login_failure_ratio,
        "external_connection_count_5m": functions.external_connection_count,
        "external_inbound_ports_5m": functions.external_inbound_ports,
        "external_bytes_sent_5m": functions.external_bytes_sent,
        "unique_destination_ips_5m": functions.unique_destination_ips,
        "dominant_signature_connections_1m": functions.dominant_signature_connections,
        "signature_count_1m": functions.signature_connections,
        "service_count_1m": functions.service_connections,
        "source_rate_1m": functions.source_rate,
        "source_ports_1m": functions.source_ports,
        "source_hosts_1m": functions.source_hosts,
        "destination_sources_1m": functions.destination_sources,
        "unique_destination_ports_1m": functions.unique_destination_ports,
        "unique_destination_ips_1m": functions.unique_destination_ips,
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


def extract_feature_vector(
    events: Iterable[CanonicalEvent],
    at: ObservationPoint,
    *,
    feature_set_version: str = FEATURE_SET_VERSION,
) -> FeatureVector:
    """Compute the whole feature set ``feature_set_version`` for ``at`` from ``events``.

    ``events`` may hold any events: other hosts', duplicates, and events after ``as_of``
    or received after ``known_at`` are ignored, so passing more history than needed never
    changes the result. The events read are those in the longest window
    (``MAX_AGGREGATION_WINDOW``).
    """
    relevant = tuple(window_events(events, at, MAX_AGGREGATION_WINDOW))
    catalog = feature_catalog(feature_set_version)
    values = {spec.name: compute_feature(spec, relevant, at) for spec in catalog}
    return vector_type(feature_set_version).model_validate(
        {
            "feature_set_version": feature_set_version,
            "host_id": at.host_id,
            "as_of": at.as_of,
            "known_at": at.known_at,
            **values,
        }
    )
