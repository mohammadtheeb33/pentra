"""Behavioral feature extraction, shared by the online detector and offline training.

Features are computed per host, as of an :class:`ObservationPoint`, by pure functions
that only read events that existed and were known at that point. The feature set is a
versioned contract (``FEATURE_SET_VERSION``). :class:`HostFeatureState` computes the same
values incrementally for streams, and :class:`EventFeatureVector` is the stored and
streamed form of one event's vector. See docs/FEATURES.md.
"""

from packages.features.catalog import (
    CONTEXT_FEATURES,
    FEATURE_CATALOG,
    FEATURE_CATALOG_V2,
    FEATURE_CATALOG_V3,
    FEATURE_CATALOGS,
    FEATURE_NAMES,
    FEATURE_NAMES_V2,
    FEATURE_SET_V2,
    FEATURE_SET_V3,
    FEATURE_SET_VERSION,
    FEATURE_SET_VERSIONS,
    FEATURES_BY_NAME,
    FEATURES_BY_NAME_V2,
    FEATURES_BY_NAME_V3,
    FIVE_MINUTES,
    FLOW_CONTEXT_FEATURES,
    MAX_AGGREGATION_WINDOW,
    ONE_MINUTE,
    feature_catalog,
    feature_names,
)
from packages.features.extractor import compute_feature, extract_feature_vector
from packages.features.functions import (
    bytes_received,
    bytes_sent,
    connection_count,
    day_of_week,
    event_rate,
    failed_logins,
    hour_of_day,
    process_spawn_count,
    successful_logins,
    unique_destination_ports,
    unique_processes,
    unique_source_ips,
)
from packages.features.observation import ObservationPoint, event_time, is_visible, window_events
from packages.features.record import (
    FEATURE_VECTOR_EVENT_TYPE,
    SUPPORTED_FEATURE_SCHEMA_VERSIONS,
    EventFeatureVector,
    FeatureVectorError,
    feature_vector_id,
)
from packages.features.rolling import (
    Admission,
    EventRecord,
    HostFeatureState,
    IncompleteHistoryError,
)
from packages.features.spec import DefaultBehavior, FeatureSpec, FeatureType
from packages.features.vector import FeatureVector, FeatureVectorV2, FeatureVectorV3, vector_type

__all__ = [
    "CONTEXT_FEATURES",
    "FEATURES_BY_NAME",
    "FEATURES_BY_NAME_V2",
    "FEATURES_BY_NAME_V3",
    "FEATURE_CATALOG",
    "FEATURE_CATALOGS",
    "FEATURE_CATALOG_V2",
    "FEATURE_CATALOG_V3",
    "FEATURE_NAMES",
    "FEATURE_NAMES_V2",
    "FEATURE_SET_V2",
    "FEATURE_SET_V3",
    "FEATURE_SET_VERSION",
    "FEATURE_SET_VERSIONS",
    "FEATURE_VECTOR_EVENT_TYPE",
    "FIVE_MINUTES",
    "FLOW_CONTEXT_FEATURES",
    "MAX_AGGREGATION_WINDOW",
    "ONE_MINUTE",
    "SUPPORTED_FEATURE_SCHEMA_VERSIONS",
    "Admission",
    "DefaultBehavior",
    "EventFeatureVector",
    "EventRecord",
    "FeatureSpec",
    "FeatureType",
    "FeatureVector",
    "FeatureVectorError",
    "FeatureVectorV2",
    "FeatureVectorV3",
    "HostFeatureState",
    "IncompleteHistoryError",
    "ObservationPoint",
    "bytes_received",
    "bytes_sent",
    "compute_feature",
    "connection_count",
    "day_of_week",
    "event_rate",
    "event_time",
    "extract_feature_vector",
    "failed_logins",
    "feature_catalog",
    "feature_names",
    "feature_vector_id",
    "hour_of_day",
    "is_visible",
    "process_spawn_count",
    "successful_logins",
    "unique_destination_ports",
    "unique_processes",
    "unique_source_ips",
    "vector_type",
    "window_events",
]
