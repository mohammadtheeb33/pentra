"""Feature sets 1.0, 2.0 and 3.0: the behavioral features ADIS extracts per host.

The catalog is a versioned contract, like the canonical event schema. A model trained on
one feature set must only ever receive vectors of that set, so any change to a feature's
meaning, window, type or default, and any added, removed or reordered feature, requires a
new ``FEATURE_SET_VERSION``.

Aggregation windows are part of that contract (the names carry them), not tunable
settings: two deployments must never produce different values under one name.
"""

from collections.abc import Mapping
from datetime import timedelta
from types import MappingProxyType
from typing import Final

from packages.events.canonical import EventCategory
from packages.features.spec import DefaultBehavior, FeatureSpec, FeatureType

FEATURE_SET_VERSION: Final = "1.0"
"""The default feature set; every name below without a version suffix belongs to it."""
FEATURE_SET_V2: Final = "2.0"
"""Feature set 2.0: the features of 1.0, in their order, then seven context features."""

ONE_MINUTE: Final = timedelta(minutes=1)
FIVE_MINUTES: Final = timedelta(minutes=5)

_AUTHENTICATION: Final = (EventCategory.AUTHENTICATION,)
_NETWORK: Final = (EventCategory.NETWORK,)
_PROCESS: Final = (EventCategory.PROCESS,)
_LOGIN_AND_NETWORK: Final = (EventCategory.AUTHENTICATION, EventCategory.NETWORK)
_EVERY_CATEGORY: Final = tuple(EventCategory)

_LOGIN: Final = "authentication events of type authentication.login (or a subtype)"
_CONNECTIONS: Final = (
    "connections (network events of type network.flow or network.connection_opened, or a subtype)"
)


_EXTERNAL: Final = (
    "External addresses are all but 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, "
    "100.64.0.0/10, 127.0.0.0/8, 169.254.0.0/16, ::1, fe80::/10 and fc00::/7"
)


def _windowed(
    name: str,
    feature_type: FeatureType,
    window: timedelta,
    *,
    unit: str,
    sources: tuple[EventCategory, ...],
    description: str,
    maximum: int | None = None,
) -> FeatureSpec:
    return FeatureSpec(
        name=name,
        type=feature_type,
        description=description,
        aggregation_window=window,
        default_behavior=DefaultBehavior.ZERO_WHEN_EMPTY,
        default_value=feature_type.value_type(0),
        unit=unit,
        source_categories=sources,
        maximum=maximum,
    )


def _calendar(name: str, *, maximum: int, unit: str, description: str) -> FeatureSpec:
    return FeatureSpec(
        name=name,
        type=FeatureType.CYCLIC,
        description=description,
        aggregation_window=None,
        default_behavior=DefaultBehavior.ALWAYS_DEFINED,
        default_value=None,
        unit=unit,
        source_categories=(),
        maximum=maximum,
    )


FEATURE_CATALOG: Final[tuple[FeatureSpec, ...]] = (
    _windowed(
        "failed_logins_1m",
        FeatureType.COUNT,
        ONE_MINUTE,
        unit="login attempts",
        sources=_AUTHENTICATION,
        description=f"Failed login attempts on the host in the last minute: {_LOGIN} "
        "with success=false.",
    ),
    _windowed(
        "failed_logins_5m",
        FeatureType.COUNT,
        FIVE_MINUTES,
        unit="login attempts",
        sources=_AUTHENTICATION,
        description=f"Failed login attempts on the host in the last 5 minutes: {_LOGIN} "
        "with success=false.",
    ),
    _windowed(
        "successful_logins_5m",
        FeatureType.COUNT,
        FIVE_MINUTES,
        unit="login attempts",
        sources=_AUTHENTICATION,
        description=f"Successful login attempts on the host in the last 5 minutes: {_LOGIN} "
        "with success=true.",
    ),
    _windowed(
        "unique_source_ips_5m",
        FeatureType.DISTINCT_COUNT,
        FIVE_MINUTES,
        unit="IP addresses",
        sources=_LOGIN_AND_NETWORK,
        description="Distinct src_ip values among the host's login attempts and connections "
        "in the last 5 minutes. Login attempts without src_ip are skipped.",
    ),
    _windowed(
        "unique_destination_ports_5m",
        FeatureType.DISTINCT_COUNT,
        FIVE_MINUTES,
        unit="ports",
        sources=_NETWORK,
        description="Distinct (protocol, dst_port) pairs among the host's connections in the "
        "last 5 minutes. Connections without ports (ICMP and other portless protocols) are "
        "skipped.",
    ),
    _windowed(
        "connection_count_1m",
        FeatureType.COUNT,
        ONE_MINUTE,
        unit="connections",
        sources=_NETWORK,
        description=f"The host's {_CONNECTIONS} in the last minute.",
    ),
    _windowed(
        "connection_count_5m",
        FeatureType.COUNT,
        FIVE_MINUTES,
        unit="connections",
        sources=_NETWORK,
        description=f"The host's {_CONNECTIONS} in the last 5 minutes.",
    ),
    _windowed(
        "bytes_sent_5m",
        FeatureType.SUM,
        FIVE_MINUTES,
        unit="bytes",
        sources=_NETWORK,
        description="Sum of bytes_sent over the host's connections in the last 5 minutes. "
        "bytes_sent counts bytes from each flow's source, which may be the host or its peer. "
        "Connections without the counter are skipped.",
    ),
    _windowed(
        "bytes_received_5m",
        FeatureType.SUM,
        FIVE_MINUTES,
        unit="bytes",
        sources=_NETWORK,
        description="Sum of bytes_received over the host's connections in the last 5 minutes. "
        "bytes_received counts bytes to each flow's source, which may be the host or its "
        "peer. Connections without the counter are skipped.",
    ),
    _windowed(
        "process_spawn_count_5m",
        FeatureType.COUNT,
        FIVE_MINUTES,
        unit="processes",
        sources=_PROCESS,
        description="Processes started on the host in the last 5 minutes: process events of "
        "type process.started (or a subtype).",
    ),
    _windowed(
        "unique_processes_5m",
        FeatureType.DISTINCT_COUNT,
        FIVE_MINUTES,
        unit="process names",
        sources=_PROCESS,
        description="Distinct process_name values (exact, case-sensitive) among the host's "
        "process events of any type in the last 5 minutes.",
    ),
    _windowed(
        "event_rate",
        FeatureType.RATE,
        FIVE_MINUTES,
        unit="events/min",
        sources=_EVERY_CATEGORY,
        description="The host's canonical events of every category per minute, averaged over "
        "the last 5 minutes.",
    ),
    _calendar(
        "hour_of_day",
        maximum=23,
        unit="hour (UTC)",
        description="Hour of the observation time in UTC, 0 to 23.",
    ),
    _calendar(
        "day_of_week",
        maximum=6,
        unit="day (Monday=0, UTC)",
        description="Day of the week of the observation time in UTC, Monday=0 to Sunday=6.",
    ),
)
"""Every feature of the set, in vector order."""

FEATURE_NAMES: Final[tuple[str, ...]] = tuple(spec.name for spec in FEATURE_CATALOG)
"""Feature names in vector order."""

FEATURES_BY_NAME: Final[Mapping[str, FeatureSpec]] = MappingProxyType(
    {spec.name: spec for spec in FEATURE_CATALOG}
)

MAX_AGGREGATION_WINDOW: Final = max(
    spec.aggregation_window for spec in FEATURE_CATALOG if spec.aggregation_window is not None
)
"""How much event history a vector needs: the longest window."""


CONTEXT_FEATURES: Final[tuple[FeatureSpec, ...]] = (
    _windowed(
        "failed_logins_external_5m",
        FeatureType.COUNT,
        FIVE_MINUTES,
        unit="login attempts",
        sources=_AUTHENTICATION,
        description=f"Failed login attempts on the host in the last 5 minutes whose src_ip is "
        f"external: {_LOGIN} with success=false. {_EXTERNAL}.",
    ),
    _windowed(
        "failed_login_usernames_5m",
        FeatureType.DISTINCT_COUNT,
        FIVE_MINUTES,
        unit="usernames",
        sources=_AUTHENTICATION,
        description=f"Distinct username values among the failed login attempts ({_LOGIN} with "
        "success=false) of the last 5 minutes. Attempts without a username are skipped.",
    ),
    _windowed(
        "login_failure_ratio_5m",
        FeatureType.RATIO,
        FIVE_MINUTES,
        unit="share of login attempts",
        sources=_AUTHENTICATION,
        description="Failed login attempts divided by all login attempts of the last 5 "
        "minutes; 0 when there was none.",
        maximum=1,
    ),
    _windowed(
        "external_connection_count_5m",
        FeatureType.COUNT,
        FIVE_MINUTES,
        unit="connections",
        sources=_NETWORK,
        description=f"The host's {_CONNECTIONS} in the last 5 minutes whose src_ip or dst_ip is "
        f"external. {_EXTERNAL}.",
    ),
    _windowed(
        "external_inbound_ports_5m",
        FeatureType.DISTINCT_COUNT,
        FIVE_MINUTES,
        unit="ports",
        sources=_NETWORK,
        description="Distinct (protocol, dst_port) pairs of the host's connections in the last "
        f"5 minutes whose src_ip is external. Connections without ports are skipped. "
        f"{_EXTERNAL}.",
    ),
    _windowed(
        "external_bytes_sent_5m",
        FeatureType.SUM,
        FIVE_MINUTES,
        unit="bytes",
        sources=_NETWORK,
        description="Sum of bytes_sent over the host's connections in the last 5 minutes whose "
        f"dst_ip is external. Connections without the counter are skipped. {_EXTERNAL}.",
    ),
    _windowed(
        "unique_destination_ips_5m",
        FeatureType.DISTINCT_COUNT,
        FIVE_MINUTES,
        unit="IP addresses",
        sources=_NETWORK,
        description="Distinct dst_ip values among the host's connections in the last 5 minutes.",
    ),
)
"""The features feature set 2.0 adds after those of 1.0."""

FEATURE_CATALOG_V2: Final[tuple[FeatureSpec, ...]] = (*FEATURE_CATALOG, *CONTEXT_FEATURES)
"""Every feature of set 2.0, in vector order."""

FEATURE_NAMES_V2: Final[tuple[str, ...]] = tuple(spec.name for spec in FEATURE_CATALOG_V2)

FEATURES_BY_NAME_V2: Final[Mapping[str, FeatureSpec]] = MappingProxyType(
    {spec.name: spec for spec in FEATURE_CATALOG_V2}
)

FEATURE_SET_V3: Final = "3.0"
"""Feature set 3.0: the features of 2.0, in their order, then three one-minute flow features."""

FLOW_CONTEXT_FEATURES: Final[tuple[FeatureSpec, ...]] = (
    _windowed(
        "dominant_signature_connections_1m",
        FeatureType.COUNT,
        ONE_MINUTE,
        unit="connections",
        sources=_NETWORK,
        description=f"The host's {_CONNECTIONS} in the last minute that share the minute's most "
        "frequent connection signature: (protocol, dst_port or -1, bit length of bytes_sent, "
        "bit length of bytes_received), a missing counter counting as -1. A flood or a scan "
        "repeats one signature; ordinary traffic mixes many.",
    ),
    _windowed(
        "unique_destination_ports_1m",
        FeatureType.DISTINCT_COUNT,
        ONE_MINUTE,
        unit="ports",
        sources=_NETWORK,
        description="Distinct (protocol, dst_port) pairs among the host's connections in the "
        "last minute. Connections without ports are skipped.",
    ),
    _windowed(
        "unique_destination_ips_1m",
        FeatureType.DISTINCT_COUNT,
        ONE_MINUTE,
        unit="IP addresses",
        sources=_NETWORK,
        description="Distinct dst_ip values among the host's connections in the last minute.",
    ),
)
"""The features feature set 3.0 adds after those of 2.0 (docs/ZERO_DAY_EVALUATION_AR.md)."""

FEATURE_CATALOG_V3: Final[tuple[FeatureSpec, ...]] = (*FEATURE_CATALOG_V2, *FLOW_CONTEXT_FEATURES)
"""Every feature of set 3.0, in vector order."""

FEATURES_BY_NAME_V3: Final[Mapping[str, FeatureSpec]] = MappingProxyType(
    {spec.name: spec for spec in FEATURE_CATALOG_V3}
)

FEATURE_SET_V4: Final = "4.0"
"""Feature set 4.0: the features of 3.0, in their order, then six one-minute entity features.

Each counts the host's events in the last minute sharing an entity with the observed event
itself (docs/PHASE2_DEVELOPMENT_PLAN.md Step 2.10): the window is ``(t - 60 s, t]`` of
event time at the observed event's time ``t``, sliding with it (not the calendar minute),
over events received by the observed event's receipt, each ``event_id`` once.
"""

ENTITY_FEATURES: Final[tuple[FeatureSpec, ...]] = (
    _windowed(
        "signature_count_1m",
        FeatureType.COUNT,
        ONE_MINUTE,
        unit="connections",
        sources=_NETWORK,
        description=f"The host's {_CONNECTIONS} in the last minute with the observed "
        "connection's signature (dominant_signature_connections_1m's signature). 0 when the "
        "observed event is not a connection.",
    ),
    _windowed(
        "service_count_1m",
        FeatureType.COUNT,
        ONE_MINUTE,
        unit="connections",
        sources=_NETWORK,
        description="The host's connections in the last minute to the observed connection's "
        "(protocol, dst_port). 0 when the observed event is not a connection with ports.",
    ),
    _windowed(
        "source_rate_1m",
        FeatureType.COUNT,
        ONE_MINUTE,
        unit="events",
        sources=_LOGIN_AND_NETWORK,
        description="Login attempts and connections of the host in the last minute from the "
        "observed event's src_ip. 0 when it has no source.",
    ),
    _windowed(
        "source_ports_1m",
        FeatureType.DISTINCT_COUNT,
        ONE_MINUTE,
        unit="ports",
        sources=_NETWORK,
        description="Distinct (protocol, dst_port) of the host's connections in the last minute "
        "from the observed event's src_ip (a port scan fans out here).",
    ),
    _windowed(
        "source_hosts_1m",
        FeatureType.DISTINCT_COUNT,
        ONE_MINUTE,
        unit="IP addresses",
        sources=_NETWORK,
        description="Distinct dst_ip of the host's connections in the last minute from the "
        "observed event's src_ip (a host sweep fans out here).",
    ),
    _windowed(
        "destination_sources_1m",
        FeatureType.DISTINCT_COUNT,
        ONE_MINUTE,
        unit="IP addresses",
        sources=_NETWORK,
        description="Distinct src_ip of the host's connections in the last minute to the "
        "observed connection's dst_ip (a distributed attack converges here).",
    ),
)
"""The features feature set 4.0 adds after those of 3.0."""

FEATURE_CATALOG_V4: Final[tuple[FeatureSpec, ...]] = (*FEATURE_CATALOG_V3, *ENTITY_FEATURES)
"""Every feature of set 4.0, in vector order."""

FEATURES_BY_NAME_V4: Final[Mapping[str, FeatureSpec]] = MappingProxyType(
    {spec.name: spec for spec in FEATURE_CATALOG_V4}
)

FEATURE_CATALOGS: Final[Mapping[str, tuple[FeatureSpec, ...]]] = MappingProxyType(
    {
        FEATURE_SET_VERSION: FEATURE_CATALOG,
        FEATURE_SET_V2: FEATURE_CATALOG_V2,
        FEATURE_SET_V3: FEATURE_CATALOG_V3,
        FEATURE_SET_V4: FEATURE_CATALOG_V4,
    }
)
"""Every supported feature set by version."""

FEATURE_SET_VERSIONS: Final[tuple[str, ...]] = tuple(FEATURE_CATALOGS)


def feature_catalog(version: str) -> tuple[FeatureSpec, ...]:
    """The features of ``version``, in vector order.

    Raises:
        KeyError: When ``version`` is not a supported feature set.
    """
    return FEATURE_CATALOGS[version]


def feature_names(version: str) -> tuple[str, ...]:
    """The feature names of ``version``, in vector order."""
    return tuple(spec.name for spec in feature_catalog(version))
