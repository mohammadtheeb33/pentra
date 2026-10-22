"""Deterministic, versioned threat fingerprints: behavior, not infrastructure.

A fingerprint identifies *what a threat did*, so that the same kind of activity against
another host, from another address, at another time, is recognized later. It is computed
from the threat's opening anomaly: the scored security event and the host's feature
vector at that moment (docs/IMMUNE_MEMORY.md §2).

``behavior/v1`` normalizes that evidence into a small canonical input:

- ``event_type``: the scored event's canonical type;
- ``protocol``: lower-cased canonical protocol, or ``null``;
- ``destination_port``: ``"varied"`` for a network event while the window touched at
  least :data:`VARIED_PORTS` distinct destination ports (a scan: the scored port is
  incidental), ``"ephemeral"`` from :data:`EPHEMERAL_PORTS_START`, otherwise the port
  number as a string, or ``null``;
- ``auth_method`` and ``auth_success``: for authentication events, else ``null``;
- ``activity``: each of :data:`ACTIVITY_FEATURES` reduced to a level, ``0`` (none),
  ``1`` (under :data:`HIGH_ACTIVITY`) or ``2`` (at least :data:`HIGH_ACTIVITY`).

Hosts, addresses, users, process names, paths, metadata, payloads, timestamps, calendar
features, byte counts, ids, sensor types, detector scores, clusters and the threat type
are never part of it. Every value is a controlled vocabulary, a port class or a level,
so the input holds no secret or personal data by construction.

The digest is ``SHA-256(domain ‖ type ‖ version ‖ canonical JSON)`` in lowercase hex.
The canonical JSON has sorted keys, compact separators, ASCII escapes and no floats, so
it is byte-identical everywhere. Changing any rule here requires a new version: the
golden vectors in the tests pin ``v1``, and unsupported versions are refused rather than
reinterpreted. Nothing in this module performs I/O.
"""

import hashlib
import json
import math
from collections.abc import Callable, Mapping
from typing import Annotated, Final, Literal, Self

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    JsonValue,
    StrictBool,
    StrictInt,
    ValidationError,
    field_validator,
    model_validator,
)

from packages.events.canonical import (
    AnyCanonicalEvent,
    AuthenticationEvent,
    AuthMethod,
    NetworkProtocol,
)
from packages.events.envelope import EVENT_TYPE_PATTERN
from packages.features import FEATURE_SET_VERSIONS, FEATURES_BY_NAME, feature_catalog

FingerprintType = Literal["behavior"]
"""The kinds of fingerprint. ``behavior`` is the only one (network, authentication and
process patterns are all part of it)."""

FINGERPRINT_TYPES: Final[tuple[FingerprintType, ...]] = ("behavior",)
BEHAVIOR_V1: Final = 1
CURRENT_BEHAVIOR_VERSION: Final = BEHAVIOR_V1
"""The version new fingerprints are computed with."""

FINGERPRINT_PATTERN: Final = r"^[0-9a-f]{64}$"
BEHAVIOR_FEATURE_SET: Final = "1.0"
"""``behavior/v1`` is defined over the activity features of feature set 1.0."""

ACTIVITY_FEATURES: Final[tuple[str, ...]] = (
    "connection_count_5m",
    "event_rate",
    "failed_logins_5m",
    "process_spawn_count_5m",
    "successful_logins_5m",
    "unique_destination_ports_5m",
    "unique_processes_5m",
    "unique_source_ips_5m",
)
BEHAVIOR_FEATURE_SETS: Final[tuple[str, ...]] = tuple(
    version
    for version in FEATURE_SET_VERSIONS
    if all(
        any(spec == FEATURES_BY_NAME[name] for spec in feature_catalog(version))
        for name in ACTIVITY_FEATURES
    )
)
"""Feature sets that define every activity feature exactly as 1.0 does (1.0 and 2.0).

The normalized input holds only activity levels, the event's kind and its port class, so
one behavior has one fingerprint whichever of these sets the vector came from.
"""
"""The window features ``behavior/v1`` reduces to activity levels (sorted)."""

HIGH_ACTIVITY: Final = 10
"""A feature at or above this value is at level 2 (part of ``behavior/v1``)."""

VARIED_PORTS: Final = 10
"""Distinct destination ports in the window that make a network event's port incidental."""

EPHEMERAL_PORTS_START: Final = 49_152
"""IANA dynamic ports (49152 to 65535) are collapsed into one class."""

_DOMAIN: Final = b"adis-threat-fingerprint\x00"
_PROTOCOLS: Final = frozenset(protocol.value for protocol in NetworkProtocol)
_AUTH_METHODS: Final = frozenset(method.value for method in AuthMethod)


class FingerprintError(ValueError):
    """A fingerprint cannot be computed or interpreted."""


class FingerprintInputError(FingerprintError):
    """The behavior evidence is malformed (the message never echoes a value)."""


class UnsupportedFingerprintVersionError(FingerprintError):
    """The fingerprint type or version is not supported by this runtime."""


SUPPORTED_VERSIONS: Final[Mapping[FingerprintType, frozenset[int]]] = {
    "behavior": frozenset({BEHAVIOR_V1}),
}


def require_supported(fingerprint_type: str, fingerprint_version: int) -> FingerprintType:
    """The type, if this runtime supports the type and version.

    Raises:
        UnsupportedFingerprintVersionError: For any other type or version.
    """
    for known in FINGERPRINT_TYPES:
        if fingerprint_type == known and fingerprint_version in SUPPORTED_VERSIONS[known]:
            return known
    raise UnsupportedFingerprintVersionError("unsupported fingerprint type or version")


class Fingerprint(BaseModel):
    """A fingerprint's identity: type, version and digest are always used together."""

    model_config = ConfigDict(frozen=True, extra="forbid", hide_input_in_errors=True)
    fingerprint_type: FingerprintType
    fingerprint_version: Annotated[StrictInt, Field(ge=1, le=32_767)]
    value: Annotated[str, Field(pattern=FINGERPRINT_PATTERN)]

    @classmethod
    def of(cls, fingerprint_type: str, fingerprint_version: int, value: str) -> Self:
        """A validated fingerprint of a supported type and version.

        Raises:
            UnsupportedFingerprintVersionError: The type or version is not supported.
            FingerprintInputError: The digest is not 64 lowercase hex characters.
        """
        kind = require_supported(fingerprint_type, fingerprint_version)
        try:
            return cls(fingerprint_type=kind, fingerprint_version=fingerprint_version, value=value)
        except ValidationError:
            raise FingerprintInputError("a fingerprint is 64 lowercase hex characters") from None

    @property
    def label(self) -> str:
        """``<type>/v<version>``."""
        return f"{self.fingerprint_type}/v{self.fingerprint_version}"


class BehaviorEvidence(BaseModel):
    """What ``behavior`` fingerprints are computed from (validated, not yet normalized).

    ``features`` is the feature vector of the opening anomaly; only
    :data:`ACTIVITY_FEATURES` are read, and each must be a finite, non-negative number.
    """

    model_config = ConfigDict(frozen=True, extra="forbid", hide_input_in_errors=True)
    event_type: Annotated[str, Field(min_length=1, max_length=128, pattern=EVENT_TYPE_PATTERN)]
    protocol: str | None = None
    destination_port: Annotated[StrictInt, Field(ge=0, le=65_535)] | None = None
    auth_method: str | None = None
    auth_success: StrictBool | None = None
    feature_schema_version: Annotated[str, Field(min_length=1, max_length=16)]
    features: dict[str, float]

    @field_validator("protocol")
    @classmethod
    def _protocol(cls, value: str | None) -> str | None:
        if value is None:
            return None
        normalized = value.strip().lower()
        if normalized not in _PROTOCOLS:
            raise ValueError("not a canonical protocol")
        return normalized

    @field_validator("auth_method")
    @classmethod
    def _auth_method(cls, value: str | None) -> str | None:
        if value is None:
            return None
        normalized = value.strip().lower()
        if normalized not in _AUTH_METHODS:
            raise ValueError("not a canonical authentication method")
        return normalized

    @field_validator("features", mode="before")
    @classmethod
    def _numbers(cls, value: object) -> object:
        if not isinstance(value, Mapping):
            raise ValueError("features must be a mapping")
        for name in ACTIVITY_FEATURES:
            if name not in value:
                raise ValueError("a behavior feature is missing")
            number = value[name]
            if isinstance(number, bool) or not isinstance(number, int | float):
                raise ValueError("behavior features must be numbers")
            if not math.isfinite(number) or number < 0:
                raise ValueError("behavior features must be finite and non-negative")
        return {name: float(value[name]) for name in ACTIVITY_FEATURES}

    @model_validator(mode="after")
    def _feature_set(self) -> Self:
        if self.feature_schema_version not in BEHAVIOR_FEATURE_SETS:
            raise ValueError("behavior fingerprints need the activity features of set 1.0")
        return self


def behavior_evidence(
    *,
    event_type: str,
    protocol: str | None,
    destination_port: int | None,
    auth_method: str | None,
    auth_success: bool | None,
    feature_schema_version: str,
    features: Mapping[str, object],
) -> BehaviorEvidence:
    """Validated evidence; malformed input raises :class:`FingerprintInputError`."""
    try:
        return BehaviorEvidence.model_validate(
            {
                "event_type": event_type,
                "protocol": protocol,
                "destination_port": destination_port,
                "auth_method": auth_method,
                "auth_success": auth_success,
                "feature_schema_version": feature_schema_version,
                "features": features,
            }
        )
    except ValidationError as error:
        fields = sorted({str(item["loc"][0]) for item in error.errors() if item["loc"]})
        raise FingerprintInputError(f"malformed behavior evidence: {', '.join(fields)}") from None


def evidence_from_event(
    event: AnyCanonicalEvent, *, features: Mapping[str, object], feature_schema_version: str
) -> BehaviorEvidence:
    """Evidence from a canonical event and its feature vector (other fields are ignored)."""
    auth_method: str | None = None
    auth_success: bool | None = None
    if isinstance(event, AuthenticationEvent):
        auth_method = None if event.auth_method is None else str(event.auth_method)
        auth_success = event.success
    protocol = getattr(event, "protocol", None)
    return behavior_evidence(
        event_type=event.event_type,
        protocol=None if protocol is None else str(protocol),
        destination_port=getattr(event, "dst_port", None),
        auth_method=auth_method,
        auth_success=auth_success,
        feature_schema_version=feature_schema_version,
        features=features,
    )


class BehaviorFingerprint(BaseModel):
    """A computed fingerprint and the normalized input it was computed from."""

    model_config = ConfigDict(frozen=True, extra="forbid")
    fingerprint: Fingerprint
    input: dict[str, JsonValue]


def canonical_json(value: Mapping[str, JsonValue]) -> bytes:
    """Sorted keys, compact separators, ASCII only; floats are refused (not canonical).

    Raises:
        FingerprintInputError: The value contains a float, NaN or a non-JSON type.
    """

    def check(item: object) -> None:
        if isinstance(item, float):
            raise FingerprintInputError("canonical fingerprint input cannot contain floats")
        if isinstance(item, Mapping):
            for key, nested in item.items():
                if not isinstance(key, str):
                    raise FingerprintInputError("canonical fingerprint keys must be strings")
                check(nested)
        elif isinstance(item, list | tuple):
            for nested in item:
                check(nested)
        elif item is not None and not isinstance(item, str | int | bool):
            raise FingerprintInputError("canonical fingerprint input must be plain JSON")

    check(value)
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False
    ).encode("ascii")


def digest(fingerprint_type: str, fingerprint_version: int, canonical: bytes) -> str:
    """The domain-separated SHA-256 of a canonical input (type and version included)."""
    header = _DOMAIN + f"{fingerprint_type}\x00v{fingerprint_version}\x00".encode("ascii")
    return hashlib.sha256(header + canonical).hexdigest()


def activity_level(value: float) -> int:
    """``0`` for none, ``1`` below :data:`HIGH_ACTIVITY`, ``2`` at or above it."""
    if value <= 0:
        return 0
    return 1 if value < HIGH_ACTIVITY else 2


def port_class(evidence: BehaviorEvidence) -> str | None:
    """The destination port as ``behavior/v1`` sees it (see the module documentation)."""
    port = evidence.destination_port
    if port is None:
        return None
    scanning = evidence.features["unique_destination_ports_5m"] >= VARIED_PORTS
    if evidence.event_type.split(".", 1)[0] == "network" and scanning:
        return "varied"
    if port >= EPHEMERAL_PORTS_START:
        return "ephemeral"
    return str(port)


def _behavior_v1(evidence: BehaviorEvidence) -> dict[str, JsonValue]:
    activity: dict[str, JsonValue] = {
        name: activity_level(evidence.features[name]) for name in ACTIVITY_FEATURES
    }
    authentication = evidence.event_type.split(".", 1)[0] == "authentication"
    return {
        "activity": activity,
        "auth_method": evidence.auth_method if authentication else None,
        "auth_success": evidence.auth_success if authentication else None,
        "destination_port": port_class(evidence),
        "event_type": evidence.event_type,
        "protocol": evidence.protocol,
    }


_NORMALIZERS: Final[
    Mapping[tuple[FingerprintType, int], Callable[[BehaviorEvidence], dict[str, JsonValue]]]
] = {("behavior", BEHAVIOR_V1): _behavior_v1}


def fingerprint_behavior(
    evidence: BehaviorEvidence, *, version: int = CURRENT_BEHAVIOR_VERSION
) -> BehaviorFingerprint:
    """The ``behavior`` fingerprint of ``evidence`` under ``version``.

    Raises:
        UnsupportedFingerprintVersionError: ``version`` is not supported.
    """
    kind = require_supported("behavior", version)
    normalized = _NORMALIZERS[(kind, version)](evidence)
    value = digest(kind, version, canonical_json(normalized))
    return BehaviorFingerprint(
        fingerprint=Fingerprint(fingerprint_type=kind, fingerprint_version=version, value=value),
        input=normalized,
    )
