"""The feature vector: one host's behavioral features at one point in time.

:class:`FeatureVector` is feature set 1.0; :class:`FeatureVectorV2` (set 2.0) adds the
context features after the same fields, and :class:`FeatureVectorV3` (set 3.0) the
one-minute flow features after those. :func:`vector_type` picks the class of a version.
"""

from collections.abc import Mapping
from types import MappingProxyType
from typing import Any, Final, Literal, Self

from pydantic import BaseModel, ConfigDict, Field, model_validator

from packages.events.canonical.v1 import Identifier, UtcDatetime
from packages.features.catalog import (
    FEATURE_SET_V2,
    FEATURE_SET_V3,
    FEATURE_SET_V4,
    FEATURE_SET_VERSION,
    FEATURES_BY_NAME_V4,
    feature_names,
)
from packages.features.observation import ObservationPoint, ensure_observable


def _feature(name: str) -> Any:  # noqa: ANN401 - returns a pydantic FieldInfo, typed as Any
    """Declare a vector field from its catalog spec, so bounds and docs cannot drift."""
    spec = FEATURES_BY_NAME_V4[name]
    constraints: dict[str, Any] = {"strict": True, "ge": 0}
    if spec.maximum is not None:
        constraints["le"] = spec.maximum
    if spec.type.value_type is float:
        constraints["allow_inf_nan"] = False
    return Field(description=spec.description, **constraints)


class FeatureVector(BaseModel):
    """Behavioral features of one host as of one observation point (feature set 1.0).

    Every feature is required: a vector is never partially filled with defaults. Field
    order after the observation fields is the catalog order (``FEATURE_NAMES``).
    """

    model_config = ConfigDict(frozen=True, extra="forbid", hide_input_in_errors=True)

    feature_set_version: Literal["1.0"] = Field(
        default=FEATURE_SET_VERSION, description="Feature set the values belong to."
    )
    host_id: Identifier = Field(description="Host whose behavior is described.")
    as_of: UtcDatetime = Field(description="End of every window (inclusive).")
    known_at: UtcDatetime = Field(description="Only events received by then contributed.")

    failed_logins_1m: int = _feature("failed_logins_1m")
    failed_logins_5m: int = _feature("failed_logins_5m")
    successful_logins_5m: int = _feature("successful_logins_5m")
    unique_source_ips_5m: int = _feature("unique_source_ips_5m")
    unique_destination_ports_5m: int = _feature("unique_destination_ports_5m")
    connection_count_1m: int = _feature("connection_count_1m")
    connection_count_5m: int = _feature("connection_count_5m")
    bytes_sent_5m: int = _feature("bytes_sent_5m")
    bytes_received_5m: int = _feature("bytes_received_5m")
    process_spawn_count_5m: int = _feature("process_spawn_count_5m")
    unique_processes_5m: int = _feature("unique_processes_5m")
    event_rate: float = _feature("event_rate")
    hour_of_day: int = _feature("hour_of_day")
    day_of_week: int = _feature("day_of_week")

    @model_validator(mode="after")
    def _observable(self) -> Self:
        ensure_observable(self.as_of, self.known_at)
        return self

    @property
    def observation(self) -> ObservationPoint:
        """The observation point the vector was computed for."""
        return ObservationPoint(host_id=self.host_id, as_of=self.as_of, known_at=self.known_at)

    def feature_values(self) -> dict[str, int | float]:
        """Return the features by name, in the catalog order of the vector's version."""
        return {name: getattr(self, name) for name in feature_names(self.feature_set_version)}

    def as_array(self) -> tuple[float, ...]:
        """Return the feature values as floats in catalog order, for numeric models."""
        return tuple(float(getattr(self, name)) for name in feature_names(self.feature_set_version))


class FeatureVectorV2(FeatureVector):
    """Feature set 2.0: the fields of 1.0, then the context features (all required)."""

    feature_set_version: Literal["2.0"] = Field(  # type: ignore[assignment]
        default=FEATURE_SET_V2, description="Feature set the values belong to."
    )
    failed_logins_external_5m: int = _feature("failed_logins_external_5m")
    failed_login_usernames_5m: int = _feature("failed_login_usernames_5m")
    login_failure_ratio_5m: float = _feature("login_failure_ratio_5m")
    external_connection_count_5m: int = _feature("external_connection_count_5m")
    external_inbound_ports_5m: int = _feature("external_inbound_ports_5m")
    external_bytes_sent_5m: int = _feature("external_bytes_sent_5m")
    unique_destination_ips_5m: int = _feature("unique_destination_ips_5m")


class FeatureVectorV3(FeatureVectorV2):
    """Feature set 3.0: the fields of 2.0, then the one-minute flow features (all required)."""

    feature_set_version: Literal["3.0"] = Field(  # type: ignore[assignment]
        default=FEATURE_SET_V3, description="Feature set the values belong to."
    )
    dominant_signature_connections_1m: int = _feature("dominant_signature_connections_1m")
    unique_destination_ports_1m: int = _feature("unique_destination_ports_1m")
    unique_destination_ips_1m: int = _feature("unique_destination_ips_1m")


class FeatureVectorV4(FeatureVectorV3):
    """Feature set 4.0: the fields of 3.0, then the one-minute entity features (all required)."""

    feature_set_version: Literal["4.0"] = Field(  # type: ignore[assignment]
        default=FEATURE_SET_V4, description="Feature set the values belong to."
    )
    signature_count_1m: int = _feature("signature_count_1m")
    service_count_1m: int = _feature("service_count_1m")
    source_rate_1m: int = _feature("source_rate_1m")
    source_ports_1m: int = _feature("source_ports_1m")
    source_hosts_1m: int = _feature("source_hosts_1m")
    destination_sources_1m: int = _feature("destination_sources_1m")


_VECTOR_TYPES: Final[Mapping[str, type[FeatureVector]]] = MappingProxyType(
    {
        FEATURE_SET_VERSION: FeatureVector,
        FEATURE_SET_V2: FeatureVectorV2,
        FEATURE_SET_V3: FeatureVectorV3,
        FEATURE_SET_V4: FeatureVectorV4,
    }
)


def vector_type(version: str) -> type[FeatureVector]:
    """The vector class of a feature set version.

    Raises:
        KeyError: When ``version`` is not a supported feature set.
    """
    return _VECTOR_TYPES[version]
