"""The feature vector of one event, as stored in ``feature_vectors`` and sent on ``adis.features``.

Every event of a host is scored once per feature schema version. The vector's id is
derived from ``(feature_schema_version, event_id)``, so computing it again (a redelivery,
a restart, a replay) produces the same id and the same row, never a second one.
"""

from typing import Final, Literal, Self
from uuid import UUID, uuid5

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    ValidationError,
    ValidationInfo,
    field_validator,
    model_validator,
)
from pydantic_core import PydanticCustomError

from packages.events import EventEnvelope
from packages.events.canonical.v1 import Identifier, UtcDatetime
from packages.features.catalog import (
    FEATURE_SET_VERSIONS,
    MAX_AGGREGATION_WINDOW,
    feature_names,
)
from packages.features.observation import ObservationPoint
from packages.features.vector import FeatureVector, vector_type

FEATURE_VECTOR_EVENT_TYPE: Final = "features.vector_computed"
"""``event_type`` of the envelopes on ``adis.features``."""

SUPPORTED_FEATURE_SCHEMA_VERSIONS: Final = FEATURE_SET_VERSIONS
"""Feature schema versions this code can read."""

FEATURE_VECTOR_NAMESPACE: Final = UUID("5f0c3a8e-2b1d-4c7e-9a4f-6d8e1b2c3a90")
"""Namespace of the name-based (version 5) UUIDs of feature vectors. Never change it."""


class FeatureVectorError(ValueError):
    """A feature vector document or envelope is invalid; the message never quotes input."""


def feature_vector_id(event_id: UUID, feature_schema_version: str) -> UUID:
    """The deterministic id of the vector of ``event_id`` under a feature schema version."""
    return uuid5(FEATURE_VECTOR_NAMESPACE, f"{feature_schema_version}/{event_id}")


def _schema_major(version: str) -> int:
    return int(version.split(".", 1)[0])


class EventFeatureVector(BaseModel):
    """Behavioral features of a host, observed when one of its events was received.

    ``window_end`` is the observation time (``as_of``, the event's time), and
    ``window_start`` is ``window_end`` minus the longest aggregation window: every window
    of the vector lies in ``(window_start, window_end]``. ``known_at`` is the event's
    ``received_at``: only events received by then contributed.
    """

    model_config = ConfigDict(frozen=True, extra="forbid", hide_input_in_errors=True)

    id: UUID = Field(description="Derived from feature_schema_version and event_id.")
    event_id: UUID = Field(description="The event the vector was computed for.")
    host_id: Identifier = Field(description="The event's host.")
    window_start: UtcDatetime = Field(description="Start (exclusive) of the longest window.")
    window_end: UtcDatetime = Field(description="Observation time (inclusive), as_of.")
    known_at: UtcDatetime = Field(description="The event's received_at.")
    feature_schema_version: Literal["1.0", "2.0", "3.0", "4.0"] = Field(
        description="Feature set of the values."
    )
    features: dict[str, int | float] = Field(
        description="Every feature of the version, by name; validated by FeatureVector."
    )

    @field_validator("features", mode="before")
    @classmethod
    def _strict_features(cls, value: object, info: ValidationInfo) -> object:
        # Validate before the dictionary union can coerce strings or booleans.
        version = info.data.get("feature_schema_version")
        if (
            version is None
            or not isinstance(value, dict)
            or set(value) != set(feature_names(version))
        ):
            raise PydanticCustomError("vector_features", "features do not match the feature schema")
        if any(type(item) not in (int, float) for item in value.values()):
            raise PydanticCustomError("vector_features", "features must contain numeric values")
        return value

    @model_validator(mode="after")
    def _consistent(self) -> Self:
        if self.id != feature_vector_id(self.event_id, self.feature_schema_version):
            raise PydanticCustomError("vector_id", "id must derive from the event and version")
        if self.window_end - self.window_start != MAX_AGGREGATION_WINDOW:
            raise PydanticCustomError(
                "vector_window", "window_start must be window_end minus the longest window"
            )
        try:
            self.to_vector()
        except ValidationError:
            raise PydanticCustomError(
                "vector_features", "features do not match the feature schema version"
            ) from None
        return self

    @classmethod
    def from_vector(cls, event_id: UUID, vector: FeatureVector) -> Self:
        """The record of ``vector``, computed for ``event_id``."""
        return cls(
            id=feature_vector_id(event_id, vector.feature_set_version),
            event_id=event_id,
            host_id=vector.host_id,
            window_start=vector.as_of - MAX_AGGREGATION_WINDOW,
            window_end=vector.as_of,
            known_at=vector.known_at,
            feature_schema_version=vector.feature_set_version,
            features=vector.feature_values(),
        )

    @property
    def observation(self) -> ObservationPoint:
        """The observation point the vector was computed for."""
        return ObservationPoint(host_id=self.host_id, as_of=self.window_end, known_at=self.known_at)

    def to_vector(self) -> FeatureVector:
        """The typed vector (validates the features against their version)."""
        return vector_type(self.feature_schema_version).model_validate(
            {
                "feature_set_version": self.feature_schema_version,
                "host_id": self.host_id,
                "as_of": self.window_end,
                "known_at": self.known_at,
                **self.features,
            }
        )

    def to_envelope(self, *, producer: str, trace_id: str) -> EventEnvelope:
        """Wrap the record for ``adis.features``.

        The envelope's ``event_id`` is the vector id, its ``timestamp`` the observation
        time, its ``event_version`` the major feature schema version, and ``trace_id``
        continues the scored event's trace.
        """
        return EventEnvelope(
            event_id=self.id,
            event_version=_schema_major(self.feature_schema_version),
            event_type=FEATURE_VECTOR_EVENT_TYPE,
            timestamp=self.window_end,
            producer=producer,
            trace_id=trace_id,
            payload=self.model_dump(mode="json"),
        )

    @classmethod
    def from_envelope(cls, envelope: EventEnvelope) -> Self:
        """Read a record from an ``adis.features`` envelope.

        Raises:
            FeatureVectorError: If the envelope is not a feature vector of a supported
                version, or disagrees with its payload.
        """
        if envelope.event_type != FEATURE_VECTOR_EVENT_TYPE:
            raise FeatureVectorError("not a feature vector envelope")
        version = envelope.payload.get("feature_schema_version")
        if version not in SUPPORTED_FEATURE_SCHEMA_VERSIONS:
            raise FeatureVectorError("unsupported feature_schema_version")
        try:
            record = cls.model_validate(envelope.payload)
        except ValidationError as error:
            fields = sorted({".".join(map(str, issue["loc"])) for issue in error.errors()})
            raise FeatureVectorError(f"invalid feature vector: {', '.join(fields)}") from None
        if (
            envelope.event_id != record.id
            or envelope.event_version != _schema_major(record.feature_schema_version)
            or envelope.timestamp != record.window_end
        ):
            raise FeatureVectorError("envelope disagrees with its feature vector")
        return record
