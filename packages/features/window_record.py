"""The entity window vector: feature set 5.0 as stored and sent on ``adis.features.windows``.

One vector per active entity per tick (Step 2.20-a). Its id derives from ``(feature schema
version, network, entity, as_of, trigger)``, so computing it again (a restart, a replay,
the backfill) gives the same id and the same row. ``anchor_event_id`` is the entity's
latest record of the active window: a real event that represents the vector, so later
stages can link a decision to the telemetry behind it.

Stored in ``feature_vectors`` beside the per-event vectors: ``event_id`` holds the anchor,
``host_id`` the entity, ``window_trigger`` tells a window vector from a per-event one.
"""

from datetime import date, datetime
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
from packages.features.observation import ObservationPoint
from packages.features.record import EventFeatureVector
from packages.features.windows import (
    BEACON_WINDOW,
    FEATURE_NAMES_V5,
    FEATURE_SET_V5,
    FEATURES_BY_NAME_V5,
)

ENTITY_WINDOW_EVENT_TYPE: Final = "features.entity_window"
"""``event_type`` of the envelopes on ``adis.features.windows``."""
ENTITY_WINDOW_NAMESPACE: Final = UUID("8d3f6b1e-4a27-4c59-b8e0-2f71c5d9a643")
"""Namespace of the name-based (version 5) ids of window vectors. Never change it."""
LAB: Final = "lab"

type WindowTrigger = Literal["tick", "burst"]
type AnyFeatureVector = EventFeatureVector | EntityWindowVector
"""What fusion decides (Step 2.21): a per-event vector or an entity window vector. Both
carry ``id``, ``event_id`` (a window's anchor), ``host_id``, ``window_end``, ``known_at``,
``feature_schema_version`` and ``features``."""


class EntityWindowError(ValueError):
    """A window vector document or envelope is invalid; the message never quotes input."""


def entity_window_id(
    network_id: UUID | None, entity: str, as_of: datetime, trigger: str = "tick"
) -> UUID:
    """The deterministic id of an entity's window vector."""
    network = LAB if network_id is None else str(network_id)
    return uuid5(
        ENTITY_WINDOW_NAMESPACE,
        f"{FEATURE_SET_V5}/{network}/{entity}/{as_of.isoformat()}/{trigger}",
    )


class EntityWindowVector(BaseModel):
    """Feature set 5.0 of one entity at one tick."""

    model_config = ConfigDict(frozen=True, extra="forbid", hide_input_in_errors=True)

    id: UUID = Field(description="Derived from version, network, entity, as_of and trigger.")
    network_id: UUID | None = Field(description="The entity's network (None: the lab).")
    host_id: Identifier = Field(description="The entity (ip:<address>).")
    anchor_event_id: UUID = Field(description="The entity's latest record of the active window.")
    window_start: UtcDatetime = Field(description="Start (exclusive) of the longest window.")
    window_end: UtcDatetime = Field(description="The tick: as_of, end of every window.")
    known_at: UtcDatetime = Field(description="Only records received by then contributed.")
    trigger: WindowTrigger = Field(description="tick: the regular cadence.")
    profile_day: date | None = Field(
        description="Last day of the profile snapshot used; None when none was ready."
    )
    feature_schema_version: Literal["5.0"] = Field(description="Feature set of the values.")
    features: dict[str, int | float] = Field(description="Every feature of set 5.0, by name.")

    @field_validator("features", mode="before")
    @classmethod
    def _strict_features(cls, value: object, info: ValidationInfo) -> object:
        del info
        if not isinstance(value, dict) or set(value) != set(FEATURE_NAMES_V5):
            raise PydanticCustomError("vector_features", "features do not match the feature schema")
        for name, item in value.items():
            spec = FEATURES_BY_NAME_V5[name]
            if type(item) is not spec.type.value_type and not (
                spec.type.value_type is float and type(item) is int
            ):
                raise PydanticCustomError("vector_features", "a feature has the wrong type")
            if item < 0 or (spec.maximum is not None and item > spec.maximum) or item != item:
                raise PydanticCustomError("vector_features", "a feature is out of its bounds")
        return {name: value[name] for name in FEATURE_NAMES_V5}

    @model_validator(mode="after")
    def _consistent(self) -> Self:
        if self.id != entity_window_id(
            self.network_id, self.host_id, self.window_end, self.trigger
        ):
            raise PydanticCustomError("vector_id", "id must derive from the window")
        if self.window_end - self.window_start != BEACON_WINDOW:
            raise PydanticCustomError(
                "vector_window", "window_start must be window_end minus the longest window"
            )
        if self.known_at < self.window_end:
            raise PydanticCustomError("as_of_after_known_at", "known_at must not precede as_of")
        return self

    @classmethod
    def build(
        cls,
        *,
        network_id: UUID | None,
        at: ObservationPoint,
        anchor_event_id: UUID,
        features: dict[str, int | float],
        profile_day: date | None,
        trigger: WindowTrigger = "tick",
    ) -> Self:
        """The vector of ``at`` (an entity observed at a tick)."""
        return cls(
            id=entity_window_id(network_id, at.host_id, at.as_of, trigger),
            network_id=network_id,
            host_id=at.host_id,
            anchor_event_id=anchor_event_id,
            window_start=at.as_of - BEACON_WINDOW,
            window_end=at.as_of,
            known_at=at.known_at,
            trigger=trigger,
            profile_day=profile_day,
            feature_schema_version=FEATURE_SET_V5,
            features=features,
        )

    @property
    def observation(self) -> ObservationPoint:
        """The observation point the vector was computed for."""
        return ObservationPoint(host_id=self.host_id, as_of=self.window_end, known_at=self.known_at)

    @property
    def complete(self) -> bool:
        """Whether the windows held every record (``window_state_complete``)."""
        return self.features["window_state_complete"] == 1

    @property
    def event_id(self) -> UUID:
        """The anchor, as stored in ``feature_vectors.event_id`` (the decision's event)."""
        return self.anchor_event_id

    def to_envelope(self, *, producer: str, trace_id: str) -> EventEnvelope:
        """Wrap the vector for ``adis.features.windows`` (``event_version`` 5)."""
        return EventEnvelope(
            event_id=self.id,
            event_version=5,
            event_type=ENTITY_WINDOW_EVENT_TYPE,
            timestamp=self.window_end,
            producer=producer,
            trace_id=trace_id,
            payload=self.model_dump(mode="json"),
        )

    @classmethod
    def from_envelope(cls, envelope: EventEnvelope) -> Self:
        """Read a vector from an ``adis.features.windows`` envelope.

        Raises:
            EntityWindowError: If the envelope is not a valid window vector.
        """
        if envelope.event_type != ENTITY_WINDOW_EVENT_TYPE or envelope.event_version != 5:
            raise EntityWindowError("not an entity window envelope")
        try:
            vector = cls.model_validate(envelope.payload)
        except ValidationError as error:
            fields = sorted({".".join(map(str, issue["loc"])) for issue in error.errors()})
            raise EntityWindowError(f"invalid window vector: {', '.join(fields)}") from None
        if envelope.event_id != vector.id or envelope.timestamp != vector.window_end:
            raise EntityWindowError("envelope disagrees with its window vector")
        return vector
