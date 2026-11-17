"""Small shared runtime contract for independent detector modes, without score fusion."""

from typing import Protocol

from packages.events import EventEnvelope
from packages.features import EventFeatureVector
from packages.features.window_record import AnyFeatureVector


class DetectorOutput(Protocol):
    """Transportable output; each detector keeps its own score and explanation schema."""

    @property
    def host_id(self) -> str:
        """Host routing key."""
        ...

    def to_envelope(self, *, producer: str, trace_id: str) -> EventEnvelope:
        """Wrap this independent detector's result."""
        ...


class DetectorRuntime(Protocol):
    """Per-worker inference and readiness, supporting asynchronous history reads."""

    @property
    def model_version(self) -> str:
        """Loaded artifact or deterministic algorithm revision."""
        ...

    async def detect_async(self, record: EventFeatureVector) -> DetectorOutput:
        """Score one canonical feature record without blocking the event loop."""
        ...

    async def healthy(self) -> bool:
        """Whether this runtime's required inference dependencies are available."""
        ...


class ModelRuntime(Protocol):
    """A model runtime that also scores entity windows (Isolation Forest, Autoencoder).

    Every :class:`ModelRuntime` is a :class:`DetectorRuntime`; a network bundle's models
    of feature set 5.0 are called with windows (Step 2.21-a).
    """

    @property
    def model_version(self) -> str:
        """Loaded artifact version."""
        ...

    async def detect_async(self, record: AnyFeatureVector) -> DetectorOutput:
        """Score one per-event vector or entity window without blocking the event loop."""
        ...

    async def healthy(self) -> bool:
        """Whether this runtime's required inference dependencies are available."""
        ...
