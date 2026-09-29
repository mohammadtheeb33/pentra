"""Stable output for one Isolation Forest inference; no fusion or response decisions."""

from typing import Annotated, Literal
from uuid import UUID, uuid5

from pydantic import BaseModel, ConfigDict, Field

from packages.detection.model import ModelVersion
from packages.events import EventEnvelope
from packages.events.canonical.v1 import Identifier, UtcDatetime

INFERENCE_NAMESPACE = UUID("43070ac2-5dca-46e8-9d04-df2610fe0211")


class InferenceResult(BaseModel):
    """A model score linked to its vector and original event; anomaly=high score.

    The id identifies (model family, version, vector) across at-least-once redeliveries.
    Inference timestamps describe individual executions and can differ on a replay.
    """

    model_config = ConfigDict(frozen=True, extra="forbid", hide_input_in_errors=True)
    feature_vector_id: UUID
    event_id: UUID
    host_id: Identifier
    model_name: Literal["isolation_forest"] = "isolation_forest"
    model_version: ModelVersion
    feature_schema_version: str
    raw_score: Annotated[float, Field(allow_inf_nan=False)]
    anomaly_score: Annotated[float, Field(ge=0, le=1, allow_inf_nan=False)]
    anomaly_threshold: Annotated[float, Field(ge=0, le=1, allow_inf_nan=False)]
    inference_timestamp: UtcDatetime
    registry_version_id: UUID | None = None
    registry_model_name: ModelVersion | None = None

    @property
    def id(self) -> UUID:
        """Stable id for downstream deduplication of scores from one model version."""
        if self.registry_version_id is not None:
            return uuid5(
                INFERENCE_NAMESPACE, f"registry/{self.registry_version_id}/{self.feature_vector_id}"
            )
        return uuid5(
            INFERENCE_NAMESPACE, f"{self.model_name}/{self.model_version}/{self.feature_vector_id}"
        )

    @property
    def is_anomaly(self) -> bool:
        """Whether this isolation score exceeds the fixed model threshold."""
        return self.anomaly_score > self.anomaly_threshold

    def to_envelope(self, *, producer: str, trace_id: str) -> EventEnvelope:
        """A version-1 component score for ``adis.detector.scores``, preserving the trace."""
        return EventEnvelope(
            event_id=self.id,
            event_type="detector.isolation_forest_scored",
            event_version=1,
            timestamp=self.inference_timestamp,
            producer=producer,
            trace_id=trace_id,
            payload={
                **self.model_dump(mode="json", exclude_none=True),
                "id": str(self.id),
                "is_anomaly": self.is_anomaly,
            },
        )
