"""Independent AE result envelope; no combined threat score."""

from typing import Annotated, Literal
from uuid import UUID, uuid5

from pydantic import BaseModel, ConfigDict, Field

from packages.detection.model import ModelVersion
from packages.events import EventEnvelope
from packages.events.canonical.v1 import Identifier, UtcDatetime

NAMESPACE = UUID("2c8e7f4a-6a30-5c69-83be-65bed604ae70")


class AEInferenceResult(BaseModel):
    """Stable input/model identity, raw reconstruction error and bounded calibrated score."""

    model_config = ConfigDict(frozen=True, extra="forbid", hide_input_in_errors=True)
    model_type: Literal["autoencoder"] = "autoencoder"
    feature_vector_id: UUID
    event_id: UUID
    host_id: Identifier
    model_name: ModelVersion
    model_version: ModelVersion
    registry_version_id: UUID | None
    feature_schema_version: str
    reconstruction_error: Annotated[float, Field(ge=0, allow_inf_nan=False)]
    reconstruction_threshold: Annotated[float, Field(gt=0, allow_inf_nan=False)]
    autoencoder_anomaly_score: Annotated[float, Field(ge=0, le=1, allow_inf_nan=False)]
    inference_timestamp: UtcDatetime

    @property
    def id(self) -> UUID:
        """Stable deduplication identity for a model version and canonical input vector."""
        identity = (
            str(self.registry_version_id)
            if self.registry_version_id
            else f"{self.model_name}/{self.model_version}"
        )
        return uuid5(NAMESPACE, f"{identity}/{self.feature_vector_id}")

    @property
    def anomaly_score(self) -> float:
        """Generic alias for this detector's AE score only."""
        return self.autoencoder_anomaly_score

    @property
    def is_anomaly(self) -> bool:
        """Whether raw MSE exceeds the persisted normal-validation quantile threshold."""
        return self.reconstruction_error > self.reconstruction_threshold

    def to_envelope(self, *, producer: str, trace_id: str) -> EventEnvelope:
        """A version-1 component score for ``adis.detector.scores`` (never a final anomaly)."""
        return EventEnvelope(
            event_id=self.id,
            event_type="detector.autoencoder_scored",
            event_version=1,
            timestamp=self.inference_timestamp,
            producer=producer,
            trace_id=trace_id,
            payload={
                **self.model_dump(mode="json", exclude_none=True),
                "id": str(self.id),
                "anomaly_score": self.anomaly_score,
                "is_anomaly": self.is_anomaly,
            },
        )
