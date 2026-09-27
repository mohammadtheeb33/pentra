"""Bounded explanations and an independent per-vector statistical score contract."""

from typing import Annotated, Final, Literal
from uuid import UUID, uuid5

from pydantic import BaseModel, ConfigDict, Field

from packages.events import EventEnvelope
from packages.events.canonical.v1 import Identifier, UtcDatetime

STATISTICAL_VERSION: Final = "host-zscore-v1"
RESULT_NAMESPACE = UUID("5b974cf6-33b1-4b80-aab2-612ac467152e")
Score = Annotated[float, Field(ge=0, le=1, allow_inf_nan=False)]
Nonnegative = Annotated[float, Field(ge=0, allow_inf_nan=False)]


class FeatureDeviation(BaseModel):
    """One numeric feature's deviation; no raw telemetry or history arrays."""

    model_config = ConfigDict(frozen=True, extra="forbid")
    feature: str
    window_seconds: int
    baseline_mean: Nonnegative
    baseline_stddev: Nonnegative
    effective_scale: Annotated[float, Field(gt=0, allow_inf_nan=False)]
    z_score: Nonnegative
    score: Score
    reason: Literal["within_baseline", "deviation", "saturated_deviation"]
    scale_floored: bool


class StatisticalEvaluation(BaseModel):
    """Pure scoring output; zero during warm-up is explicitly not evidence of normality."""

    model_config = ConfigDict(frozen=True, extra="forbid")
    detector: Literal["statistical"] = "statistical"
    algorithm_version: Literal["host-zscore-v1"] = STATISTICAL_VERSION
    policy_fingerprint: str
    baseline_fingerprint: str
    statistical_anomaly_score: Score
    history_size: Annotated[int, Field(ge=0, le=2048)]
    insufficient_history: bool
    reason: Literal["insufficient_history", "within_baseline", "deviation"]
    baseline_start: UtcDatetime | None
    baseline_end: UtcDatetime | None
    top_features: Annotated[tuple[str, ...], Field(max_length=12)]
    deviations: Annotated[tuple[FeatureDeviation, ...], Field(max_length=12)]

    @property
    def statistical_score(self) -> float:
        """The standalone score, ready for a future fusion consumer without combining it."""
        return self.statistical_anomaly_score


class StatisticalResult(StatisticalEvaluation):
    """Transport context for one independent statistical inference."""

    feature_vector_id: UUID
    event_id: UUID
    host_id: Identifier
    feature_schema_version: str
    observation_time: UtcDatetime
    known_at: UtcDatetime
    inference_timestamp: UtcDatetime

    @property
    def id(self) -> UUID:
        """Deduplicate identical input/policy/baseline, distinguishing changed backfills."""
        return uuid5(
            RESULT_NAMESPACE,
            f"{self.algorithm_version}/{self.policy_fingerprint}/"
            f"{self.baseline_fingerprint}/{self.feature_vector_id}",
        )

    def to_envelope(self, *, producer: str, trace_id: str) -> EventEnvelope:
        """Publish separately from Isolation Forest on the existing anomalies topic."""
        return EventEnvelope(
            event_id=self.id,
            event_type="detector.statistical_scored",
            event_version=1,
            timestamp=self.inference_timestamp,
            producer=producer,
            trace_id=trace_id,
            payload={**self.model_dump(mode="json"), "id": str(self.id)},
        )
