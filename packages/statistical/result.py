"""Bounded explanations and an independent per-vector statistical score contract."""

import hashlib
import json
from typing import Annotated, Final, Literal, Self
from uuid import UUID, uuid5

from pydantic import BaseModel, ConfigDict, Field, model_validator

from packages.config import StatisticalSettings
from packages.events import EventEnvelope
from packages.events.canonical.v1 import Identifier, UtcDatetime
from packages.features import FEATURE_SET_VERSION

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


class StatisticalPolicy(BaseModel):
    """The scoring policy values that ``policy_fingerprint`` hashes (``STATISTICAL_*``).

    Stored with every result, so a score can be explained and recomputed without the
    configuration that was active when it was produced.
    """

    model_config = ConfigDict(frozen=True, extra="forbid")
    history_seconds: Annotated[int, Field(ge=1)]
    min_history: Annotated[int, Field(ge=1)]
    max_samples: Annotated[int, Field(ge=1)]
    z_threshold: Nonnegative
    z_saturation: Annotated[float, Field(gt=0, allow_inf_nan=False)]
    min_scale: Annotated[float, Field(gt=0, allow_inf_nan=False)]
    min_byte_scale: Annotated[float, Field(gt=0, allow_inf_nan=False)]
    relative_scale: Nonnegative
    top_features: Annotated[int, Field(ge=1, le=12)]

    @classmethod
    def from_settings(cls, settings: StatisticalSettings) -> Self:
        """The policy of validated ``STATISTICAL_*`` settings."""
        return cls.model_validate(
            {name: getattr(settings, f"statistical_{name}") for name in cls.model_fields}
        )

    def fingerprint(self, algorithm_version: str = STATISTICAL_VERSION) -> str:
        """SHA-256 of the algorithm, feature set and every policy value."""
        values = {
            "algorithm": algorithm_version,
            "schema": FEATURE_SET_VERSION,
            **{f"statistical_{name}": getattr(self, name) for name in type(self).model_fields},
        }
        return hashlib.sha256(
            json.dumps(values, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()
        ).hexdigest()


class StatisticalEvaluation(BaseModel):
    """Pure scoring output; zero during warm-up is explicitly not evidence of normality."""

    model_config = ConfigDict(frozen=True, extra="forbid")
    detector: Literal["statistical"] = "statistical"
    algorithm_version: Literal["host-zscore-v1"] = STATISTICAL_VERSION
    policy_fingerprint: str
    policy: StatisticalPolicy
    baseline_fingerprint: str
    statistical_anomaly_score: Score
    history_size: Annotated[int, Field(ge=0, le=2048)]
    insufficient_history: bool
    reason: Literal["insufficient_history", "within_baseline", "deviation"]
    baseline_start: UtcDatetime | None
    baseline_end: UtcDatetime | None
    top_features: Annotated[tuple[str, ...], Field(max_length=12)]
    deviations: Annotated[tuple[FeatureDeviation, ...], Field(max_length=12)]

    @model_validator(mode="after")
    def _policy_matches_fingerprint(self) -> Self:
        if self.policy.fingerprint(self.algorithm_version) != self.policy_fingerprint:
            raise ValueError("statistical policy values disagree with their fingerprint")
        return self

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
        """A version-1 component score for ``adis.detector.scores`` (never a final anomaly)."""
        return EventEnvelope(
            event_id=self.id,
            event_type="detector.statistical_scored",
            event_version=1,
            timestamp=self.inference_timestamp,
            producer=producer,
            trace_id=trace_id,
            payload={**self.model_dump(mode="json"), "id": str(self.id)},
        )
