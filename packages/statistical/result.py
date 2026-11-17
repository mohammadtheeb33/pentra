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
SEASONAL_VERSION: Final = "entity-seasonal-v1"
"""The seasonal detector of feature set 5.0 entity windows (packages/statistical/seasonal.py)."""
SEASONAL_SCHEMA: Final = "5.0"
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


class SeasonalPolicy(BaseModel):
    """The values ``entity-seasonal-v1`` scores with (``STATISTICAL_SEASON_*``, Step 2.21-b).

    The reference of an entity window at ``t`` is the entity's own complete windows within
    ``margin_minutes`` of ``t - w weeks``, for ``w = 1 .. weeks``: the same hour of the
    week, so a lecture hall's Monday morning is compared with earlier Monday mornings.
    """

    model_config = ConfigDict(frozen=True, extra="forbid")
    weeks: Annotated[int, Field(ge=1, le=12)]
    margin_minutes: Annotated[int, Field(ge=1, le=180)]
    min_history: Annotated[int, Field(ge=3, le=2048)]
    max_samples: Annotated[int, Field(ge=3, le=2048)]
    z_threshold: Nonnegative
    z_saturation: Annotated[float, Field(gt=0, allow_inf_nan=False)]
    min_scale: Annotated[float, Field(gt=0, allow_inf_nan=False)]
    min_byte_scale: Annotated[float, Field(gt=0, allow_inf_nan=False)]
    relative_scale: Nonnegative
    top_features: Annotated[int, Field(ge=1, le=12)]

    @model_validator(mode="after")
    def _ordered(self) -> Self:
        if self.z_threshold >= self.z_saturation or self.min_history > self.max_samples:
            raise ValueError("seasonal policy needs z_threshold < z_saturation, min <= max")
        return self

    def fingerprint(self, algorithm_version: str = SEASONAL_VERSION) -> str:
        """SHA-256 of the algorithm, feature set and every policy value."""
        values = {
            "algorithm": algorithm_version,
            "schema": SEASONAL_SCHEMA,
            **{f"season_{name}": getattr(self, name) for name in type(self).model_fields},
        }
        return hashlib.sha256(
            json.dumps(values, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()
        ).hexdigest()


class StatisticalEvaluation(BaseModel):
    """Pure scoring output; zero during warm-up is explicitly not evidence of normality.

    ``host-zscore-v1`` (per-event vectors) carries a :class:`StatisticalPolicy`;
    ``entity-seasonal-v1`` (entity windows, Step 2.21-b) a :class:`SeasonalPolicy`, and its
    deviations' ``baseline_mean`` and ``baseline_stddev`` are the reference's median and
    ``1.4826 * MAD``.
    """

    model_config = ConfigDict(frozen=True, extra="forbid")
    detector: Literal["statistical"] = "statistical"
    algorithm_version: Literal["host-zscore-v1", "entity-seasonal-v1"] = STATISTICAL_VERSION
    policy_fingerprint: str
    policy: StatisticalPolicy | SeasonalPolicy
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
        seasonal = self.algorithm_version == SEASONAL_VERSION
        if seasonal != isinstance(self.policy, SeasonalPolicy):
            raise ValueError("statistical policy kind disagrees with the algorithm")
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
