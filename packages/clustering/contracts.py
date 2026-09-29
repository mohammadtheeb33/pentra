"""Clustering inputs, parameters and results: derived values only, content-addressed ids."""

import re
from datetime import datetime
from typing import Annotated, Final, Literal, Self
from uuid import UUID

from pydantic import (
    AwareDatetime,
    BaseModel,
    ConfigDict,
    Field,
    JsonValue,
    StrictBool,
    StrictInt,
    field_validator,
    model_validator,
)

from packages.clustering.representation import CLUSTER_FEATURE_SET, CLUSTER_FEATURES, encode
from packages.config import ClusteringSettings
from packages.features import FEATURE_NAMES

Probability = Annotated[float, Field(ge=0, le=1, allow_inf_nan=False)]
_CODE: Final = re.compile(r"^[A-Z][A-Z0-9_]{0,63}$")

ExplanationCode = Literal[
    "MULTI_HOST",
    "SINGLE_HOST",
    "HIGH_DETECTOR_AGREEMENT",
    "STATISTICAL_WARMUP_DOMINANT",
    "STABLE",
    "UNSTABLE",
    "STABILITY_NOT_EVALUATED",
]
"""Bounded, stable vocabulary summarizing a cluster."""


class AnomalyPoint(BaseModel):
    """One final anomaly as clustering sees it: derived telemetry, no raw event data.

    Attributes:
        anomaly_result_id: The ``adis.anomaly_results`` row.
        host_id: The affected host; reported in metadata, never a clustering axis.
        observed_at: The feature vector's observation time (event time).
        detected_at: When the final result was produced.
        final_score: The fused anomaly score.
        features: Exactly the 12 windowed behavioral features (non-negative numbers).
        reason_codes: Fusion reason codes of the result.
        statistical_top_features: Features the statistical detector found deviating.
    """

    model_config = ConfigDict(frozen=True, extra="forbid", hide_input_in_errors=True)
    anomaly_result_id: UUID
    host_id: Annotated[str, Field(min_length=1, max_length=255)]
    observed_at: AwareDatetime
    detected_at: AwareDatetime
    final_score: Probability
    features: dict[str, float]
    reason_codes: Annotated[tuple[str, ...], Field(max_length=16)] = ()
    statistical_top_features: Annotated[tuple[str, ...], Field(max_length=12)] = ()

    @field_validator("features")
    @classmethod
    def _derived_features_only(cls, value: dict[str, float]) -> dict[str, float]:
        encode(value)  # exactly the 12 features, finite and non-negative
        return value

    @field_validator("reason_codes")
    @classmethod
    def _codes(cls, value: tuple[str, ...]) -> tuple[str, ...]:
        if any(not _CODE.match(code) for code in value):
            raise ValueError("reason codes must be upper-case identifiers")
        return value

    @field_validator("statistical_top_features")
    @classmethod
    def _feature_names(cls, value: tuple[str, ...]) -> tuple[str, ...]:
        if not set(value) <= set(FEATURE_NAMES):
            raise ValueError("statistical top features must be catalog feature names")
        return value


class ClusteringParameters(BaseModel):
    """Everything that shapes a clustering result; part of the run identity."""

    model_config = ConfigDict(frozen=True, extra="forbid")
    algorithm: Literal["dbscan"] = "dbscan"
    feature_set: Literal["cluster-features-v1"] = CLUSTER_FEATURE_SET
    metric: Literal["euclidean"] = "euclidean"
    eps: Annotated[float, Field(gt=0, le=10, allow_inf_nan=False)] = 1.0
    min_samples: Annotated[StrictInt, Field(ge=2, le=1_000)] = 3
    min_anomaly_score: Probability = 0.7
    stability_rounds: Annotated[StrictInt, Field(ge=0, le=100)] = 10
    stability_fraction: Annotated[float, Field(ge=0.5, le=0.95, allow_inf_nan=False)] = 0.8
    min_stability: Probability = 0.6
    silhouette_sample_size: Annotated[StrictInt, Field(ge=100, le=50_000)] = 5_000
    explanation_features: Annotated[StrictInt, Field(ge=1, le=12)] = 3
    seed: Annotated[StrictInt, Field(ge=0, le=2**32 - 1)] = 42

    @classmethod
    def from_settings(cls, settings: ClusteringSettings) -> Self:
        """The parameters of validated ``CLUSTER_*`` settings."""
        return cls(
            eps=settings.cluster_eps,
            min_samples=settings.cluster_min_samples,
            min_anomaly_score=settings.cluster_min_anomaly_score,
            stability_rounds=settings.cluster_stability_rounds,
            stability_fraction=settings.cluster_stability_fraction,
            min_stability=settings.cluster_min_stability,
            silhouette_sample_size=settings.cluster_silhouette_sample_size,
            explanation_features=settings.cluster_explanation_features,
            seed=settings.cluster_seed,
        )


class FeatureEffect(BaseModel):
    """How a cluster differs from all anomalies of its run on one feature."""

    model_config = ConfigDict(frozen=True, extra="forbid")
    feature: str
    direction: Literal["higher", "lower", "similar"]
    effect_orders_of_magnitude: float
    cluster_median: Annotated[float, Field(ge=0)]
    run_median: Annotated[float, Field(ge=0)]


class ClusterExplanation(BaseModel):
    """Why the members belong together, in derived and bounded terms only."""

    model_config = ConfigDict(frozen=True, extra="forbid")
    codes: tuple[ExplanationCode, ...]
    distinguishing_features: tuple[FeatureEffect, ...]
    reason_code_share: dict[str, float]
    statistical_top_feature_share: dict[str, float]


class Cluster(BaseModel):
    """One DBSCAN cluster of a run, with its metadata and explanation."""

    model_config = ConfigDict(frozen=True, extra="forbid")
    id: UUID
    label: Annotated[StrictInt, Field(ge=0)]
    member_ids: tuple[UUID, ...]
    core_ids: tuple[UUID, ...]
    distances: tuple[float, ...] = Field(description="Distance of each member to the centroid.")
    size: Annotated[StrictInt, Field(ge=1)]
    host_count: Annotated[StrictInt, Field(ge=1)]
    first_seen: datetime
    last_seen: datetime
    mean_anomaly_score: Probability
    max_anomaly_score: Probability
    centroid: dict[str, float]
    radius: Annotated[float, Field(ge=0)] = Field(description="Mean distance to the centroid.")
    stability: Probability | None
    explanation: ClusterExplanation

    @model_validator(mode="after")
    def _consistent(self) -> Self:
        if (
            self.size != len(self.member_ids)
            or len(self.distances) != self.size
            or not self.core_ids
            or not set(self.core_ids) <= set(self.member_ids)
            or len(set(self.member_ids)) != self.size
            or self.first_seen > self.last_seen
            or set(self.centroid) != set(CLUSTER_FEATURES)
        ):
            raise ValueError("inconsistent cluster")
        return self


class ClusteringRun(BaseModel):
    """A complete, content-addressed DBSCAN run over one window of anomalies."""

    model_config = ConfigDict(frozen=True, extra="forbid")
    id: UUID
    parameters: ClusteringParameters
    window_start: AwareDatetime
    window_end: AwareDatetime
    input_sha256: Annotated[str, Field(pattern=r"^[a-f0-9]{64}$")]
    input_count: Annotated[StrictInt, Field(ge=0)]
    noise_ids: tuple[UUID, ...]
    clusters: tuple[Cluster, ...]
    quality: dict[str, JsonValue]
    triggers_response: StrictBool = False  # clustering only describes; it never acts

    @model_validator(mode="after")
    def _consistent(self) -> Self:
        clustered = sum(cluster.size for cluster in self.clusters)
        if self.window_start >= self.window_end:
            raise ValueError("window_start must be before window_end")
        if clustered + len(self.noise_ids) != self.input_count:
            raise ValueError("every input is in exactly one cluster or noise")
        if self.triggers_response:
            raise ValueError("clustering never triggers a response")
        return self

    @property
    def clustered_count(self) -> int:
        """Inputs that belong to a cluster."""
        return sum(cluster.size for cluster in self.clusters)
