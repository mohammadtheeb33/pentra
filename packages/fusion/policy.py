"""Immutable policy snapshot and content-addressed behavioral revision."""

import hashlib
import json
import math
from typing import Annotated, Literal, Self

from pydantic import BaseModel, ConfigDict, Field, model_validator

from packages.config import FusionSettings

DetectorName = Literal["isolation_forest", "autoencoder", "statistical"]
DETECTORS: tuple[DetectorName, ...] = ("isolation_forest", "autoencoder", "statistical")
Score = Annotated[float, Field(strict=True, ge=0, le=1, allow_inf_nan=False)]


FusionAlgorithm = Literal["weighted-mean-v1", "weighted-mean-v2"]
"""``v1``: strict mode refuses any missing detector, including statistical warm-up.
``v2`` (current): statistical warm-up is an expected abstention in every mode; strict
mode refuses only genuine detector failures. Stored ``v1`` evidence keeps ``v1`` rules."""


class FusionPolicy(BaseModel):
    """All scoring/degradation/reason behavior participates in the fusion version."""

    model_config = ConfigDict(frozen=True, extra="forbid")
    algorithm: FusionAlgorithm = "weighted-mean-v2"
    revision: Annotated[str, Field(pattern=r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")]
    weights: dict[DetectorName, Score]
    mode: Literal["strict", "degraded"]
    high_score: Annotated[float, Field(strict=True, gt=0, le=1, allow_inf_nan=False)]

    @model_validator(mode="after")
    def _weights(self) -> Self:
        if set(self.weights) != set(DETECTORS) or not math.isclose(
            math.fsum(self.weights.values()), 1.0, rel_tol=0, abs_tol=1e-9
        ):
            raise ValueError("fusion requires three nonnegative weights summing to one")
        return self

    @property
    def version(self) -> str:
        """Revision plus full SHA-256 of scoring semantics, independent of worker settings."""
        digest = hashlib.sha256(
            json.dumps(self.model_dump(mode="json"), sort_keys=True, separators=(",", ":")).encode()
        ).hexdigest()
        return f"{self.revision}:{digest}"

    @classmethod
    def from_settings(cls, settings: FusionSettings) -> "FusionPolicy":
        """Copy central configuration into the persisted pure policy contract."""
        return cls(
            revision=settings.fusion_policy_revision,
            weights={
                "isolation_forest": settings.fusion_if_weight,
                "autoencoder": settings.fusion_ae_weight,
                "statistical": settings.fusion_stat_weight,
            },
            mode=settings.fusion_mode,
            high_score=settings.fusion_high_score,
        )
