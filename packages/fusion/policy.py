"""Immutable policy snapshot and content-addressed behavioral revision."""

import hashlib
import json
import math
from typing import Annotated, Literal, Self

from pydantic import BaseModel, ConfigDict, Field, model_validator

from packages.config import FusionSettings
from packages.fusion.levels import LevelPolicy

DetectorName = Literal["isolation_forest", "autoencoder", "statistical"]
DETECTORS: tuple[DetectorName, ...] = ("isolation_forest", "autoencoder", "statistical")
Score = Annotated[float, Field(strict=True, ge=0, le=1, allow_inf_nan=False)]


FusionAlgorithm = Literal["weighted-mean-v1", "weighted-mean-v2", "weighted-mean-v3"]
"""``v1``: strict mode refuses any missing detector, including statistical warm-up.
``v2``: statistical warm-up is an expected abstention in every mode; strict mode refuses
only genuine detector failures. ``v3`` (current): the ``v2`` score plus a detection level
under dynamic thresholds (:mod:`packages.fusion.levels`). Stored ``v1``/``v2`` evidence
keeps its own rules and has no level."""

LEVELLED_ALGORITHMS: frozenset[FusionAlgorithm] = frozenset({"weighted-mean-v3"})
"""Algorithms whose results carry a detection level and its evidence."""


class FusionPolicy(BaseModel):
    """All scoring/degradation/reason behavior participates in the fusion version."""

    model_config = ConfigDict(frozen=True, extra="forbid")
    algorithm: FusionAlgorithm = "weighted-mean-v3"
    revision: Annotated[str, Field(pattern=r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")]
    weights: dict[DetectorName, Score]
    mode: Literal["strict", "degraded"]
    high_score: Annotated[float, Field(strict=True, gt=0, le=1, allow_inf_nan=False)]
    levels: LevelPolicy | None = None

    @model_validator(mode="after")
    def _weights(self) -> Self:
        if set(self.weights) != set(DETECTORS) or not math.isclose(
            math.fsum(self.weights.values()), 1.0, rel_tol=0, abs_tol=1e-9
        ):
            raise ValueError("fusion requires three nonnegative weights summing to one")
        if (self.levels is not None) != self.levelled:
            raise ValueError("exactly the levelled algorithms carry a level policy")
        return self

    @property
    def levelled(self) -> bool:
        """Whether results under this policy carry a detection level."""
        return self.algorithm in LEVELLED_ALGORITHMS

    @property
    def version(self) -> str:
        """Revision plus full SHA-256 of scoring semantics, independent of worker settings.

        A policy without levels hashes exactly as before levels existed, so every stored
        ``v1``/``v2`` version still matches its policy.
        """
        dumped = self.model_dump(mode="json", exclude={"levels"} if self.levels is None else None)
        digest = hashlib.sha256(
            json.dumps(dumped, sort_keys=True, separators=(",", ":")).encode()
        ).hexdigest()
        return f"{self.revision}:{digest}"

    @classmethod
    def from_settings(cls, settings: FusionSettings) -> "FusionPolicy":
        """Copy central configuration into the persisted pure policy contract."""
        levelled = settings.fusion_algorithm in LEVELLED_ALGORITHMS
        return cls(
            algorithm=settings.fusion_algorithm,
            revision=settings.fusion_policy_revision,
            weights={
                "isolation_forest": settings.fusion_if_weight,
                "autoencoder": settings.fusion_ae_weight,
                "statistical": settings.fusion_stat_weight,
            },
            mode=settings.fusion_mode,
            high_score=settings.fusion_high_score,
            levels=LevelPolicy.from_settings(settings) if levelled else None,
        )
