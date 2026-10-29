"""ADIS score semantics for sklearn IsolationForest.score_samples.

sklearn returns the *negative* of the original isolation anomaly measure:
raw = -2**(-mean_path_length / expected_path_length). Negating restores its direction
and [0, 1] scale. This is an isolation measure, not a calibrated attack probability.

``negative-score-samples-v1`` uses that measure as the score. It needs no fitted
calibration, but on real data normal rows sit near 0.5 and strong outliers rarely pass
0.75, so the fusion "high" score (0.7) is almost unreachable (docs/PHASE2_REAL_NETWORK
_REVIEW_20261027_AR.md). ``validation-quantile-v1`` (trainings from 2026-10-27) maps the
measure piecewise-linearly so that the ``quantile`` of the *validation* partition's
measures scores exactly 0.5, like the Autoencoder: below it, ``0.5·m/q``; above it,
``0.5 + 0.5·(m - q)/(1 - q)``. Monotonic, bounded, fitted on validation only.
"""

import math
from typing import Annotated, Literal, Self

from pydantic import BaseModel, ConfigDict, Field, model_validator

from packages.detection.errors import InvalidScoreError

Measure = Annotated[float, Field(gt=0, lt=1, allow_inf_nan=False)]


class ScoreNormalization(BaseModel):
    """Versioned, deterministic mapping of finite raw scores to an anomaly score in [0, 1]."""

    model_config = ConfigDict(frozen=True, extra="forbid")
    version: Literal["negative-score-samples-v1", "validation-quantile-v1"] = (
        "negative-score-samples-v1"
    )
    raw_method: Literal["score_samples"] = "score_samples"
    quantile: Annotated[float, Field(ge=0.5, lt=1, allow_inf_nan=False)] | None = None
    reference: Measure | None = None
    """The validation measure at ``quantile`` (scores 0.5)."""

    @model_validator(mode="after")
    def _calibrated(self) -> Self:
        calibrated = self.version == "validation-quantile-v1"
        if calibrated != (self.quantile is not None) or calibrated != (self.reference is not None):
            raise ValueError("exactly the calibrated version carries a quantile and reference")
        return self

    @classmethod
    def calibrated(cls, validation_raw: list[float], quantile: float = 0.99) -> Self:
        """Fit the reference on validation raw scores (never on training or test rows).

        Raises:
            ValueError: Empty or non-finite input, or a degenerate reference.
        """
        measures = sorted(min(1.0, max(0.0, -value)) for value in validation_raw)
        if not measures or not all(math.isfinite(value) for value in measures):
            raise ValueError("calibration needs finite validation scores")
        position = quantile * (len(measures) - 1)
        lower, upper = math.floor(position), math.ceil(position)
        reference = measures[lower] + (measures[upper] - measures[lower]) * (position - lower)
        reference = min(max(reference, 1e-6), 1 - 1e-6)
        return cls(version="validation-quantile-v1", quantile=quantile, reference=reference)

    def normalize(self, raw_score: float) -> float:
        """Return a finite anomaly score; refuse NaN/inf instead of hiding model failure."""
        if not math.isfinite(raw_score):
            raise InvalidScoreError("model returned a non-finite score")
        measure = min(1.0, max(0.0, -raw_score))
        if self.reference is None:
            return measure
        if measure <= self.reference:
            return 0.5 * measure / self.reference
        return min(1.0, 0.5 + 0.5 * (measure - self.reference) / (1 - self.reference))
