"""ADIS score semantics for sklearn IsolationForest.score_samples.

sklearn returns the *negative* of the original isolation anomaly measure:
raw = -2**(-mean_path_length / expected_path_length). Negating restores its direction
and [0, 1] scale. This is an isolation measure, not a calibrated attack probability.
It requires no dataset-fitted calibration and cannot leak validation/test statistics.
"""

import math
from typing import Literal

from pydantic import BaseModel, ConfigDict

from packages.detection.errors import InvalidScoreError


class ScoreNormalization(BaseModel):
    """Versioned, deterministic inversion with defensive clipping of finite scores."""

    model_config = ConfigDict(frozen=True, extra="forbid")
    version: Literal["negative-score-samples-v1"] = "negative-score-samples-v1"
    raw_method: Literal["score_samples"] = "score_samples"

    def normalize(self, raw_score: float) -> float:
        """Return a finite anomaly score; refuse NaN/inf instead of hiding model failure."""
        if not math.isfinite(raw_score):
            raise InvalidScoreError("model returned a non-finite score")
        return min(1.0, max(0.0, -raw_score))
