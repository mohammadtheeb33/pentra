"""Known-threat evidence in a ``weighted-mean-v6`` decision (Step 2.13, annex F-b).

The network's known-threat model (a bundle member) gives the probability that a vector
is a known attack. At its operating threshold ``t`` (chosen on SELECT) the evidence starts
at the ``medium`` level and rises linearly to the ``critical`` start at probability 1. The
joint calibration's ``scale`` raises the threshold: ``t' = t + scale * known_margin_max *
(1 - t)``, like it raises the novelty thresholds.

An **eligible** model (annex F-c) takes part in the full path like the other evidence; an
ineligible one is **shadow** evidence: recorded with its probability and score, never
raising a level. Pure functions shared by the engine and the result validator.
"""

from typing import Annotated
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field

from packages.fusion.network import KnownInput, OperatingPoint

Score = Annotated[float, Field(strict=True, ge=0, le=1, allow_inf_nan=False)]
Probability = Annotated[float, Field(ge=0, le=1, allow_inf_nan=False)]


class KnownAssessment(BaseModel):
    """Stored known-threat evidence of one result."""

    model_config = ConfigDict(frozen=True, extra="forbid")
    probability: Probability
    threshold: Annotated[float, Field(gt=0, le=1, allow_inf_nan=False)]
    effective_threshold: Annotated[float, Field(gt=0, le=1, allow_inf_nan=False)]
    score: Score
    enforced: bool
    """Whether the model is eligible to raise a level (else shadow evidence)."""
    model_name: str
    model_version: str
    registry_version_id: UUID


def effective_threshold(threshold: float, point: OperatingPoint | None) -> float:
    """The operating threshold raised by the calibrated ``scale``."""
    if point is None:
        return threshold
    return threshold + point.scale * point.known_margin_max * (1 - threshold)


def known_score(probability: float, threshold: float, *, medium: float, critical: float) -> float:
    """0 below ``threshold``; from the ``medium`` start at it to the ``critical`` start at 1."""
    if probability < threshold:
        return 0.0
    if threshold >= 1:
        return medium
    return medium + (probability - threshold) / (1 - threshold) * (critical - medium)


def assess_known(
    known: KnownInput, point: OperatingPoint | None, *, medium: float, critical: float
) -> KnownAssessment:
    """The stored evidence of ``known`` at the bundle's operating point."""
    threshold = min(1.0, max(known.threshold, 1e-9))
    raised = effective_threshold(threshold, point)
    return KnownAssessment(
        probability=known.probability,
        threshold=threshold,
        effective_threshold=raised,
        score=known_score(known.probability, raised, medium=medium, critical=critical),
        enforced=known.eligible,
        model_name=known.model_name,
        model_version=known.model_version,
        registry_version_id=known.registry_version_id,
    )


__all__ = ["KnownAssessment", "KnownInput", "assess_known", "effective_threshold", "known_score"]
