"""Dynamic detection levels (pentra.pdf §3, step 4): pure, bounded, versioned adaptation.

The final fused score falls into one of four levels whose base starts are the
specification's bands (low 0.3, medium 0.5, high 0.7, critical 0.9; below low is
``none``). The starts adapt to the host's context (``adaptive-quantile-v1``):

1. **Context.** The host's own earlier final scores under the same fusion version, read
   causally by the caller. Scores at or above the *base* high start are excluded, so an
   ongoing attack is never learned as normal. The first context with enough samples
   wins: the same UTC hour of day over ``host_hour_days`` (``host_hour``), else the
   last ``host_hours`` (``host``), else none (``base``: warm-up, no shift).
2. **Shift.** ``q`` is the context's ``quantile``; ``offset = clamp(q + margin - low,
   -max_lower, +max_raise)``. Each start ``t`` becomes ``t + offset·(1 - t)/(1 - low)``:
   the low start moves by exactly ``offset``, higher starts proportionally less, the
   order is kept, every start stays in (0, 1), and the critical start moves by at most
   ``max_raise·(1 - critical)/(1 - low)`` (0.021 with the defaults), so a slowly rising
   host cannot hide a critical score.

Everything is deterministic: no clock, no I/O, no randomness. :class:`LevelEvidence`
records what was used so a stored result can be checked and explained.
"""

import hashlib
import json
import math
from collections.abc import Iterable, Sequence
from datetime import timedelta
from itertools import pairwise
from typing import Annotated, Final, Literal, Self
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, StrictBool, StrictInt, model_validator

from packages.config import DetectionLevelSettings
from packages.events.canonical.v1 import UtcDatetime

DetectionLevel = Literal["none", "low", "medium", "high", "critical"]
"""A final anomaly's level, least to most severe."""

DETECTION_LEVELS: Final[tuple[DetectionLevel, ...]] = ("none", "low", "medium", "high", "critical")
"""All levels, least to most severe; the index is the number of starts a score reaches."""

ThresholdContext = Literal["host_hour", "host", "base"]
"""Which history adapted the starts: same host and hour, same host, or none (warm-up)."""

LEVEL_ALGORITHM: Final = "adaptive-quantile-v1"

Start = Annotated[float, Field(strict=True, gt=0, lt=1, allow_inf_nan=False)]
Score = Annotated[float, Field(strict=True, ge=0, le=1, allow_inf_nan=False)]
Fraction = Annotated[float, Field(strict=True, ge=0, le=0.5, allow_inf_nan=False)]


class LevelThresholds(BaseModel):
    """The four inclusive level starts; they strictly increase and lie in (0, 1)."""

    model_config = ConfigDict(frozen=True, extra="forbid")
    low: Start
    medium: Start
    high: Start
    critical: Start

    @model_validator(mode="after")
    def _ordered(self) -> Self:
        if any(lower >= upper for lower, upper in pairwise(self.starts)):
            raise ValueError("level starts must strictly increase: low < medium < high < critical")
        return self

    @property
    def starts(self) -> tuple[float, float, float, float]:
        """The starts in level order."""
        return (self.low, self.medium, self.high, self.critical)

    def level(self, score: float) -> DetectionLevel:
        """The level of ``score``; starts are inclusive, like the response policy bands."""
        return DETECTION_LEVELS[sum(score >= start for start in self.starts)]


class LevelPolicy(BaseModel):
    """Every value the level classification reads; it is part of the fusion version."""

    model_config = ConfigDict(frozen=True, extra="forbid")
    algorithm: Literal["adaptive-quantile-v1"] = LEVEL_ALGORITHM
    base: LevelThresholds
    adaptive: StrictBool
    host_hour_days: Annotated[StrictInt, Field(ge=1, le=90)]
    host_hours: Annotated[StrictInt, Field(ge=1, le=720)]
    min_host_hour_samples: Annotated[StrictInt, Field(ge=1, le=100_000)]
    min_host_samples: Annotated[StrictInt, Field(ge=1, le=100_000)]
    quantile: Annotated[float, Field(strict=True, ge=0.5, lt=1, allow_inf_nan=False)]
    margin: Fraction
    max_raise: Fraction
    max_lower: Fraction
    max_samples: Annotated[StrictInt, Field(ge=10, le=10_000)]

    @model_validator(mode="after")
    def _bounded_shift(self) -> Self:
        if self.max_lower >= self.base.low:
            raise ValueError("max_lower must be below the base low start")
        if self.max_raise >= 1 - self.base.low:
            # The shift factor offset / (1 - low) stays below 1, so every start stays below 1.
            raise ValueError("max_raise must be below 1 - low")
        if self.max_samples < 2 * (self.host_hour_days + 1):
            # Every day of the hour context gets at least one sample within the bound.
            raise ValueError("max_samples must be at least 2 * (host_hour_days + 1)")
        return self

    @property
    def history_horizon(self) -> timedelta:
        """How far back the caller must read: the longer of the two contexts."""
        return max(timedelta(days=self.host_hour_days), timedelta(hours=self.host_hours))

    @classmethod
    def from_settings(cls, settings: DetectionLevelSettings) -> Self:
        """Copy the validated ``DETECTION_LEVEL_*`` settings into a policy snapshot."""
        return cls(
            base=LevelThresholds(
                low=settings.detection_level_low,
                medium=settings.detection_level_medium,
                high=settings.detection_level_high,
                critical=settings.detection_level_critical,
            ),
            adaptive=settings.detection_level_adaptive,
            host_hour_days=settings.detection_level_host_hour_days,
            host_hours=settings.detection_level_host_hours,
            min_host_hour_samples=settings.detection_level_min_host_hour_samples,
            min_host_samples=settings.detection_level_min_host_samples,
            quantile=settings.detection_level_quantile,
            margin=settings.detection_level_margin,
            max_raise=settings.detection_level_max_raise,
            max_lower=settings.detection_level_max_lower,
            max_samples=settings.detection_level_max_samples,
        )


class ScoreSample(BaseModel):
    """One earlier final score of the host: its result, observation time and score."""

    model_config = ConfigDict(frozen=True, extra="forbid")
    anomaly_id: UUID
    observed_at: UtcDatetime
    score: Score


class LevelEvidence(BaseModel):
    """What adapted the starts of one result, enough to recheck and explain it."""

    model_config = ConfigDict(frozen=True, extra="forbid")
    algorithm: Literal["adaptive-quantile-v1"] = LEVEL_ALGORITHM
    context: ThresholdContext
    context_hour: Annotated[StrictInt, Field(ge=0, le=23)] | None
    history_size: Annotated[StrictInt, Field(ge=0, le=10_000)]
    context_size: Annotated[StrictInt, Field(ge=0, le=10_000)]
    context_quantile: Score | None
    offset: Annotated[float, Field(strict=True, ge=-0.5, le=0.5, allow_inf_nan=False)]
    thresholds: LevelThresholds
    history_sha256: Annotated[str, Field(pattern=r"^[a-f0-9]{64}$")]

    def check(self, policy: LevelPolicy) -> None:
        """Recompute everything derivable from ``policy``; raise ``ValueError`` on any gap.

        The history itself is not stored, so its selection is trusted through
        ``history_sha256``; the arithmetic, bounds and context rules are rechecked.
        """
        if self.context_size > self.history_size:
            raise ValueError("a context cannot hold more samples than were read")
        if self.context == "base":
            if self.context_quantile is not None or self.offset != 0 or self.context_size:
                raise ValueError("base thresholds carry no context and no shift")
            if self.context_hour is not None:
                raise ValueError("base thresholds have no hour context")
        else:
            minimum = (
                policy.min_host_hour_samples
                if self.context == "host_hour"
                else policy.min_host_samples
            )
            if not policy.adaptive or self.context_quantile is None or self.context_size < minimum:
                raise ValueError("an adapted context needs adaptation and enough samples")
            if (self.context == "host_hour") != (self.context_hour is not None):
                raise ValueError("only an hour context names its hour")
            if self.offset != shift_offset(self.context_quantile, policy):
                raise ValueError("offset disagrees with the context quantile")
        if self.thresholds != shifted(policy.base, self.offset):
            raise ValueError("thresholds disagree with the base starts and offset")


def quantile(values: Sequence[float], fraction: float) -> float:
    """Linear-interpolation quantile (NumPy's default), deterministic and exact for one value.

    Raises:
        ValueError: ``values`` is empty or ``fraction`` is outside [0, 1].
    """
    if not values or not 0 <= fraction <= 1:
        raise ValueError("quantile needs values and a fraction in [0, 1]")
    ordered = sorted(values)
    position = fraction * (len(ordered) - 1)
    lower = math.floor(position)
    upper = min(lower + 1, len(ordered) - 1)
    return ordered[lower] + (ordered[upper] - ordered[lower]) * (position - lower)


def shift_offset(context_quantile: float, policy: LevelPolicy) -> float:
    """``clamp(q + margin - low, -max_lower, +max_raise)``."""
    raw = context_quantile + policy.margin - policy.base.low
    return min(policy.max_raise, max(-policy.max_lower, raw))


def shifted(base: LevelThresholds, offset: float) -> LevelThresholds:
    """Move every start toward 1 (or 0) in proportion to its distance from 1."""
    factor = offset / (1 - base.low)
    return LevelThresholds(
        low=base.low + offset,
        medium=base.medium + factor * (1 - base.medium),
        high=base.high + factor * (1 - base.high),
        critical=base.critical + factor * (1 - base.critical),
    )


def history_fingerprint(samples: Iterable[ScoreSample]) -> str:
    """SHA-256 of every sample read, in a canonical order, before any exclusion."""
    ordered = sorted(samples, key=lambda sample: (sample.observed_at, str(sample.anomaly_id)))
    canonical = [
        [str(sample.anomaly_id), sample.observed_at.isoformat(), sample.score] for sample in ordered
    ]
    return hashlib.sha256(json.dumps(canonical, separators=(",", ":")).encode()).hexdigest()


def adapt(
    policy: LevelPolicy, samples: Sequence[ScoreSample], *, observed_at: UtcDatetime
) -> LevelEvidence:
    """Select the context, shift the base starts, and record the evidence.

    ``samples`` must already be causal (known before the current result) and belong to
    the same host and fusion version; samples at or after ``observed_at`` or outside
    the horizon are ignored here as a second guard.
    """
    eligible = [
        sample
        for sample in samples
        if sample.observed_at < observed_at and sample.score < policy.base.high
    ]
    hour_since = observed_at - timedelta(days=policy.host_hour_days)
    host_since = observed_at - timedelta(hours=policy.host_hours)
    hour_scores = [
        sample.score
        for sample in eligible
        if sample.observed_at >= hour_since and sample.observed_at.hour == observed_at.hour
    ]
    host_scores = [sample.score for sample in eligible if sample.observed_at >= host_since]
    context: ThresholdContext = "base"
    values: list[float] = []
    if policy.adaptive and len(hour_scores) >= policy.min_host_hour_samples:
        context, values = "host_hour", hour_scores
    elif policy.adaptive and len(host_scores) >= policy.min_host_samples:
        context, values = "host", host_scores
    context_quantile = quantile(values, policy.quantile) if values else None
    offset = 0.0 if context_quantile is None else shift_offset(context_quantile, policy)
    return LevelEvidence(
        context=context,
        context_hour=observed_at.hour if context == "host_hour" else None,
        history_size=len(samples),
        context_size=len(values),
        context_quantile=context_quantile,
        offset=offset,
        thresholds=shifted(policy.base, offset),
        history_sha256=history_fingerprint(samples),
    )
