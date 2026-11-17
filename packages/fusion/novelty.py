"""Novelty (pentra.pdf, deviation from normal): how far a host exceeds a benign baseline.

Danger rules (:mod:`packages.fusion.danger`) encode known attack patterns with fixed
values. Novelty encodes none: it measures how unusual each windowed feature of a vector
is *upward* against a baseline learned from a period the operator declared clean, so an
attack nobody wrote a rule for still stands out when it makes the host busier, wider or
more repetitive than it ever was (docs/ZERO_DAY_EVALUATION_AR.md: floods and scans are
visible in one-minute windows, not in single flows).

* Per feature, the evidence of value ``x`` is ``e = -log10(1 - p + 1/(n+1))`` with ``p``
  the share of baseline values strictly below ``x`` (a lower bound when the baseline was
  compressed, so compression never adds evidence), plus ``log10((1+x)/(1+max))`` beyond
  the clean maximum (:meth:`NoveltyBaseline.feature_evidence`). Only the upper tail counts.
* The combined evidence is the largest feature evidence. Its thresholds for the medium,
  high and critical levels are quantiles at ``1 - budget`` of the combined evidence on a
  calibration half of the clean period the reference half never saw, so the false
  alarm rate on clean traffic is the budget by construction.
* The score maps the combined evidence onto the base level starts exactly like a danger
  rule; fusion ``weighted-mean-v5`` takes ``max(S, danger, novelty)``.

Pure and deterministic: the score depends only on the vector, the policy and the baseline,
whose SHA-256 is part of the policy (and therefore of the fusion version).
"""

import functools
import hashlib
import json
import math
from bisect import bisect_left
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Annotated, Final, Literal, Self

import numpy as np
from pydantic import BaseModel, ConfigDict, Field, model_validator

from packages.events.canonical.v1 import UtcDatetime
from packages.features import FeatureType, feature_catalog
from packages.fusion.errors import NoveltyBaselineError

Score = Annotated[float, Field(strict=True, ge=0, le=1, allow_inf_nan=False)]
Evidence = Annotated[float, Field(ge=0, allow_inf_nan=False)]
BASELINE_FORMAT: Final = "adis-novelty-baseline-v1"
MAX_KNOTS: Final = 4_096
"""Distinct values kept per feature; beyond it, values at fixed levels (tail-dense)."""
TOP_EVIDENCE: Final = 5


def novelty_features(feature_set_version: str) -> tuple[str, ...]:
    """The features novelty reads: every windowed feature of the set (not calendar ones)."""
    return tuple(
        spec.name
        for spec in feature_catalog(feature_set_version)
        if spec.type is not FeatureType.CYCLIC
    )


def evidence_of(share_below: float, reference_rows: int) -> float:
    """``-log10(1 - p + 1/(n+1))``, clipped at 0 (no evidence below the baseline)."""
    return max(0.0, -math.log10(1 - share_below + 1 / (reference_rows + 1)))


class NoveltyBaseline(BaseModel):
    """A benign baseline artifact (``ml/training/novelty_baseline.py`` writes it)."""

    model_config = ConfigDict(frozen=True, extra="forbid")
    format: Literal["adis-novelty-baseline-v1"] = BASELINE_FORMAT
    feature_set_version: str
    features: tuple[str, ...]
    knots: dict[str, tuple[tuple[float, float], ...]]
    """Per feature: ``(value, share of reference values <= value)``, values ascending."""
    reference_rows: Annotated[int, Field(ge=1)]
    calibration_rows: Annotated[int, Field(ge=1)]
    budgets: tuple[float, float, float]
    """Clean-traffic alarm budgets of the medium, high and critical thresholds."""
    thresholds: tuple[float, float, float]
    period_start: UtcDatetime
    period_end: UtcDatetime
    created_at: UtcDatetime

    @model_validator(mode="after")
    def _valid(self) -> Self:
        if self.features != novelty_features(self.feature_set_version):
            raise ValueError("baseline features must be the windowed features of its set")
        if set(self.knots) != set(self.features):
            raise ValueError("baseline needs knots for every feature")
        for name, points in self.knots.items():
            values = [value for value, _ in points]
            shares = [share for _, share in points]
            if not points or values != sorted(set(values)) or shares != sorted(shares):
                raise ValueError(f"knots of {name} must ascend")
            if not all(0 < share <= 1 for share in shares):
                raise ValueError(f"knot shares of {name} must lie in (0, 1]")
        if not 0 < self.budgets[2] < self.budgets[1] < self.budgets[0] < 1:
            raise ValueError("budgets must decrease from medium to critical within (0, 1)")
        if not 0 < self.thresholds[0] < self.thresholds[1] < self.thresholds[2]:
            raise ValueError("thresholds must increase from medium to critical")
        if self.period_end <= self.period_start:
            raise ValueError("the clean period must end after it starts")
        return self

    @functools.cached_property
    def sha256(self) -> str:
        """Content address of the canonical JSON form (computed once: the model is frozen).

        Fusion reads it for every vector it scores; serializing thousands of knots each
        time cost about 12 ms per read.
        """
        document = json.dumps(
            self.model_dump(mode="json"), sort_keys=True, separators=(",", ":")
        ).encode()
        return hashlib.sha256(document).hexdigest()

    def share_below(self, feature: str, value: float) -> float:
        """Share of reference values strictly below ``value`` (a lower bound)."""
        points = self.knots[feature]
        index = bisect_left(points, (value, -1.0)) - 1  # the largest knot value < value
        return 0.0 if index < 0 else points[index][1]

    def feature_evidence(self, feature: str, value: float) -> float:
        """Upper-tail evidence of one value.

        Percentile evidence saturates at ``log10(n + 1)`` beyond the clean maximum, where a
        value just above it and one a hundred times larger would tie. Beyond the maximum
        each decade of ``(1 + value) / (1 + maximum)`` therefore adds one unit, the unit of
        the percentile evidence, so a flood ranks above a slightly busy minute.
        """
        evidence = evidence_of(self.share_below(feature, value), self.reference_rows)
        maximum = self.knots[feature][-1][0]
        if value > maximum:
            evidence += math.log10((1 + value) / (1 + max(maximum, 0.0)))
        return evidence

    def evidence(self, values: Mapping[str, int | float]) -> dict[str, float]:
        """Upper-tail evidence of every baseline feature present in ``values``."""
        return {
            name: self.feature_evidence(name, float(values[name]))
            for name in self.features
            if name in values
        }


class NoveltyPolicy(BaseModel):
    """What the fusion version pins: the baseline's identity, thresholds and level starts."""

    model_config = ConfigDict(frozen=True, extra="forbid")
    baseline_sha256: Annotated[str, Field(pattern=r"^[a-f0-9]{64}$")]
    feature_set_version: str
    thresholds: tuple[float, float, float]
    medium: Score
    high: Score
    critical: Score

    @model_validator(mode="after")
    def _valid(self) -> Self:
        if not 0 < self.thresholds[0] < self.thresholds[1] < self.thresholds[2]:
            raise ValueError("novelty thresholds must increase from medium to critical")
        if not 0 < self.medium < self.high < self.critical < 1:
            raise ValueError("novelty level starts must increase within (0, 1)")
        return self

    @classmethod
    def of(
        cls, baseline: NoveltyBaseline, *, medium: float, high: float, critical: float
    ) -> "NoveltyPolicy":
        """The policy of ``baseline`` under the given level starts."""
        return cls(
            baseline_sha256=baseline.sha256,
            feature_set_version=baseline.feature_set_version,
            thresholds=baseline.thresholds,
            medium=medium,
            high=high,
            critical=critical,
        )


class NoveltyEvidence(BaseModel):
    """One feature's value and evidence against the baseline."""

    model_config = ConfigDict(frozen=True, extra="forbid")
    feature: str
    value: Annotated[float, Field(ge=0, allow_inf_nan=False)]
    evidence: Evidence


class NoveltyAssessment(BaseModel):
    """The novelty score, the combined evidence and the strongest features behind it."""

    model_config = ConfigDict(frozen=True, extra="forbid")
    score: Score
    combined_evidence: Evidence
    top: Annotated[tuple[NoveltyEvidence, ...], Field(max_length=TOP_EVIDENCE)]

    @model_validator(mode="after")
    def _consistent(self) -> Self:
        if self.top and self.combined_evidence != self.top[0].evidence:
            raise ValueError("combined evidence must be the strongest feature's evidence")
        return self


def novelty_score(policy: NoveltyPolicy, combined: float) -> float:
    """Piecewise-linear map of ``combined`` onto the level starts (0 up to ``medium``)."""
    medium, high, critical = policy.thresholds
    if combined <= medium:  # strictly above, as the calibration quantile flags
        return 0.0
    if combined < high:
        return policy.medium + (combined - medium) / (high - medium) * (policy.high - policy.medium)
    if combined < critical:
        return policy.high + (combined - high) / (critical - high) * (policy.critical - policy.high)
    # Above critical: approach 1 without reaching it, so stronger evidence still ranks higher.
    return policy.critical + (1 - policy.critical) * 0.9 * (1 - critical / combined)


def assess_novelty(
    policy: NoveltyPolicy, baseline: NoveltyBaseline, values: Mapping[str, int | float]
) -> NoveltyAssessment:
    """Evaluate ``values`` (a vector of the baseline's feature set) against the baseline.

    Raises:
        ValueError: When the baseline is not the one the policy pins, or ``values`` is
            not of its feature set.
    """
    if baseline.sha256 != policy.baseline_sha256:
        raise ValueError("novelty baseline differs from the one the fusion policy pins")
    if set(baseline.features) - set(values):
        raise ValueError("vector lacks features of the novelty baseline")
    evidence = baseline.evidence(values)
    ranked = sorted(evidence.items(), key=lambda item: (-item[1], item[0]))[:TOP_EVIDENCE]
    combined = ranked[0][1] if ranked else 0.0
    return NoveltyAssessment(
        score=novelty_score(policy, combined),
        combined_evidence=combined,
        top=tuple(
            NoveltyEvidence(feature=name, value=float(values[name]), evidence=value)
            for name, value in ranked
            if value > 0
        ),
    )


def load_baseline(path: Path, expected_sha256: str) -> NoveltyBaseline:
    """Read the baseline at ``path`` and require the approved content address.

    Raises:
        NoveltyBaselineError: The file is unreadable, invalid, or has another SHA-256.
    """
    try:
        baseline = NoveltyBaseline.model_validate_json(path.read_bytes())
    except (OSError, ValueError):
        raise NoveltyBaselineError("the novelty baseline file is unreadable or invalid") from None
    if baseline.sha256 != expected_sha256:
        raise NoveltyBaselineError("the novelty baseline is not the approved one (SHA-256)")
    return baseline


def _knots(values: np.ndarray, rows: int) -> tuple[tuple[float, float], ...]:
    """``(value, share <= value)`` per distinct value, or at tail-dense levels if too many."""
    distinct, counts = np.unique(values.astype(np.float64), return_counts=True)
    shares = np.cumsum(counts) / rows
    if len(distinct) > MAX_KNOTS:
        levels = np.unique(
            np.concatenate(
                [
                    np.linspace(0, 0.99, MAX_KNOTS // 2),
                    1 - np.geomspace(0.01, 1 / rows, MAX_KNOTS // 2),
                ]
            )
        )
        picks = np.unique(np.searchsorted(shares, levels, side="left").clip(0, len(distinct) - 1))
        distinct, shares = distinct[picks], shares[picks]
    return tuple((float(v), float(min(s, 1.0))) for v, s in zip(distinct, shares, strict=True))


def _increasing(thresholds: Sequence[float]) -> tuple[float, float, float]:
    """Force ``0 < t1 < t2 < t3`` (ties occur when the calibration half is small)."""
    out: list[float] = []
    for value in thresholds:
        floor = math.nextafter(out[-1], math.inf) if out else 1e-9
        out.append(max(float(value), floor))
    return out[0], out[1], out[2]


def fit_baseline(
    feature_set_version: str,
    reference: Sequence[Mapping[str, int | float]],
    calibration: Sequence[Mapping[str, int | float]],
    *,
    budgets: tuple[float, float, float],
    period_start: UtcDatetime,
    period_end: UtcDatetime,
    created_at: UtcDatetime,
) -> NoveltyBaseline:
    """Learn knots from ``reference`` and thresholds from ``calibration`` (both clean).

    Raises:
        ValueError: When either half is empty or the budgets are invalid.
    """
    if not reference or not calibration:
        raise ValueError("both halves of the clean period need vectors")
    features = novelty_features(feature_set_version)
    knots = {
        name: _knots(np.asarray([float(row[name]) for row in reference]), len(reference))
        for name in features
    }
    draft = NoveltyBaseline(
        feature_set_version=feature_set_version,
        features=features,
        knots=knots,
        reference_rows=len(reference),
        calibration_rows=len(calibration),
        budgets=budgets,
        thresholds=(1.0, 2.0, 3.0),
        period_start=period_start,
        period_end=period_end,
        created_at=created_at,
    )
    combined = np.asarray([max(draft.evidence(row).values(), default=0.0) for row in calibration])
    thresholds = _increasing(
        [float(np.quantile(combined, 1 - budget, method="higher")) for budget in budgets]
    )
    return NoveltyBaseline.model_validate({**draft.model_dump(), "thresholds": thresholds})
