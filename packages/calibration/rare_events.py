"""Upper confidence bounds for rare alert counts and clustered alert shares (Step 2.12-d).

docs/PHASE2_DEVELOPMENT_PLAN.md 2.12-d and docs/PHASE2_DEV_PREREGISTRATION.md §3.

* **Incidents are rare**: their bound is the exact one-sided Poisson bound
  ``chi2_c(2(k+1)) / 2T`` (:func:`poisson_upper`). A bootstrap is never used for them: with
  no incident observed every resample is empty and its upper bound is a misleading 0.
* **Overdispersion**: when daily counts vary more than Poisson allows (variance/mean
  above 1 with significance), the bound is widened with the quasi-Poisson effective count
  ``phi * bound(k / phi)`` (:func:`dispersion`, :func:`quasi_poisson_upper`).
* **Vector shares are clustered** (one busy hour holds many alerting vectors): the bound
  is the larger of a block bootstrap over time blocks (when at least ``min_alert_blocks``
  blocks hold an alert) and the quasi-Poisson bound with the blocks' dispersion. It is
  never 0: with no alert the bound is ``3.00 / N`` like any Poisson bound.

Pure and deterministic (the bootstrap draws from a fixed seed).
"""

from collections.abc import Sequence
from dataclasses import dataclass
from typing import Final, Literal

import numpy as np
from scipy.stats import beta, chi2

DEFAULT_CONFIDENCE: Final = 0.95
DISPERSION_ALPHA: Final = 0.05
"""Significance at which daily counts count as overdispersed."""
MIN_ALERT_BLOCKS: Final = 10
"""Below this many alerting blocks a bootstrap is too coarse to use."""


def _check_confidence(confidence: float) -> None:
    if not 0.5 <= confidence < 1:
        raise ValueError("confidence must be in [0.5, 1)")


def poisson_upper(
    count: float, exposure: float, *, confidence: float = DEFAULT_CONFIDENCE
) -> float:
    """One-sided exact upper bound of a Poisson rate per unit of ``exposure``.

    ``count`` may be fractional (a quasi-Poisson effective count). For ``count`` 0 at 95%
    the bound is ``2.996 / exposure``; for 1, ``4.744``; for 2, ``6.296``; for 8, ``14.43``.
    """
    _check_confidence(confidence)
    if count < 0 or exposure <= 0:
        raise ValueError("count must be non-negative and exposure positive")
    return float(chi2.ppf(confidence, 2 * (count + 1))) / (2 * exposure)


@dataclass(frozen=True, slots=True)
class Dispersion:
    """Variance-to-mean ratio of counts, its significance and the factor applied."""

    ratio: float
    p_value: float
    factor: float
    """``ratio`` when significantly above 1, else 1."""


def dispersion(counts: Sequence[float], *, alpha: float = DISPERSION_ALPHA) -> Dispersion:
    """Pearson dispersion of ``counts`` against a common Poisson mean.

    With fewer than three counts, or no event at all, there is nothing to test and the
    factor is 1.
    """
    values = np.asarray(counts, dtype=float)
    if values.size < 3 or values.sum() <= 0:
        return Dispersion(ratio=1.0, p_value=1.0, factor=1.0)
    mean = float(values.mean())
    statistic = float(((values - mean) ** 2).sum() / mean)
    degrees = values.size - 1
    ratio = statistic / degrees
    p_value = float(chi2.sf(statistic, degrees))
    factor = ratio if ratio > 1 and p_value < alpha else 1.0
    return Dispersion(ratio=ratio, p_value=p_value, factor=factor)


def quasi_poisson_upper(
    count: int, exposure: float, factor: float, *, confidence: float = DEFAULT_CONFIDENCE
) -> float:
    """``factor * poisson_upper(count / factor)``: the bound of ``count / factor`` events."""
    if factor < 1:
        raise ValueError("a dispersion factor is at least 1")
    return factor * poisson_upper(count / factor, exposure, confidence=confidence)


def clopper_pearson_upper(
    successes: int, trials: int, *, confidence: float = DEFAULT_CONFIDENCE
) -> float:
    """One-sided exact binomial upper bound of a proportion."""
    _check_confidence(confidence)
    if trials < 1 or not 0 <= successes <= trials:
        raise ValueError("need 0 <= successes <= trials and trials >= 1")
    if successes == trials:
        return 1.0
    return float(beta.ppf(confidence, successes + 1, trials - successes))


@dataclass(frozen=True, slots=True)
class ShareBound:
    """A clustered alert share and its upper bound."""

    alerts: int
    vectors: int
    blocks: int
    alert_blocks: int
    point: float
    upper: float
    poisson_upper: float
    bootstrap_upper: float | None
    dispersion: float
    method: Literal["quasi_poisson", "max_bootstrap_quasi_poisson"]


def share_upper(
    blocks: Sequence[tuple[int, int]],
    *,
    confidence: float = DEFAULT_CONFIDENCE,
    resamples: int = 2_000,
    seed: int = 0,
    min_alert_blocks: int = MIN_ALERT_BLOCKS,
) -> ShareBound:
    """Upper bound of the alerting share of vectors over time blocks ``(alerts, vectors)``.

    Raises:
        ValueError: No vectors, or a block with more alerts than vectors.
    """
    _check_confidence(confidence)
    if any(alerts < 0 or alerts > vectors for alerts, vectors in blocks):
        raise ValueError("each block needs 0 <= alerts <= vectors")
    alerts = np.asarray([block[0] for block in blocks], dtype=float)
    vectors = np.asarray([block[1] for block in blocks], dtype=float)
    total, count = float(vectors.sum()), int(alerts.sum())
    if total <= 0:
        raise ValueError("no vectors to bound a share over")
    point = count / total
    factor = 1.0
    used = vectors > 0
    if count > 0 and int(used.sum()) >= 2:
        expected = vectors[used] * point
        statistic = float(((alerts[used] - expected) ** 2 / expected).sum())
        factor = max(1.0, statistic / (int(used.sum()) - 1))
    poisson = min(1.0, quasi_poisson_upper(count, total, factor, confidence=confidence))
    alert_blocks = int((alerts > 0).sum())
    bootstrap: float | None = None
    if alert_blocks >= min_alert_blocks:
        rng = np.random.default_rng(seed)
        picks = rng.integers(0, len(blocks), size=(resamples, len(blocks)))
        sums = vectors[picks].sum(axis=1)
        shares = np.divide(alerts[picks].sum(axis=1), sums, out=np.zeros(resamples), where=sums > 0)
        bootstrap = float(np.quantile(shares, confidence))
    upper = poisson if bootstrap is None else max(poisson, bootstrap)
    return ShareBound(
        alerts=count,
        vectors=int(total),
        blocks=len(blocks),
        alert_blocks=alert_blocks,
        point=point,
        upper=upper,
        poisson_upper=poisson,
        bootstrap_upper=bootstrap,
        dispersion=factor,
        method="quasi_poisson" if bootstrap is None else "max_bootstrap_quasi_poisson",
    )
