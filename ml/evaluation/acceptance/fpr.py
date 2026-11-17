"""The false-positive rate on a confirmed negative reference, from a stratified review sample.

docs/PHASE2_DEVELOPMENT_PLAN.md 2.16-c (review item 20). Every alerted unit is reviewed
(selection probability ``pi = 1``); the units that raised no alert are sampled per stratum
(alerted or not x day x hour x host) with a small ``pi``. Adding the two samples' raw counts
would overweight the alerted units by ``1/pi``, so the estimate is the Horvitz-Thompson
ratio with weights ``w = 1 / pi``::

    FPR = sum_{alerted} w [confirmed benign] / sum_{all} w [confirmed benign]

* **undetermined** reviews are not hidden in one number: the estimate is given twice, all of
  them benign and all of them malicious;
* the **interval** is a stratified bootstrap that resamples whole time blocks (a day or an
  hour) within each stratum, so the correlation of units of one block is respected;
* the **miss rate** (malicious among units that raised no alert, weighted) bounds what the
  alert threshold lets through.

The sample is drawn deterministically from a seed (:func:`draw`), so it can be reproduced.
"""

import hashlib
from collections import defaultdict
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Literal

import numpy as np

Verdict = Literal["benign", "malicious", "undetermined"]


@dataclass(frozen=True, slots=True)
class Unit:
    """One reviewed unit (a window or an incident) and how it was selected."""

    unit_id: str
    stratum: str
    block: str
    """The time block it is resampled with (for example its UTC day)."""
    alerted: bool
    probability: float
    """Its selection probability ``pi`` in ``(0, 1]``."""
    verdict: Verdict


def draw(
    population: Mapping[str, Sequence[str]], probability: Mapping[str, float], *, seed: str
) -> dict[str, list[str]]:
    """The units of each stratum selected with its ``probability`` (deterministic).

    A unit is selected when the SHA-256 of ``seed/unit`` maps below the probability, so the
    sample is reproducible from the seed and independent of the population's order.
    """
    selected: dict[str, list[str]] = {}
    for stratum, units in population.items():
        chance = probability[stratum]
        if not 0 < chance <= 1:
            raise ValueError("a selection probability is in (0, 1]")
        selected[stratum] = [
            unit
            for unit in units
            if int(hashlib.sha256(f"{seed}/{unit}".encode()).hexdigest()[:15], 16) / 16**15 < chance
        ]
    return selected


def _benign(unit: Unit, undetermined: Literal["benign", "malicious"]) -> bool:
    return unit.verdict == "benign" or (unit.verdict == "undetermined" and undetermined == "benign")


def weighted_fpr(units: Sequence[Unit], *, undetermined: Literal["benign", "malicious"]) -> float:
    """The Horvitz-Thompson ratio estimate (see the module documentation)."""
    numerator = denominator = 0.0
    for unit in units:
        if not 0 < unit.probability <= 1:
            raise ValueError("a selection probability is in (0, 1]")
        if _benign(unit, undetermined):
            weight = 1 / unit.probability
            denominator += weight
            numerator += weight if unit.alerted else 0.0
    if denominator == 0:
        raise ValueError("the sample holds no confirmed benign unit")
    return numerator / denominator


def raw_fpr(units: Sequence[Unit]) -> float:
    """The biased unweighted share (reported only to show why weights are needed)."""
    benign = [unit for unit in units if unit.verdict == "benign"]
    return sum(unit.alerted for unit in benign) / len(benign)


def weighted_miss_rate(units: Sequence[Unit]) -> float:
    """Weighted share of malicious units among the units that raised no alert."""
    quiet = [unit for unit in units if not unit.alerted and unit.verdict != "undetermined"]
    total = sum(1 / unit.probability for unit in quiet)
    if total == 0:
        raise ValueError("no reviewed unit raised no alert")
    return sum(1 / unit.probability for unit in quiet if unit.verdict == "malicious") / total


@dataclass(frozen=True, slots=True)
class Estimate:
    """Point estimate and interval, for both treatments of undetermined reviews."""

    benign_point: float
    benign_interval: tuple[float, float]
    malicious_point: float
    malicious_interval: tuple[float, float]
    units: int
    undetermined: int


def estimate(
    units: Sequence[Unit],
    *,
    confidence: float = 0.95,
    resamples: int = 1_000,
    seed: int = 0,
) -> Estimate:
    """Both estimates with stratified block-bootstrap percentile intervals."""
    strata: dict[str, dict[str, list[Unit]]] = defaultdict(lambda: defaultdict(list))
    for unit in units:
        strata[unit.stratum][unit.block].append(unit)
    rng = np.random.default_rng(seed)
    low, high = (1 - confidence) / 2, 1 - (1 - confidence) / 2

    def resample() -> list[Unit]:
        drawn: list[Unit] = []
        for blocks in strata.values():
            keys = list(blocks)
            for pick in rng.integers(0, len(keys), size=len(keys)):
                drawn.extend(blocks[keys[pick]])
        return drawn

    samples: dict[str, list[float]] = {"benign": [], "malicious": []}
    for _ in range(resamples):
        drawn = resample()
        for treatment in ("benign", "malicious"):
            try:
                samples[treatment].append(weighted_fpr(drawn, undetermined=treatment))
            except ValueError:
                continue

    def interval(values: list[float]) -> tuple[float, float]:
        array = np.asarray(values)
        return float(np.quantile(array, low)), float(np.quantile(array, high))

    return Estimate(
        benign_point=weighted_fpr(units, undetermined="benign"),
        benign_interval=interval(samples["benign"]),
        malicious_point=weighted_fpr(units, undetermined="malicious"),
        malicious_interval=interval(samples["malicious"]),
        units=len(units),
        undetermined=sum(unit.verdict == "undetermined" for unit in units),
    )
