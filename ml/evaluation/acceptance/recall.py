"""Zero-day (proxy) recall with counts and intervals that respect clustering (2.16-e).

Pre-registration §5: each level of evidence reports, per family and overall, the detected
and total incidents and a 95% interval. Vectors of one injected incident are correlated, so
the unit is the **scenario instance**; the interval is Wilson's on instances, widened by the
design effect when several instances share one seed or run (``cluster``). Below the
pre-registered sample (30 incidents per family, 300 in total) the result is reported as
"insufficient sample" and the target is never declared met.
"""

import math
from collections import defaultdict
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any, Final

Z95: Final = 1.959963984540054
MIN_PER_FAMILY: Final = 30
MIN_TOTAL: Final = 300
TARGET_RECALL: Final = 0.90
TARGET_LOWER: Final = 0.85


@dataclass(frozen=True, slots=True)
class Instance:
    """One injected incident: its family, the run it belongs to and whether it was found."""

    family: str
    cluster: str
    detected: bool


def wilson(successes: float, trials: float, *, z: float = Z95) -> tuple[float, float]:
    """Wilson score interval of a proportion (``trials`` may be an effective count)."""
    if trials <= 0:
        raise ValueError("no trials")
    share = successes / trials
    centre = (share + z * z / (2 * trials)) / (1 + z * z / trials)
    half = (
        z
        * math.sqrt(share * (1 - share) / trials + z * z / (4 * trials * trials))
        / (1 + z * z / trials)
    )
    return max(0.0, centre - half), min(1.0, centre + half)


def design_effect(instances: Sequence[Instance]) -> float:
    """``1 + (m - 1) * rho`` with the intra-cluster correlation of detection (at least 1)."""
    clusters: dict[str, list[int]] = defaultdict(list)
    for instance in instances:
        clusters[instance.cluster].append(int(instance.detected))
    sizes = [len(values) for values in clusters.values()]
    total = sum(sizes)
    if len(clusters) < 2 or total < 2:
        return 1.0
    mean = sum(sum(values) for values in clusters.values()) / total
    if mean in (0.0, 1.0):
        return 1.0
    between = sum(
        len(values) * (sum(values) / len(values) - mean) ** 2 for values in clusters.values()
    )
    within = sum(
        sum((value - sum(values) / len(values)) ** 2 for value in values)
        for values in clusters.values()
    )
    k, m = len(clusters), total / len(clusters)
    msb = between / (k - 1)
    msw = within / (total - k) if total > k else 0.0
    rho = (msb - msw) / (msb + (m - 1) * msw) if (msb + (m - 1) * msw) > 0 else 0.0
    return max(1.0, 1 + (m - 1) * max(0.0, rho))


def summarize(instances: Sequence[Instance]) -> dict[str, Any]:
    """Recall per family and overall with clustered Wilson intervals and the verdict."""

    def one(group: Sequence[Instance], minimum: int) -> dict[str, Any]:
        found = sum(instance.detected for instance in group)
        effect = design_effect(group)
        low, high = wilson(found / effect, len(group) / effect)
        recall = found / len(group)
        sufficient = len(group) >= minimum
        return {
            "detected": found,
            "total": len(group),
            "recall": recall,
            "interval": [low, high],
            "design_effect": effect,
            "sufficient_sample": sufficient,
            "met": sufficient and recall >= TARGET_RECALL and low >= TARGET_LOWER,
        }

    families: dict[str, list[Instance]] = defaultdict(list)
    for instance in instances:
        families[instance.family].append(instance)
    overall = one(instances, MIN_TOTAL)
    per_family = {family: one(group, MIN_PER_FAMILY) for family, group in sorted(families.items())}
    return {
        "overall": overall,
        "families": per_family,
        "met": overall["met"] and all(item["met"] for item in per_family.values()),
        "statement": (
            "proxy evaluations of zero-day capability; they do not prove the detection of "
            "any future unknown attack"
        ),
    }
