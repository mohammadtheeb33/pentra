"""Which vectors a network's detectors may learn from, and the exclusion report (Step 2.12-c).

docs/PHASE2_DEVELOPMENT_PLAN.md 2.12-c (review item 2). A vector is excluded only by
sources that do not depend on any model, in this order:

1. ``outside_declared_period``: the operator declared clean periods and this vector is in
   none of them (with no declaration, the job's whole range is the declared period, by
   the administrator's written reason);
2. ``operator_exclusion``: a period (optionally one host) the operator marked unclean;
3. ``confirmed_threat``: a Phase 3 threat an analyst handled as real (``contained`` or
   ``resolved``), widened by the longest feature look-back;
4. ``safety_rule``: a fixed danger rule (scan, sweep, guessing, exfiltration, flood) fires
   on the raw features;
5. ``state_incomplete``: the rolling state had overflowed (counted, never loaded).

The scores of earlier detectors exclude **nothing**: a saturated model would otherwise
delete the network's normal traffic. They only order the operator's review list.

The report gives the excluded share per reason, per rule, per weekday-hour slot and per
host, and the kept against excluded distribution of every novelty feature. Training stops
(``BASELINE_NOT_REPRESENTATIVE``) when the TRAIN partition would no longer represent the
network: too much excluded overall, a slot of the week lost (more than half, or empty),
a vouched host losing most of its data, or one rule excluding a large share (its value
then needs review for this network, not blind exclusion). An administrator may continue
only with a written override, which the report and the models' provenance record.
"""

from collections import Counter
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Final, Literal

import numpy as np

from packages.config import FusionSettings
from packages.features import EventFeatureVector
from packages.features.window_record import AnyFeatureVector, EntityWindowVector
from packages.fusion.danger import DangerPolicy, assess

Reason = Literal[
    "outside_declared_period",
    "operator_exclusion",
    "confirmed_threat",
    "safety_rule",
    "state_incomplete",
]
StopCode = Literal[
    "EXCLUDED_SHARE",
    "SLOT_UNCOVERED",
    "SLOT_LOSS",
    "HOST_LOSS",
    "RULE_SHARE",
]
WEEKDAYS: Final = 7
HOURS: Final = 24
Slot = tuple[int, int, str]
"""``(weekday, hour, host_id)`` of a vector's window end (UTC)."""


@dataclass(frozen=True, slots=True)
class Period:
    """``[since, until)``, of one host or of every host (``host_id`` None)."""

    since: datetime
    until: datetime
    host_id: str | None = None
    label: str = ""

    def covers(self, vector: AnyFeatureVector) -> bool:
        """Whether the vector's window end is in the period (and on its host)."""
        return self.since <= vector.window_end < self.until and (
            self.host_id is None or self.host_id == vector.host_id
        )


@dataclass(frozen=True, slots=True)
class CleanLimits:
    """Stop conditions (settings ``DETECTION_MAX_*``)."""

    max_excluded_share: float
    max_slot_loss: float
    max_host_loss: float
    max_rule_share: float


@dataclass(frozen=True, slots=True)
class CleanSelection:
    """The kept vectors (every partition) and the TRAIN exclusion report."""

    kept: tuple[EventFeatureVector, ...]
    report: dict[str, Any]
    stops: tuple[dict[str, Any], ...] = field(default=())

    @property
    def representative(self) -> bool:
        """Whether no stop condition holds."""
        return not self.stops


@dataclass(frozen=True, slots=True)
class WindowSelection:
    """:class:`CleanSelection` of entity windows (feature set 5.0, Step 2.21-a)."""

    kept: tuple[EntityWindowVector, ...]
    report: dict[str, Any]
    stops: tuple[dict[str, Any], ...] = field(default=())

    @property
    def representative(self) -> bool:
        """Whether no stop condition holds."""
        return not self.stops


def _reason(
    vector: AnyFeatureVector,
    declared: Sequence[Period],
    exclusions: Sequence[Period],
    threats: Sequence[Period],
    danger: DangerPolicy,
) -> tuple[Reason | None, str | None]:
    if declared and not any(period.covers(vector) for period in declared):
        return "outside_declared_period", None
    if any(period.covers(vector) for period in exclusions):
        return "operator_exclusion", None
    if any(period.covers(vector) for period in threats):
        return "confirmed_threat", None
    fired = assess(danger, vector.features).signals
    if fired:
        return "safety_rule", fired[0].signal
    return None, None


def _quantiles(values: list[float]) -> dict[str, float] | None:
    if not values:
        return None
    array = np.asarray(values, dtype=float)
    return {
        "p50": float(np.quantile(array, 0.5)),
        "p95": float(np.quantile(array, 0.95)),
        "max": float(array.max()),
    }


def select_clean(
    vectors: Sequence[EventFeatureVector],
    *,
    train: tuple[datetime, datetime],
    declared: Sequence[Period],
    exclusions: Sequence[Period],
    threats: Sequence[Period],
    danger: DangerPolicy,
    vouched_hosts: Sequence[str],
    limits: CleanLimits,
    incomplete: Mapping[Slot, int],
    features: Sequence[str],
    review: Sequence[Mapping[str, Any]] = (),
) -> CleanSelection:
    """Select clean vectors and report what was excluded (see the module documentation).

    ``incomplete`` counts the TRAIN partition's incomplete vectors per slot and host; they
    are excluded without being loaded. ``review`` is the ordered list of periods earlier
    detectors scored highest, shown to the operator and excluding nothing.
    """
    kept, report, stops = _select(
        vectors,
        train=train,
        declared=declared,
        exclusions=exclusions,
        threats=threats,
        danger=danger,
        vouched_hosts=vouched_hosts,
        limits=limits,
        incomplete=incomplete,
        features=features,
        review=review,
    )
    return CleanSelection(kept=kept, report=report, stops=stops)


def select_clean_windows(
    vectors: Sequence[EntityWindowVector],
    *,
    train: tuple[datetime, datetime],
    declared: Sequence[Period],
    exclusions: Sequence[Period],
    threats: Sequence[Period],
    danger: DangerPolicy,
    vouched_hosts: Sequence[str],
    limits: CleanLimits,
    incomplete: Mapping[Slot, int],
    features: Sequence[str],
    review: Sequence[Mapping[str, Any]] = (),
) -> WindowSelection:
    """:func:`select_clean` of entity windows (the same sources and stop conditions)."""
    kept, report, stops = _select(
        vectors,
        train=train,
        declared=declared,
        exclusions=exclusions,
        threats=threats,
        danger=danger,
        vouched_hosts=vouched_hosts,
        limits=limits,
        incomplete=incomplete,
        features=features,
        review=review,
    )
    return WindowSelection(kept=kept, report=report, stops=stops)


def _select[V: AnyFeatureVector](
    vectors: Sequence[V],
    *,
    train: tuple[datetime, datetime],
    declared: Sequence[Period],
    exclusions: Sequence[Period],
    threats: Sequence[Period],
    danger: DangerPolicy,
    vouched_hosts: Sequence[str],
    limits: CleanLimits,
    incomplete: Mapping[Slot, int],
    features: Sequence[str],
    review: Sequence[Mapping[str, Any]],
) -> tuple[tuple[V, ...], dict[str, Any], tuple[dict[str, Any], ...]]:
    start, end = train
    kept: list[V] = []
    reasons: Counter[str] = Counter()
    rules: Counter[str] = Counter()
    totals: Counter[Slot] = Counter(incomplete)
    retained: Counter[Slot] = Counter()
    values: dict[str, dict[str, list[float]]] = {
        name: {"kept": [], "excluded": []} for name in features
    }
    reasons["state_incomplete"] = sum(incomplete.values())
    for vector in vectors:
        reason, rule = _reason(vector, declared, exclusions, threats, danger)
        in_train = start <= vector.window_end < end
        if reason is None:
            kept.append(vector)
        if not in_train:
            continue
        slot = (vector.window_end.weekday(), vector.window_end.hour, vector.host_id)
        totals[slot] += 1
        side = "kept" if reason is None else "excluded"
        for name in features:
            if name in vector.features:
                values[name][side].append(float(vector.features[name]))
        if reason is None:
            retained[slot] += 1
            continue
        reasons[reason] += 1
        if rule is not None:
            rules[rule] += 1
    total = sum(totals.values())
    kept_train = sum(retained.values())
    excluded = total - kept_train
    share = excluded / total if total else 0.0
    by_slot: dict[tuple[int, int], list[int]] = {
        (day, hour): [0, 0] for day in range(WEEKDAYS) for hour in range(HOURS)
    }
    by_host: dict[str, list[int]] = {host: [0, 0] for host in vouched_hosts}
    for (day, hour, host), count in totals.items():
        by_slot[(day, hour)][0] += count
        by_host.setdefault(host, [0, 0])[0] += count
    for (day, hour, host), count in retained.items():
        by_slot[(day, hour)][1] += count
        by_host[host][1] += count
    stops: list[dict[str, Any]] = []
    if share > limits.max_excluded_share:
        stops.append(
            {
                "code": "EXCLUDED_SHARE",
                "detail": f"{share:.1%} of TRAIN excluded (limit {limits.max_excluded_share:.1%})",
            }
        )
    uncovered = [f"{day}:{hour:02d}" for (day, hour), (count, _) in by_slot.items() if not count]
    if uncovered:
        stops.append({"code": "SLOT_UNCOVERED", "slots": uncovered})
    lost = [
        f"{day}:{hour:02d}"
        for (day, hour), (count, left) in by_slot.items()
        if count and (left == 0 or (count - left) / count > limits.max_slot_loss)
    ]
    if lost:
        stops.append({"code": "SLOT_LOSS", "slots": lost})
    vouched = set(vouched_hosts)
    lost_hosts = [
        host
        for host, (count, left) in sorted(by_host.items())
        if host in vouched and (count == 0 or (count - left) / count > limits.max_host_loss)
    ]
    if lost_hosts:
        stops.append({"code": "HOST_LOSS", "hosts": lost_hosts})
    heavy = {
        rule: count / total
        for rule, count in sorted(rules.items())
        if total and count / total > limits.max_rule_share
    }
    if heavy:
        stops.append({"code": "RULE_SHARE", "rules": heavy})
    report = {
        "train": {"since": start.isoformat(), "until": end.isoformat()},
        "vectors": total,
        "kept": kept_train,
        "excluded": excluded,
        "excluded_share": share,
        "by_reason": {reason: count for reason, count in sorted(reasons.items()) if count},
        "by_rule": dict(sorted(rules.items())),
        "declared_periods": [
            {"since": p.since.isoformat(), "until": p.until.isoformat(), "host_id": p.host_id}
            for p in declared
        ]
        or "the job's whole range (administrator's reason)",
        "slots": [
            {"weekday": day, "hour": hour, "total": count, "kept": left}
            for (day, hour), (count, left) in sorted(by_slot.items())
        ],
        "hosts": [
            {"host_id": host, "total": count, "kept": left, "vouched": host in vouched}
            for host, (count, left) in sorted(by_host.items())
        ],
        "features": {
            name: {"kept": _quantiles(side["kept"]), "excluded": _quantiles(side["excluded"])}
            for name, side in values.items()
        },
        "review_list": list(review),
        "all_partitions": {"loaded": len(vectors), "kept": len(kept)},
        "stops": stops,
        "representative": not stops,
    }
    return tuple(kept), report, tuple(stops)


def safety_rules(settings: FusionSettings) -> DangerPolicy:
    """The fixed danger rules as fusion configures them, whatever algorithm fusion runs."""
    return DangerPolicy(
        rules=settings.fusion_danger_rules,
        medium=settings.detection_level_medium,
        high=settings.detection_level_high,
        critical=settings.detection_level_critical,
    )


def window_safety_rules(settings: FusionSettings) -> DangerPolicy:
    """The entity windows' danger rules that raise a level (feature set 5.0, Step 2.21-a).

    Evidence-only rules (beaconing, DNS tunnel, lateral movement, new exposed service)
    never raise a level alone, so they exclude nothing from training either.
    """
    return DangerPolicy(
        rules=tuple(rule for rule in settings.fusion_window_danger_rules if not rule.evidence_only),
        medium=settings.detection_level_medium,
        high=settings.detection_level_high,
        critical=settings.detection_level_critical,
    )
