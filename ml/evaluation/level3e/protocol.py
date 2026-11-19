"""The protocol of annex H: periods, labels, attack episodes and measures (Step 2.23).

Pure functions over decided windows and the flows' labels, so every rule of the
pre-registration is tested on its own (``tests/unit/level3e``).

* **Periods** (H-c). First the frozen rule of annex G on the windows' span (TRAIN 50 %,
  CAL 15 %, TEST 35 %, each after an embargo of 2 % of the span, at most a day). When a
  period then holds fewer windows than its minimum, the cuts move to the 50 % and 65 %
  quantiles of the windows' times (*quota*), with an embargo of 2 % of the span between
  the 1st and 99th percentiles (at most a day), so a sparse tail does not set it. When a
  period is still below its minimum the network is refused (``PERIOD_TOO_SMALL``): a
  result, never a crash.
* **Window label** (H-d): 1 if the address took part in a malicious flow started in the
  hour before the tick; 0 if every flow of the address in that hour is confirmed benign;
  -1 otherwise (unknown).
* **Attack episode** (H-e): the malicious flows of one internal address (the initiator
  when it is internal, else the responder) split by gaps over the incident merge gap.
  Found when an incident of the same address overlaps it (± the merge gap).
* **False incident**: an incident overlapping (± the merge gap) no malicious flow in which
  its address is either endpoint. Those of an address whose flows of the hour before and
  during the incident are all confirmed benign are counted apart.
* **Rates**: a TEST shorter than a day reports raw counts and hours; no daily rate.
* **CAL review** (H-e, amendment 1): after a refused calibration, an incident of CAL
  replayed at the strictest point is confirmed malicious when its address has a
  malicious window during it, and that address's windows within it leave CAL
  (:func:`review`), as a confirmed threat leaves the live pilot's CAL.
"""

import hashlib
import math
from collections import defaultdict
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any, Final, Literal

import numpy as np
from numpy.typing import NDArray

from packages.fusion.incidents import AlertSpan, IncidentPolicy, incident_spans
from packages.fusion.levels import DETECTION_LEVELS, DetectionLevel

PHASES: Final = ("train", "cal", "test")
LABEL_LOOKBACK: Final = timedelta(hours=1)
"""The hour of flows that labels a window (the longest window but beaconing)."""


@dataclass(frozen=True, slots=True)
class Protocol:
    """Annex H's numbers (frozen with the code's SHA-256)."""

    shares: tuple[float, float, float] = (0.5, 0.15, 0.35)
    embargo_share: float = 0.02
    embargo_max: timedelta = timedelta(days=1)
    min_windows: tuple[int, int, int] = (2_000, 500, 500)
    """TRAIN, CAL and TEST windows at least (``PERIOD_TOO_SMALL`` below)."""
    windows_max: int = 300_000
    """Windows decided per network at most; beyond, whole addresses are sampled."""
    fit_max: int = 100_000
    cohort_max: int = 100
    """Addresses of the Autoencoder's normal cohort at most (its contract's limit)."""
    review_rounds: int = 5
    """CAL review rounds after a refused calibration at most (annex H-e, amendment 1)."""


class PeriodTooSmallError(ValueError):
    """A period holds fewer windows than its minimum, by either split (``PERIOD_TOO_SMALL``)."""

    code: Final = "PERIOD_TOO_SMALL"

    def __init__(self, message: str, report: Mapping[str, Any]) -> None:
        super().__init__(message)
        self.report = dict(report)


@dataclass(frozen=True, slots=True)
class Periods:
    """The three periods, how they were cut, and the windows in each."""

    bounds: dict[str, tuple[datetime, datetime]]
    method: Literal["span", "quota"]
    counts: dict[str, int]
    embargo: timedelta

    def as_json(self) -> dict[str, Any]:
        """The report's view."""
        return {
            "method": self.method,
            "embargo_seconds": self.embargo.total_seconds(),
            "counts": dict(self.counts),
            "bounds": {
                name: [start.isoformat(), end.isoformat()]
                for name, (start, end) in self.bounds.items()
            },
        }


def phase_of(
    window_end: datetime, known_at: datetime, bounds: Mapping[str, tuple[datetime, datetime]]
) -> str:
    """The period a vector belongs to (annex G's rule), else ``embargo``."""
    for name, (since, until) in bounds.items():
        if since <= window_end and known_at < until:
            return name
    return "embargo"


def _counts(
    points: Sequence[tuple[datetime, datetime]], bounds: Mapping[str, tuple[datetime, datetime]]
) -> dict[str, int]:
    found = dict.fromkeys(PHASES, 0)
    for window_end, known_at in points:
        phase = phase_of(window_end, known_at, bounds)
        if phase in found:
            found[phase] += 1
    return found


def span_bounds(
    first: datetime, last: datetime, protocol: Protocol
) -> tuple[dict[str, tuple[datetime, datetime]], timedelta]:
    """Annex G-c on ``[first, last]``."""
    span = last - first
    embargo = min(protocol.embargo_max, span * protocol.embargo_share)
    train_end = first + span * protocol.shares[0]
    cal_end = train_end + span * protocol.shares[1]
    return {
        "train": (first, train_end),
        "cal": (train_end + embargo, cal_end),
        "test": (cal_end + embargo, last + timedelta(seconds=1)),
    }, embargo


def quota_bounds(
    times: Sequence[datetime], protocol: Protocol
) -> tuple[dict[str, tuple[datetime, datetime]], timedelta]:
    """Cuts at the windows' count quantiles; ``times`` sorted."""
    count = len(times)
    train_end = times[min(count - 1, math.ceil(count * protocol.shares[0]))]
    cal_end = times[min(count - 1, math.ceil(count * sum(protocol.shares[:2])))]
    low = times[min(count - 1, math.floor(count * 0.01))]
    high = times[min(count - 1, math.ceil(count * 0.99) - 1)]
    embargo = min(protocol.embargo_max, (high - low) * protocol.embargo_share)
    return {
        "train": (times[0], train_end),
        "cal": (train_end + embargo, cal_end),
        "test": (cal_end + embargo, times[-1] + timedelta(seconds=1)),
    }, embargo


def plan_periods(points: Sequence[tuple[datetime, datetime]], protocol: Protocol) -> Periods:
    """The periods of ``(window_end, known_at)`` points (see the module documentation).

    Raises:
        PeriodTooSmallError: A period is below its minimum by both splits.
    """
    if not points:
        raise PeriodTooSmallError("no window to split", {"windows": 0})
    times = sorted(point[0] for point in points)
    minimum = dict(zip(PHASES, protocol.min_windows, strict=True))
    bounds, embargo = span_bounds(times[0], times[-1], protocol)
    counts = _counts(points, bounds)
    if all(counts[name] >= minimum[name] for name in PHASES):
        return Periods(bounds=bounds, method="span", counts=counts, embargo=embargo)
    quota, quota_embargo = quota_bounds(times, protocol)
    quota_counts = _counts(points, quota)
    if all(quota_counts[name] >= minimum[name] for name in PHASES):
        return Periods(bounds=quota, method="quota", counts=quota_counts, embargo=quota_embargo)
    raise PeriodTooSmallError(
        "a period holds fewer windows than its minimum by both splits",
        {"minimum": minimum, "span": counts, "quota": quota_counts, "windows": len(points)},
    )


@dataclass(slots=True)
class EntityFlows:
    """One address's flow starts (epoch seconds, sorted) and labels (1, 0 or -1)."""

    times: NDArray[np.float64]
    labels: NDArray[np.int8]
    primary: NDArray[np.bool_]
    """The address is the flow's episode entity (internal initiator, else responder)."""
    families: Sequence[str] | NDArray[Any] = field(default_factory=tuple)

    @classmethod
    def of(cls, rows: Sequence[tuple[float, int, bool, str]]) -> "EntityFlows":
        """From ``(start, label, primary, family)`` rows in any order."""
        ordered = sorted(rows, key=lambda row: row[0])
        return cls(
            times=np.asarray([row[0] for row in ordered], dtype=np.float64),
            labels=np.asarray([row[1] for row in ordered], dtype=np.int8),
            primary=np.asarray([row[2] for row in ordered], dtype=np.bool_),
            families=tuple(row[3] for row in ordered),
        )

    def _slice(self, since: float, until: float) -> slice:
        low = int(np.searchsorted(self.times, since, side="left"))
        high = int(np.searchsorted(self.times, until, side="right"))
        return slice(low, high)

    def label(self, as_of: datetime) -> int:
        """The window label at ``as_of`` (module documentation)."""
        end = as_of.timestamp()
        part = self.labels[self._slice(end - LABEL_LOOKBACK.total_seconds() + 1e-9, end)]
        if len(part) == 0:
            return -1
        if (part == 1).any():
            return 1
        return 0 if (part == 0).all() else -1

    def malicious_near(self, since: datetime, until: datetime) -> bool:
        """A malicious flow of the address (either endpoint) started in ``[since, until]``."""
        part = self.labels[self._slice(since.timestamp(), until.timestamp())]
        return bool((part == 1).any())

    def confirmed_benign(self, since: datetime, until: datetime) -> bool:
        """Every flow of the address in ``[since, until]`` is confirmed benign (and one is)."""
        part = self.labels[self._slice(since.timestamp(), until.timestamp())]
        return len(part) > 0 and bool((part == 0).all())


@dataclass(slots=True)
class Episode:
    """Malicious flows of one address without a gap over the merge gap."""

    entity: str
    start: datetime
    end: datetime
    families: set[str]
    detected: bool = False


def episodes(
    flows: Mapping[str, EntityFlows],
    window: tuple[datetime, datetime],
    gap: timedelta,
) -> list[Episode]:
    """The attack episodes of TEST ``window`` (module documentation)."""
    found: list[Episode] = []
    since, until = window[0].timestamp(), window[1].timestamp()
    for entity in sorted(flows):
        item = flows[entity]
        chosen = [
            (float(at), family)
            for at, label, primary, family in zip(
                item.times, item.labels, item.primary, item.families, strict=True
            )
            if label == 1 and primary and since <= at < until
        ]
        if not chosen:
            continue
        start = previous = chosen[0][0]
        families = {chosen[0][1]}
        for at, family in chosen[1:]:
            if at - previous > gap.total_seconds():
                found.append(Episode(entity, _utc(start), _utc(previous), families))
                start, families = at, set()
            previous = at
            families.add(family)
        found.append(Episode(entity, _utc(start), _utc(previous), families))
    return found


def _utc(epoch: float) -> datetime:
    return datetime.fromtimestamp(epoch, UTC)


def at_least(level: str | None, floor: str) -> bool:
    """Whether ``level`` is at or above ``floor``."""
    return level is not None and DETECTION_LEVELS.index(level) >= DETECTION_LEVELS.index(floor)


def _overlaps(span: AlertSpan, episode: Episode, gap: timedelta) -> bool:
    return (
        span.entity == episode.entity
        and span.first_seen <= episode.end + gap
        and span.last_seen >= episode.start - gap
    )


def measure(
    alerts: Sequence[tuple[datetime, str, DetectionLevel | None, int]],
    flows: Mapping[str, EntityFlows],
    window: tuple[datetime, datetime],
    policy: IncidentPolicy,
    network: Any,  # noqa: ANN401 - UUID
    drivers: Mapping[str, int] | None = None,
) -> dict[str, Any]:
    """Episodes found, false incidents and benign alert shares on TEST.

    ``alerts`` are ``(window_end, address, level, window label)`` in event-time order.
    """
    spans = incident_spans(
        ((at, entity, level) for at, entity, level, _ in alerts), policy, network_id=network
    )
    gap = policy.merge_gap
    found = episodes(flows, window, gap)
    by_entity: dict[str, list[Episode]] = defaultdict(list)
    for episode in found:
        by_entity[episode.entity].append(episode)
    for span in spans:
        for episode in by_entity.get(span.entity, ()):
            if _overlaps(span, episode, gap):
                episode.detected = True
    false_spans = [
        span
        for span in spans
        if span.entity not in flows
        or not flows[span.entity].malicious_near(span.first_seen - gap, span.last_seen + gap)
    ]
    benign_false = [
        span
        for span in false_spans
        if span.entity in flows
        and flows[span.entity].confirmed_benign(span.first_seen - LABEL_LOOKBACK, span.last_seen)
    ]
    hours = (window[1] - window[0]) / timedelta(hours=1)
    days = hours / 24
    benign = [level for _, _, level, label in alerts if label == 0]
    by_family: dict[str, list[int]] = defaultdict(lambda: [0, 0])
    for episode in found:
        for family in episode.families:
            by_family[family][1] += 1
            by_family[family][0] += int(episode.detected)

    def per_day(count: int) -> float | None:
        return count / days if days >= 1 else None

    false_high = sum(at_least(span.level, "high") for span in false_spans)
    return {
        "test_hours": hours,
        "daily_rates": days >= 1,
        "windows": len(alerts),
        "episodes": len(found),
        "episodes_detected": sum(episode.detected for episode in found),
        "families": {
            family: {"detected": value[0], "total": value[1]} for family, value in by_family.items()
        },
        "incidents": len(spans),
        "false_incidents": len(false_spans),
        "false_high_incidents": false_high,
        "false_incidents_confirmed_benign": len(benign_false),
        "false_incidents_per_day": per_day(len(false_spans)),
        "false_high_incidents_per_day": per_day(false_high),
        "benign_windows": len(benign),
        "benign_medium_share": (
            sum(at_least(level, "medium") for level in benign) / len(benign) if benign else None
        ),
        "benign_high_share": (
            sum(at_least(level, "high") for level in benign) / len(benign) if benign else None
        ),
        "non_malicious_alert_drivers": dict(
            sorted((drivers or {}).items(), key=lambda item: -item[1])
        ),
        "episode_list": [
            {
                "entity": episode.entity,
                "start": episode.start.isoformat(),
                "end": episode.end.isoformat(),
                "families": sorted(episode.families),
                "detected": episode.detected,
            }
            for episode in found
        ],
    }


def sample_entities(counts: Mapping[str, int], limit: int, salt: str) -> set[str]:
    """Whole addresses kept so their windows stay under ``limit`` (deterministic).

    Addresses are taken in the order of SHA-256 of ``salt/address`` while the total fits;
    an address alone over the limit is never kept.
    """
    if sum(counts.values()) <= limit:
        return set(counts)
    kept: set[str] = set()
    total = 0
    for entity in sorted(
        counts, key=lambda name: hashlib.sha256(f"{salt}/{name}".encode()).hexdigest()
    ):
        if total + counts[entity] <= limit:
            kept.add(entity)
            total += counts[entity]
    return kept


def review(
    levels: Sequence[tuple[datetime, str, DetectionLevel | None, int]],
    policy: IncidentPolicy,
    network: Any,  # noqa: ANN401 - UUID
) -> tuple[set[tuple[str, datetime]], list[dict[str, Any]]]:
    """The CAL review of annex H-e (amendment 1): confirmed-malicious incidents and their windows.

    ``levels`` are ``(window_end, address, level, window label)`` of CAL replayed at one
    operating point, in event-time order. An incident is *confirmed malicious* when one
    of its address's windows from its first to its last alert is labelled 1: the
    reviewer of the live pilot (2.24) sees only the incidents the system raised, and a
    confirmed threat leaves CAL. Returns the ``(address, window_end)`` keys of the
    address's windows within the incident ± the merge gap, and each confirmed incident.
    Incidents without a malicious window stay (false or unknown).
    """
    spans = incident_spans(
        ((at, entity, level) for at, entity, level, _ in levels), policy, network_id=network
    )
    gap = policy.merge_gap
    by_entity: dict[str, list[tuple[datetime, int]]] = defaultdict(list)
    for at, entity, _, label in levels:
        by_entity[entity].append((at, label))
    excluded: set[tuple[str, datetime]] = set()
    confirmed: list[dict[str, Any]] = []
    for span in spans:
        windows = by_entity.get(span.entity, [])
        if not any(label == 1 and span.first_seen <= at <= span.last_seen for at, label in windows):
            continue
        keys = {
            (span.entity, at)
            for at, _ in windows
            if span.first_seen - gap <= at <= span.last_seen + gap
        }
        excluded |= keys
        confirmed.append(
            {
                "entity": span.entity,
                "level": span.level,
                "first_seen": span.first_seen.isoformat(),
                "last_seen": span.last_seen.isoformat(),
                "excluded_windows": len(keys),
            }
        )
    return excluded, confirmed
