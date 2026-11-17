"""Stable incidents of ``weighted-mean-v6`` results: parents per entity, activities per behavior.

docs/PHASE2_DEVELOPMENT_PLAN.md Step 2.11-d. An operator triages incidents, not vectors. A
result published at ``medium`` or above joins:

* the **incident** (parent) open for its ``(network, entity)``; the entity is the event's
  source address when it has one, else its host (a network sensor reports every flow
  under one host, so the host alone would merge the whole network);
* one **activity** per behavior class its evidence shows, under that incident, so a port
  scan and an SSH brute force from the same source are one incident with two activities.

Joining uses event time: a result within ``merge_gap`` after the last one joins; a later
one closes the open incident (``gap``) and starts another; an incident (or activity)
longer than ``max_duration`` closes (``ttl``) and continues in a new one linked by
``previous_id``. A result older than the open one's start (out of order) joins it. Ids are
derived from ``(network, entity[, class], first_seen)``, so replays converge. The counting
units are fixed here and frozen with the pre-registration (annex A): recall and F1 count
activities, the alert budget counts incidents. Pure: the database applies the plan.
"""

from collections.abc import Iterable
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Final, Literal
from uuid import UUID, uuid5

from packages.fusion.levels import DETECTION_LEVELS, DetectionLevel

BehaviorClass = Literal[
    "scan_sweep",
    "credential",
    "exfil_volume",
    "flood_burst",
    "known_threat",
    "anomaly_other",
    "beaconing",
    "slow_burn",
]
"""``beaconing`` and ``slow_burn`` (Step 2.21-d): periodic contact with a rare destination,
and a level raised by accumulated risk rather than by one window's evidence."""
INCIDENT_NAMESPACE: Final = UUID("4f6c2b1e-9d3a-4e8b-b7c5-2a1d0e9f8c34")
"""Namespace of incident and activity ids. Never change it."""
ALERT_LEVEL: Final[DetectionLevel] = "medium"
"""Results below this level open no incident (``low`` is monitoring, not an alert)."""

DANGER_CLASSES: Final[dict[str, BehaviorClass]] = {
    "PORT_SCAN": "scan_sweep",
    "HOST_SWEEP": "scan_sweep",
    "INBOUND_SCAN": "scan_sweep",
    "BRUTE_FORCE": "credential",
    "PASSWORD_SPRAY": "credential",
    "EXFILTRATION": "exfil_volume",
    "CONNECTION_FLOOD": "flood_burst",
    "BEACONING": "beaconing",
    "DNS_TUNNEL": "exfil_volume",
    "LATERAL_MOVEMENT": "scan_sweep",
    "NEW_EXPOSED_SERVICE": "anomaly_other",
}
"""Danger signal → behavior class."""

FEATURE_CLASSES: Final[dict[str, BehaviorClass]] = {
    **dict.fromkeys(
        (
            "unique_destination_ports_5m",
            "unique_destination_ports_1m",
            "unique_destination_ips_5m",
            "unique_destination_ips_1m",
            "external_inbound_ports_5m",
            "source_ports_1m",
            "source_hosts_1m",
        ),
        "scan_sweep",
    ),
    **dict.fromkeys(
        (
            "failed_logins_1m",
            "failed_logins_5m",
            "failed_logins_external_5m",
            "failed_login_usernames_5m",
            "login_failure_ratio_5m",
        ),
        "credential",
    ),
    **dict.fromkeys(("bytes_sent_5m", "external_bytes_sent_5m"), "exfil_volume"),
    **dict.fromkeys(
        (
            "connection_count_1m",
            "connection_count_5m",
            "dominant_signature_connections_1m",
            "signature_count_1m",
            "service_count_1m",
            "source_rate_1m",
            "destination_sources_1m",
            "event_rate",
        ),
        "flood_burst",
    ),
}
"""Novelty feature → behavior class; any other feature is ``anomaly_other``."""


@dataclass(frozen=True, slots=True)
class IncidentPolicy:
    """Joining rules (settings ``FUSION_INCIDENT_*``, frozen in pre-registration annex A)."""

    merge_gap: timedelta
    max_duration: timedelta
    activity_merge_gap: timedelta


@dataclass(frozen=True, slots=True)
class OpenSpan:
    """An open incident or activity as stored."""

    id: UUID
    first_seen: datetime
    last_seen: datetime


@dataclass(frozen=True, slots=True)
class SpanPlan:
    """What to do with one incident or activity for one result."""

    id: UUID
    first_seen: datetime
    close: UUID | None = None
    """An open span to close first (its successor or a new one starts)."""
    close_reason: Literal["gap", "ttl"] | None = None
    previous_id: UUID | None = None
    """Set when the new span continues one closed by its maximum duration."""


def alerting(level: DetectionLevel | None) -> bool:
    """Whether a published level opens or joins an incident."""
    return level is not None and DETECTION_LEVELS.index(level) >= DETECTION_LEVELS.index(
        ALERT_LEVEL
    )


def entity_of(source_ip: str | None, host_id: str) -> str:
    """The incident entity: the source address when known, else the host."""
    return f"ip:{source_ip}" if source_ip else f"host:{host_id}"


def classes_of(
    danger_signals: Iterable[str],
    novelty_features: Iterable[str],
    *,
    surge: bool,
    known: bool = False,
    slow_burn: bool = False,
) -> tuple[BehaviorClass, ...]:
    """The behavior classes a result's evidence shows (``anomaly_other`` if none named).

    ``known``: an eligible known-threat model raised the published decision (Step 2.13).
    ``slow_burn``: accumulated risk raised it (``weighted-mean-v7``, Step 2.21-d).
    """
    found = {DANGER_CLASSES[signal] for signal in danger_signals if signal in DANGER_CLASSES}
    found |= {FEATURE_CLASSES.get(feature, "anomaly_other") for feature in novelty_features}
    if surge:
        found.add("flood_burst")
    if known:
        found.add("known_threat")
    if slow_burn:
        found.add("slow_burn")
    return tuple(sorted(found)) or ("anomaly_other",)


def span_id(network_id: UUID | None, entity: str, first_seen: datetime, kind: str = "") -> UUID:
    """Deterministic id of an incident (``kind`` empty) or of an activity of class ``kind``."""
    scope = "lab" if network_id is None else str(network_id)
    return uuid5(INCIDENT_NAMESPACE, f"{scope}/{entity}/{kind}/{first_seen.isoformat()}")


def plan(
    current: OpenSpan | None,
    observed_at: datetime,
    *,
    gap: timedelta,
    max_duration: timedelta,
    network_id: UUID | None,
    entity: str,
    kind: str = "",
) -> SpanPlan:
    """Join the open span, or close it and start another (see the module documentation)."""
    if current is not None:
        if observed_at > current.last_seen + gap:
            return SpanPlan(
                span_id(network_id, entity, observed_at, kind),
                observed_at,
                close=current.id,
                close_reason="gap",
            )
        if max(observed_at, current.last_seen) - current.first_seen > max_duration:
            return SpanPlan(
                span_id(network_id, entity, observed_at, kind),
                observed_at,
                close=current.id,
                close_reason="ttl",
                previous_id=current.id,
            )
        return SpanPlan(current.id, min(current.first_seen, observed_at))
    return SpanPlan(span_id(network_id, entity, observed_at, kind), observed_at)


@dataclass(frozen=True, slots=True)
class AlertSpan:
    """An incident counted from alerting results: its entity, span and highest level."""

    id: UUID
    entity: str
    first_seen: datetime
    last_seen: datetime
    level: DetectionLevel


def incident_spans(
    alerts: Iterable[tuple[datetime, str, DetectionLevel | None]],
    policy: IncidentPolicy,
    *,
    network_id: UUID | None,
) -> list[AlertSpan]:
    """The incidents that ``(observed_at, entity, level)`` results form, in the given order.

    Results below ``medium`` are skipped. The joining rules are :func:`plan`'s, so the
    joint calibration and the acceptance gates count exactly the incidents fusion opens;
    pass the results in event-time order, as fusion and the calibration replay see them.
    """
    open_spans: dict[str, OpenSpan] = {}
    spans: dict[UUID, AlertSpan] = {}
    for observed, entity, level in alerts:
        if level is None or not alerting(level):
            continue
        current = open_spans.get(entity)
        step = plan(
            current,
            observed,
            gap=policy.merge_gap,
            max_duration=policy.max_duration,
            network_id=network_id,
            entity=entity,
        )
        joined = current is not None and step.id == current.id
        last = max(current.last_seen, observed) if joined and current is not None else observed
        open_spans[entity] = OpenSpan(step.id, step.first_seen, last)
        previous = spans.get(step.id)
        spans[step.id] = AlertSpan(
            id=step.id,
            entity=entity,
            first_seen=step.first_seen,
            last_seen=last,
            level=level
            if previous is None
            else max(previous.level, level, key=DETECTION_LEVELS.index),
        )
    return list(spans.values())
