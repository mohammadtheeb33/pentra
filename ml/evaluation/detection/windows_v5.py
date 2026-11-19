"""Offline feature set 5.0: every entity window vector of a stored flow stream (Step 2.20-e).

The feature generator computes one window vector per active entity per tick while the
flows stream in (:mod:`apps.feature_generator.windows`). This module computes the same
vectors from a list of canonical events at once, for evaluation, the backfill and tests.
It uses the same classification (:func:`~packages.features.windows.flow_records`), the
same tick rule and the same streaming state, fed with every record up front: the state
filters what each tick knew by ``received_at``, so the result is what the live path
produces for an in-order delivery. ``reference=True`` computes every vector with
:func:`~packages.features.windows.extract_entity_window` instead (quadratic: tests only).
"""

from collections.abc import Callable, Iterable
from datetime import datetime, timedelta
from uuid import UUID

from packages.events.canonical import CanonicalEvent
from packages.features.entity import EntityScope
from packages.features.observation import ObservationPoint
from packages.features.window_record import EntityWindowVector
from packages.features.window_state import EntityWindowState
from packages.features.windows import (
    ACTIVE_WINDOW,
    BEACON_WINDOW,
    FlowRecord,
    ProfileView,
    anchor,
    extract_entity_window,
    flow_records,
    is_active,
    tick_ceil,
)

type SnapshotFor = Callable[[UUID | None, datetime], ProfileView | None]


def _no_snapshot(network_id: UUID | None, as_of: datetime) -> ProfileView | None:
    del network_id, as_of
    return None


def entity_records(
    events: Iterable[CanonicalEvent], scope: EntityScope
) -> dict[str, list[FlowRecord]]:
    """Every entity's records of ``events``, each event once per entity."""
    found: dict[str, dict[UUID, FlowRecord]] = {}
    for event in events:
        for entity, record in flow_records(event, scope):
            found.setdefault(entity, {}).setdefault(record.event_id, record)
    return {entity: list(records.values()) for entity, records in found.items()}


def entity_ticks(
    records: Iterable[FlowRecord], tick: timedelta, *, first: datetime, last: datetime
) -> list[datetime]:
    """The ticks in ``[first, last]`` at which a record can make the entity active."""
    ticks: set[datetime] = set()
    for record in records:
        moment = max(tick_ceil(record.event_time, tick), first)
        while moment < record.event_time + ACTIVE_WINDOW and moment <= last:
            ticks.add(moment)
            moment += tick
    return sorted(ticks)


def entity_windows(
    events: Iterable[CanonicalEvent],
    scope: EntityScope,
    *,
    network_id: UUID | None,
    tick_seconds: float,
    lateness_seconds: float,
    first_tick: datetime,
    last_tick: datetime,
    snapshot_for: SnapshotFor = _no_snapshot,
    reference: bool = False,
) -> list[EntityWindowVector]:
    """Every window vector of ``events`` at the ticks in ``[first_tick, last_tick]``."""
    vectors: list[EntityWindowVector] = []
    for entity, records in sorted(entity_records(events, scope).items()):
        vectors.extend(
            entity_window_vectors(
                entity,
                records,
                network_id=network_id,
                tick_seconds=tick_seconds,
                lateness_seconds=lateness_seconds,
                first_tick=first_tick,
                last_tick=last_tick,
                snapshot_for=snapshot_for,
                reference=reference,
            )
        )
    return vectors


def entity_window_vectors(
    entity: str,
    records: list[FlowRecord],
    *,
    network_id: UUID | None,
    tick_seconds: float,
    lateness_seconds: float,
    first_tick: datetime,
    last_tick: datetime,
    snapshot_for: SnapshotFor = _no_snapshot,
    reference: bool = False,
) -> list[EntityWindowVector]:
    """One entity's window vectors (:func:`entity_windows` for one of its entities)."""
    tick = timedelta(seconds=tick_seconds)
    lateness = timedelta(seconds=lateness_seconds)
    vectors: list[EntityWindowVector] = []
    state = None
    if not reference:
        state = EntityWindowState(entity, complete_since=first_tick - BEACON_WINDOW)
        state.backfill(records, since=first_tick - BEACON_WINDOW)
    for moment in entity_ticks(records, tick, first=first_tick, last=last_tick):
        at = ObservationPoint(host_id=entity, as_of=moment, known_at=moment + lateness)
        snapshot = snapshot_for(network_id, moment)
        if state is None:
            if not is_active(records, at):
                continue
            features = extract_entity_window(records, at, snapshot)
            representative = anchor(records, at)
        else:
            if not state.active(at):
                continue
            features = state.vector(at, snapshot)
            representative = state.anchor(at)
            state.compact(moment)
        if representative is None:  # unreachable: active means a record in the window
            continue
        ready = snapshot is not None and snapshot.ready(at.known_at)
        vectors.append(
            EntityWindowVector.build(
                network_id=network_id,
                at=at,
                anchor_event_id=representative.event_id,
                features=features,
                profile_day=getattr(snapshot, "day", None) if ready else None,
            )
        )
    return vectors
