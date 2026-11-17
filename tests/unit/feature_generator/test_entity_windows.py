"""The tick path of the feature generator: feature set 5.0 window vectors (Step 2.20).

A sensor's flows stream in batches; at every closed tick each active entity gets one
window vector. The stored vectors equal the offline computation over the same events
(:mod:`ml.evaluation.detection.windows_v5`, with the reference extractor), so the live
path, evaluation and the backfill agree.
"""

import random
from dataclasses import dataclass, field
from datetime import date, datetime, timedelta
from uuid import UUID, uuid4

import pytest

from ml.evaluation.detection.windows_v5 import entity_windows
from packages.events.canonical import CanonicalEvent, NetworkFlowEvent
from packages.features.entity import EntityScope
from packages.features.observation import event_time
from packages.features.profiles import ProfileSnapshot, combine, snapshot_day
from packages.features.windows import tick_ceil
from tests.unit.feature_generator.fakes import (
    Harness,
    MemoryFeatureStore,
    MemoryNetworkLookup,
    MemoryScopeLookup,
    record_of,
)
from tests.unit.features.timeline import AS_OF, flow

AGENT = str(uuid4())
NETWORK = uuid4()
SCOPE = EntityScope.of(["10.20.0.0/24"])
INSIDE = [f"10.20.0.{n}" for n in (5, 6, 7)]
OUTSIDE = ["8.8.8.8", "203.0.113.9", "198.51.100.4"]
UNI = {"direction_model": "unidirectional"}
TICK = timedelta(seconds=60)
LATENESS = 5.0


def _harness(cadence: str = "tick", profiles: object = None) -> Harness:
    store = MemoryFeatureStore(agent_networks={AGENT: NETWORK})
    return Harness(
        store=store,
        networks=MemoryNetworkLookup(store),
        scopes=MemoryScopeLookup({NETWORK: SCOPE}),
        lateness=LATENESS,
        entity_cadence=cadence,  # type: ignore[arg-type]
        profiles=profiles,
    )


def _flow(rng: random.Random, second: float, span: int) -> NetworkFlowEvent:
    """A flow with an internal endpoint (requests, and unidirectional replies now and then)."""
    inside = rng.choice(INSIDE)
    other = rng.choice([address for address in INSIDE + OUTSIDE if address != inside])
    src, dst = (inside, other) if rng.random() < 0.7 else (other, inside)
    sport, dport = rng.randint(40_000, 60_000), rng.choice([22, 53, 443, 445])
    if rng.random() < 0.2:
        sport, dport = dport, sport  # the service answering
    return flow(
        ago=timedelta(seconds=span - second),
        latency=timedelta(seconds=rng.choice([0, 0, 1, 2])),
        host="campus-core",
        agent_id=AGENT,
        src_ip=src,
        dst_ip=dst,
        src_port=sport,
        dst_port=dport,
        bytes_sent=rng.randint(0, 9_000),
        bytes_received=None,
        metadata=UNI,
    )


async def _stream(harness: Harness, rng: random.Random, events: list[NetworkFlowEvent]) -> None:
    harness.store.history = list[CanonicalEvent](events)
    records = [record_of(event, offset=index) for index, event in enumerate(events)]
    while records:
        size = rng.randint(1, 25)
        await harness.pipeline(records[:size])
        records = records[size:]
    await harness.flush()


def _last_tick(moment: datetime) -> datetime:
    ceiling = tick_ceil(moment, TICK)
    return ceiling if ceiling == moment else ceiling - TICK


@pytest.mark.parametrize("seed", range(4))
async def test_window_vectors_equal_the_offline_reference(seed: int) -> None:
    rng = random.Random(seed)
    span = 2 * 3600
    events = sorted(
        (_flow(rng, second + rng.random(), span) for second in range(0, span, 9)),
        key=lambda event: event.received_at,
    )
    harness = _harness()
    await _stream(harness, rng, events)

    expected = entity_windows(
        events,
        SCOPE,
        network_id=NETWORK,
        tick_seconds=TICK.total_seconds(),
        lateness_seconds=LATENESS,
        first_tick=tick_ceil(event_time(events[0]), TICK),
        last_tick=_last_tick(events[-1].received_at),
        reference=True,
    )
    stored = harness.store.windows
    assert len(expected) > 200
    assert {vector.id for vector in expected} == set(stored)
    for vector in expected:
        assert stored[vector.id] == vector
    assert {vector.id for vector in harness.window_publisher.published} == set(stored)
    assert harness.store.vectors == {}  # the tick cadence makes no per-event flow vectors
    assert harness.pipeline.stats.windows_stored == len(stored)
    ticker = harness.pipeline.windows
    assert ticker is not None
    assert ticker.stats.late_records == 0


async def test_both_cadences_keep_the_per_event_vectors() -> None:
    rng = random.Random(11)
    events = sorted(
        (_flow(rng, second, 900) for second in range(0, 900, 20)), key=lambda e: e.received_at
    )
    harness = _harness("both")
    await _stream(harness, rng, events)
    assert harness.store.windows
    assert harness.store.vectors  # the 4.0 path still runs


async def test_offsets_wait_for_the_tick_that_reads_them() -> None:
    harness = _harness()
    first = flow(
        ago=timedelta(seconds=200),
        host="campus-core",
        agent_id=AGENT,
        src_ip="10.20.0.5",
        dst_ip="8.8.8.8",
    )
    harness.store.history = [first]
    positions = await harness.pipeline([record_of(first, offset=0)])
    assert positions == {(first_topic(), 0): 0}  # its tick has not closed: nothing past it
    later = flow(
        ago=timedelta(seconds=10),
        host="campus-core",
        agent_id=AGENT,
        src_ip="10.20.0.6",
        dst_ip="8.8.8.8",
    )
    harness.store.history.append(later)
    positions = await harness.pipeline([record_of(later, offset=1)])
    assert positions == {(first_topic(), 0): 1}  # the first tick closed; the later one waits
    assert {vector.host_id for vector in harness.store.windows.values()} == {"ip:10.20.0.5"}


def first_topic() -> str:
    return record_of(None, offset=0).topic


@dataclass
class Profiles:
    """A profile source: the snapshot of one day, built at ``built_at``."""

    snapshot: ProfileSnapshot | None
    calls: list[tuple[UUID, date]] = field(default_factory=list)

    async def snapshot_of(self, network_id: UUID, day: date) -> ProfileSnapshot | None:
        self.calls.append((network_id, day))
        return self.snapshot if self.snapshot is not None and self.snapshot.day == day else None


class Source:
    """The :class:`~apps.feature_generator.windows.ProfileSource` over :class:`Profiles`."""

    def __init__(self, profiles: Profiles) -> None:
        self.profiles = profiles

    async def snapshot(self, network_id: UUID, day: date) -> ProfileSnapshot | None:
        return await self.profiles.snapshot_of(network_id, day)


async def test_window_vectors_read_the_profile_snapshot_of_their_day() -> None:
    day = snapshot_day(AS_OF)
    snapshot = combine([], day=day, built_at=AS_OF - timedelta(hours=10), days_covered=14)
    profiles = Profiles(snapshot)
    harness = _harness(profiles=Source(profiles))
    rng = random.Random(5)
    events = sorted(
        (_flow(rng, second, 600) for second in range(0, 600, 15)), key=lambda e: e.received_at
    )
    await _stream(harness, rng, events)
    vectors = list(harness.store.windows.values())
    assert vectors
    assert all(vector.profile_day == day for vector in vectors)
    assert all(vector.features["profile_complete"] == 1 for vector in vectors)
    assert len(profiles.calls) == 1  # read once for the network and the day


def test_a_missing_window_publisher_is_refused() -> None:
    with pytest.raises(ValueError, match="window publisher"):
        Harness(entity_cadence="tick", window_publisher=None)  # type: ignore[arg-type]
