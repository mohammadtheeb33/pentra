"""A sensor network detected per internal address (Step 2.19).

One exporter reports every flow of the network under its own name. In an entity-scoped
network each internal address gets its own rolling state, its own stored history and
its own vectors, exactly as if each machine had reported its flows itself: the streamed
vectors equal the reference extractor over that entity's projected flows.
"""

import random
from collections.abc import Sequence
from datetime import timedelta
from uuid import UUID, uuid4

import pytest

from packages.events.canonical import CanonicalEvent, NetworkFlowEvent
from packages.features import EventFeatureVector, ObservationPoint, extract_feature_vector
from packages.features.entity import EntityScope, entities, orient, view
from tests.unit.feature_generator.fakes import (
    Harness,
    MemoryFeatureStore,
    MemoryNetworkLookup,
    MemoryScopeLookup,
    record_of,
)
from tests.unit.features.timeline import flow

AGENT = str(uuid4())
NETWORK = uuid4()
SCOPE = EntityScope.of(["10.20.0.0/24"])
INSIDE = [f"10.20.0.{n}" for n in (5, 6, 7, 8)]
OUTSIDE = ["8.8.8.8", "203.0.113.9", "198.51.100.4"]
UNI = {"direction_model": "unidirectional"}


def _harness(*, lateness: float = 5.0, slack: float = 300.0) -> Harness:
    store = MemoryFeatureStore(agent_networks={AGENT: NETWORK})
    return Harness(
        store=store,
        networks=MemoryNetworkLookup(store),
        scopes=MemoryScopeLookup({NETWORK: SCOPE}),
        lateness=lateness,
        slack=slack,
    )


def _flow(rng: random.Random, second: int) -> NetworkFlowEvent:
    """A request (or, now and then, a reply) between the network and the world, or inside."""
    src = rng.choice(INSIDE + OUTSIDE)
    dst = rng.choice([address for address in INSIDE + OUTSIDE if address != src])
    sport, dport = rng.randint(40_000, 60_000), rng.choice([22, 53, 443, 445, 3389])
    if rng.random() < 0.2:  # the service answering its client
        sport, dport = dport, sport
    return flow(
        ago=timedelta(seconds=900 - second),
        latency=timedelta(seconds=rng.choice([0, 0, 1, 3])),
        host="campus-core",
        agent_id=AGENT,
        src_ip=src,
        dst_ip=dst,
        src_port=sport,
        dst_port=dport,
        bytes_sent=rng.randint(0, 50_000),
        bytes_received=None,
        metadata=UNI,
    )


def _by_event(harness: Harness) -> dict[UUID, EventFeatureVector]:
    return {vector.event_id: vector for vector in harness.store.vectors.values()}


def _projected(events: Sequence[CanonicalEvent]) -> dict[str, list[CanonicalEvent]]:
    """Every entity's own flows, as the reference sees them."""
    mine: dict[str, list[CanonicalEvent]] = {}
    for event in events:
        assert isinstance(event, NetworkFlowEvent)
        oriented = orient(event)
        if oriented.reply:
            continue
        for name in entities(oriented.event, SCOPE):
            mine.setdefault(name, []).append(view(oriented.event, name))
    return mine


@pytest.mark.parametrize("seed", range(8))
async def test_each_entity_equals_its_own_reference(seed: int) -> None:
    rng = random.Random(seed)
    harness = _harness(lateness=20.0, slack=rng.choice([0.0, 60.0]))
    events = sorted(
        (_flow(rng, second) for second in range(0, 600, 3)), key=lambda e: e.received_at
    )
    harness.store.history = list[CanonicalEvent](events)
    records = [record_of(event, offset=index) for index, event in enumerate(events[40:])]
    while records:
        size = rng.randint(1, 12)
        await harness.pipeline(records[:size])
        records = records[size:]
    await harness.flush()

    projected = _projected(events)
    expected_vectors = 0
    for event in events[40:]:
        oriented = orient(event)
        names = entities(oriented.event, SCOPE)
        if oriented.reply or not names:
            assert event.event_id not in _by_event(harness)
            continue
        expected_vectors += 1
        vector = _by_event(harness)[event.event_id]
        assert vector.host_id == names[0]  # the initiator, else the internal responder
        reference = extract_feature_vector(
            projected[names[0]], ObservationPoint.for_event(view(oriented.event, names[0]))
        ).feature_values()
        assert vector.features == reference
        assert harness.store.networks[vector.id] == NETWORK
    assert len(harness.store.vectors) == expected_vectors
    stats = harness.pipeline.stats
    assert stats.reply_records + stats.out_of_scope + expected_vectors == len(events) - 40


async def test_replies_and_foreign_flows_get_no_vector_and_are_counted() -> None:
    harness = _harness()
    reply = flow(
        host="campus-core",
        agent_id=AGENT,
        src_ip="8.8.8.8",
        src_port=443,
        dst_ip="10.20.0.5",
        dst_port=51_514,
        metadata=UNI,
    )
    foreign = flow(host="campus-core", agent_id=AGENT, src_ip="192.168.9.9", dst_ip="8.8.8.8")
    await harness.pipeline([record_of(reply, offset=0), record_of(foreign, offset=1)])
    await harness.flush()
    assert harness.store.vectors == {}
    assert (harness.pipeline.stats.reply_records, harness.pipeline.stats.out_of_scope) == (1, 1)


async def test_an_internal_responder_sees_the_flow_it_gets_no_vector_for() -> None:
    harness = _harness()
    lateral = flow(
        ago=timedelta(seconds=30),
        host="campus-core",
        agent_id=AGENT,
        src_ip="10.20.0.5",
        dst_ip="10.20.0.7",
        dst_port=445,
    )
    later = flow(
        ago=timedelta(seconds=10),
        host="campus-core",
        agent_id=AGENT,
        src_ip="10.20.0.7",
        dst_ip="8.8.8.8",
        dst_port=443,
    )
    await harness.pipeline([record_of(lateral, offset=0)])
    await harness.flush()
    await harness.pipeline([record_of(later, offset=1)])
    await harness.flush()
    assert _by_event(harness)[lateral.event_id].host_id == "ip:10.20.0.5"
    responder = _by_event(harness)[later.event_id]
    assert responder.host_id == "ip:10.20.0.7"
    assert responder.features["unique_source_ips_5m"] == 2  # 10.20.0.5's flow, and its own
    assert responder.features["connection_count_5m"] == 2


async def test_a_network_per_host_is_unchanged() -> None:
    store = MemoryFeatureStore(agent_networks={AGENT: NETWORK})
    harness = Harness(store=store, networks=MemoryNetworkLookup(store), scopes=MemoryScopeLookup())
    event = flow(host="campus-core", agent_id=AGENT, src_ip="10.20.0.5", dst_ip="8.8.8.8")
    await harness.pipeline([record_of(event, offset=0)])
    await harness.flush()
    assert _by_event(harness)[event.event_id].host_id == "campus-core"
