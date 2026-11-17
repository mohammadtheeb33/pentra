"""Detection state is keyed by (network_id, host_id): networks never share a host's history.

Two networks may report the same host name (a laptop called ``host-1`` on each customer's
network). Their events must build separate rolling states, separate stored histories and
separately attributed vectors; an event of no network is detected in the lab scope or
refused, by policy (docs/PHASE2_DEVELOPMENT_PLAN.md Step 2.9).
"""

import random
from collections.abc import Sequence
from datetime import timedelta
from uuid import UUID, uuid4

import pytest

from apps.feature_generator.errors import NetworkIdentityMissingError
from packages.database.repositories import LAB_SCOPE, NetworkScope
from packages.events.canonical import CanonicalEvent
from packages.features import ObservationPoint, extract_feature_vector
from tests.unit.feature_generator.fakes import (
    Harness,
    MemoryFeatureStore,
    MemoryNetworkLookup,
    record_of,
)
from tests.unit.features.test_extractor import _random_event
from tests.unit.features.timeline import HOST, flow, login
from tests.unit.normalizer.fakes import transient_error

AGENT_A, AGENT_B, UNBOUND = (str(uuid4()) for _ in range(3))
NETWORK_A, NETWORK_B = uuid4(), uuid4()


def _harness(*, resolve: bool = True, **changes: object) -> Harness:
    """A pipeline whose store binds AGENT_A and AGENT_B to their networks.

    ``resolve=False`` gives the pipeline no network lookup (everything in the lab scope).
    """
    store = MemoryFeatureStore(agent_networks={AGENT_A: NETWORK_A, AGENT_B: NETWORK_B})
    lookup = MemoryNetworkLookup(store) if resolve else None
    return Harness(store=store, networks=lookup, **changes)  # type: ignore[arg-type]


def _of(event: CanonicalEvent, agent: str | None) -> CanonicalEvent:
    return event.model_copy(update={"agent_id": agent})


def _expected(events: Sequence[CanonicalEvent], event: CanonicalEvent) -> dict[str, int | float]:
    return extract_feature_vector(events, ObservationPoint.for_event(event)).feature_values()


def _interleaved(rng: random.Random) -> list[CanonicalEvent]:
    """One host name's events in two networks, mixed, in receipt order."""
    return sorted(
        (_of(_random_event(rng, host=HOST), rng.choice([AGENT_A, AGENT_B])) for _ in range(120)),
        key=lambda event: event.received_at,
    )


async def _run(harness: Harness, events: list[CanonicalEvent], rng: random.Random) -> None:
    """The oldest events are history in the database; the rest stream in random batches."""
    harness.store.history = events
    # One Kafka partition: the topic is keyed by host, so both networks' host-1 share it.
    records = [record_of(event, offset=100 + index) for index, event in enumerate(events[30:])]
    while records:
        size = rng.randint(1, 10)
        await harness.pipeline(records[:size])
        records = records[size:]
    await harness.flush()


@pytest.mark.parametrize("seed", range(10))
async def test_same_host_in_two_networks_never_shares_state(seed: int) -> None:
    """Each streamed vector equals its network-only reference, and is stored under it."""
    rng = random.Random(seed)
    harness = _harness(lateness=20.0, slack=rng.choice([0.0, 60.0, 300.0]))
    events = _interleaved(rng)
    streamed = events[30:]
    await _run(harness, events, rng)

    for event in streamed:
        own = [other for other in events if other.agent_id == event.agent_id]
        assert harness.store.features(event.event_id) == _expected(own, event)
        vector_id = next(
            vector.id
            for vector in harness.store.vectors.values()
            if vector.event_id == event.event_id
        )
        assert harness.store.networks[vector_id] == harness.store.network_of(event)
    assert set(harness.store.scopes) <= {NetworkScope(NETWORK_A), NetworkScope(NETWORK_B)}
    assert harness.pipeline.hosts == 2  # one state per (network, host)


async def test_without_network_resolution_the_two_networks_would_mix() -> None:
    """Negative control: without network resolution the vectors mix the two networks.

    The same input in one scope gives vectors that differ from the network-only
    references, so the test above detects a lost network key.
    """
    rng = random.Random(3)
    harness = _harness(resolve=False, lateness=20.0)
    events = _interleaved(rng)
    await _run(harness, events, random.Random(3))

    mixed = [
        event
        for event in events[30:]
        if harness.store.features(event.event_id)
        != _expected([other for other in events if other.agent_id == event.agent_id], event)
    ]
    assert mixed


async def test_the_lab_scope_excludes_registered_networks() -> None:
    harness = _harness()
    networked = _of(login(ago=timedelta(seconds=30)), AGENT_A)
    lab = _of(login(ago=timedelta(seconds=10)), None)
    harness.store.history = [networked]

    await harness.pipeline([record_of(lab, offset=0)])
    await harness.flush()

    assert harness.store.features(lab.event_id) == _expected([lab], lab)
    assert harness.store.scopes == [LAB_SCOPE]
    [stored] = harness.store.networks.values()
    assert stored is None


async def test_unscoped_events_are_refused_when_the_policy_rejects_them() -> None:
    harness = _harness(unscoped_policy="reject")
    bound = _of(flow(ago=timedelta(seconds=20)), AGENT_A)
    unbound = _of(flow(ago=timedelta(seconds=15)), UNBOUND)
    anonymous = _of(flow(ago=timedelta(seconds=10)), None)

    await harness.pipeline(
        [record_of(event, offset=index) for index, event in enumerate((bound, unbound, anonymous))]
    )
    await harness.flush()

    assert [vector.event_id for vector in harness.store.vectors.values()] == [bound.event_id]
    assert harness.dead_letter.error_types() == [NetworkIdentityMissingError.__name__] * 2
    assert harness.pipeline.stats.unscoped == 2


async def test_unbound_and_unparsable_agents_are_the_lab_scope_by_default() -> None:
    harness = _harness()
    unbound = _of(flow(ago=timedelta(seconds=15)), UNBOUND)
    foreign = _of(flow(ago=timedelta(seconds=10)), "not-an-adis-agent")

    await harness.pipeline([record_of(unbound, offset=0), record_of(foreign, offset=1)])
    await harness.flush()

    assert set(harness.store.networks.values()) == {None}
    assert harness.dead_letter.records == []


async def test_agents_are_resolved_once_per_batch() -> None:
    harness = _harness()
    events = [
        _of(flow(ago=timedelta(seconds=40 - index)), agent)
        for index, agent in enumerate((AGENT_A, AGENT_B, AGENT_A, "not-an-adis-agent"))
    ]

    await harness.pipeline([record_of(event, offset=index) for index, event in enumerate(events)])

    assert harness.networks is not None
    assert harness.networks.calls == [frozenset({UUID(AGENT_A), UUID(AGENT_B)})]


async def test_a_lookup_outage_is_retried_until_it_recovers() -> None:
    harness = _harness()
    assert harness.networks is not None
    harness.networks.failures.extend([transient_error(), transient_error()])
    event = _of(login(), AGENT_B)

    await harness.pipeline([record_of(event, offset=0)])
    await harness.flush()

    [network] = harness.store.networks.values()
    assert network == NETWORK_B
    assert len(harness.networks.calls) == 3
