"""Bounded memory of entity windows under a flood of records or addresses (Step 2.22)."""

import asyncio
from datetime import UTC, datetime, timedelta
from ipaddress import ip_address
from uuid import UUID, uuid4

from apps.feature_generator.windows import EntityWindowTicker
from packages.events.canonical import CanonicalEvent, NetworkProtocol
from packages.features.entity import EntityScope
from packages.features.observation import ObservationPoint
from packages.features.window_state import EntityWindowState, RecordBudget
from packages.features.windows import FlowRecord

START = datetime(2026, 11, 16, 9, 0, tzinfo=UTC)
SCOPE = EntityScope.of(["10.20.0.0/16"])
NETWORK = UUID("6a1f2c3d-4e5b-4a69-8c7d-0e1f2a3b4c5d")
PARTITION = ("adis.events.normalized", 0)


def _flow(second: int, port: int = 443) -> FlowRecord:
    at = START + timedelta(seconds=second)
    return FlowRecord(
        event_id=uuid4(),
        event_time=at,
        received_at=at + timedelta(seconds=1),
        outbound=True,
        reply=False,
        unidirectional=True,
        peer=ip_address("10.20.9.9"),
        peer_external=False,
        protocol=NetworkProtocol.TCP,
        client_port=50_000,
        service_port=port,
        sent=100,
        received=None,
        answer=None,
    )


def test_states_sharing_a_budget_drop_beyond_it_and_release_on_compaction() -> None:
    budget = RecordBudget(10)
    since = START - timedelta(hours=7)
    first = EntityWindowState("ip:10.20.0.5", complete_since=since, budget=budget)
    second = EntityWindowState("ip:10.20.0.6", complete_since=since, budget=budget)
    for index in range(6):
        first.add(_flow(index))
    added = [second.add(_flow(index)).name for index in range(6)]

    assert budget.used == 10
    assert added.count("DROPPED") == 2
    assert second.dropped is not None  # its windows are incomplete, not silently wrong
    at = START + timedelta(hours=2)
    first.vector(ObservationPoint(host_id="ip:10.20.0.5", as_of=at, known_at=at), None)
    first.compact(at)  # its hour-old flows are forgotten
    assert budget.used == 4
    second.release()
    assert budget.used == 0


async def _nothing(
    network: UUID | None, entity: str, since: datetime, until: datetime
) -> list[CanonicalEvent]:
    return []


def _ticker(**limits: int) -> EntityWindowTicker:
    return EntityWindowTicker(
        tick_seconds=60,
        lateness_seconds=5,
        history_slack_seconds=60,
        idle_seconds=60,
        history=_nothing,
        clock=lambda: 0.0,
        **limits,  # type: ignore[arg-type]
    )


def test_new_addresses_beyond_the_cap_are_refused_and_counted() -> None:
    ticker = _ticker(max_entities=3, max_records=100)
    for index in range(5):
        ticker.observe(NETWORK, SCOPE, f"ip:10.20.0.{index}", _flow(index), PARTITION, index, 0.0)

    assert ticker.entities == 3
    assert ticker.stats.refused_entities == 2
    assert ticker.held_records == 3


def test_buffered_records_count_against_the_budget_and_return_when_dropped() -> None:
    ticker = _ticker(max_records=4)
    for index in range(6):
        ticker.observe(NETWORK, SCOPE, "ip:10.20.0.5", _flow(index), PARTITION, index, 0.0)
    budget = ticker.budget
    assert budget is not None
    assert budget.used == 4
    assert ticker.stats.dropped_records == 2

    ticker.reset(PARTITION)  # another consumer took the partition: the entity is rebuilt
    assert budget.used == 0
    assert ticker.entities == 0


def test_a_tick_moves_the_buffer_into_the_state_without_counting_it_twice() -> None:
    ticker = _ticker(max_records=50)
    for index in range(10):
        ticker.observe(NETWORK, SCOPE, "ip:10.20.0.5", _flow(index), PARTITION, index, 0.0)
    newest = START + timedelta(minutes=3)
    vectors = asyncio.run(ticker.close({PARTITION: (newest, True)}))

    assert vectors  # the entity was active at the first tick
    budget = ticker.budget
    assert budget is not None
    assert budget.used == ticker.held_records == 10
