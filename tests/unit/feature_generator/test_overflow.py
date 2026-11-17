"""The generator under overflow: incomplete vectors, exact ingest, gaps and recovery (2.10-c)."""

from collections.abc import Sequence
from datetime import timedelta
from uuid import UUID

from packages.events.canonical import CanonicalEvent
from packages.features import FEATURE_SET_V4, ObservationPoint, extract_feature_vector
from packages.features.ingest import ingest_counts
from tests.unit.feature_generator.fakes import Harness, record_of
from tests.unit.features.timeline import HOST, OTHER_HOST, flow

LIMIT = 40


def _flood(count: int, *, start_seconds: float, host: str = HOST) -> list[CanonicalEvent]:
    return [
        flow(ago=timedelta(seconds=start_seconds - index * 0.2), src_ip="203.0.113.7", host=host)
        for index in range(count)
    ]


def _harness(**changes: object) -> Harness:
    harness = Harness(**changes)  # type: ignore[arg-type]
    # Feature set 4.0 for every vector (the pipeline's default is 1.0).
    pipeline = harness.pipeline
    pipeline._feature_set_version = FEATURE_SET_V4
    return harness


async def _stream(harness: Harness, events: Sequence[CanonicalEvent], offset: int = 0) -> int:
    for index, event in enumerate(events):
        await harness.pipeline([record_of(event, offset=offset + index)])
    await harness.flush()
    return offset + len(events)


def _vector_id(harness: Harness, event: CanonicalEvent) -> UUID:
    return next(v.id for v in harness.store.vectors.values() if v.event_id == event.event_id)


async def test_an_overflowing_host_stores_incomplete_vectors_with_exact_ingest() -> None:
    harness = _harness(state_max_records=LIMIT)
    events = _flood(LIMIT + 20, start_seconds=200)
    await _stream(harness, events)

    incomplete = harness.store.incomplete
    assert incomplete  # the windows after the limit may miss dropped events
    for event in events:
        vector_id = _vector_id(harness, event)
        if vector_id in incomplete:
            assert incomplete[vector_id] == ingest_counts(events, event.received_at).as_dict()
    first = _vector_id(harness, events[0])
    assert first not in incomplete  # before anything was dropped: complete, no counters
    [gap] = harness.store.gaps.values()
    assert gap.host_id == HOST
    assert gap.dropped_events == 20
    assert gap.ended_at is None
    assert harness.pipeline.stats.dropped_events == 20


async def test_the_gap_closes_and_later_vectors_are_exact() -> None:
    harness = _harness(state_max_records=LIMIT, slack=0.0)
    flood = _flood(LIMIT + 10, start_seconds=900)
    offset = await _stream(harness, flood)
    # A minute apart, until the last one's five-minute window excludes every dropped event
    # (events that arrive while the state is still full are dropped too).
    later = [flow(ago=timedelta(seconds=300 - i * 60), src_ip="198.51.100.9") for i in range(11)]
    await _stream(harness, later, offset)

    [gap] = harness.store.gaps.values()
    # Whichever comes first: compaction past the dropped events, or a rebuild of the
    # shrunk state from history (the state-level tests cover each path alone).
    assert gap.recovery in {"compacted", "rebuilt"}
    assert gap.ended_at is not None
    # The flood's 10, plus later events that arrived while the state was still full.
    assert gap.dropped_events == harness.pipeline.stats.dropped_events >= 10
    last = later[-1]
    assert _vector_id(harness, last) not in harness.store.incomplete
    reference = extract_feature_vector(
        [*flood, *later], ObservationPoint.for_event(last), feature_set_version=FEATURE_SET_V4
    )
    assert harness.store.features(last.event_id) == reference.feature_values()


async def test_a_shrunk_overflowed_state_is_rebuilt_from_history() -> None:
    harness = _harness(state_max_records=LIMIT, slack=600.0)
    flood = _flood(LIMIT + 10, start_seconds=400)
    harness.store.history.extend(flood)  # what the normalizer stored
    await _stream(harness, flood)
    host = harness.pipeline._hosts[(None, HOST)]
    host.state.limit = 10 * LIMIT  # the operator raised the limit; the state can shrink
    host.state.compact(host.state.complete_since + timedelta(seconds=30))
    harness.pipeline._forget(harness.clock())  # holds <= half its limit, nothing pending
    await harness.pipeline([])

    assert (None, HOST) not in harness.pipeline._hosts
    [gap] = harness.store.gaps.values()
    assert gap.recovery == "rebuilt"


async def test_memory_limits_drop_idle_states_first_then_freeze_the_largest() -> None:
    harness = _harness(global_max_records=60)
    quiet = flow(ago=timedelta(seconds=300), host=OTHER_HOST)
    offset = await _stream(harness, [quiet])
    busy = _flood(80, start_seconds=200)
    await _stream(harness, busy, offset)

    assert (None, OTHER_HOST) not in harness.pipeline._hosts  # idle: dropped first
    state = harness.pipeline._hosts[(None, HOST)].state
    assert state.limit is not None
    assert len(state) <= 61
    assert harness.store.gaps  # the frozen state overflowed
