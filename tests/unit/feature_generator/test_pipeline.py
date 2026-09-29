"""The feature generation pipeline: exact, deterministic, idempotent vectors per event."""

import random
from collections.abc import Sequence
from datetime import timedelta
from uuid import UUID

import pytest

from apps.feature_generator.metrics import FeatureGeneratorMetrics
from packages.events.canonical import CanonicalEvent
from packages.features import (
    MAX_AGGREGATION_WINDOW,
    EventFeatureVector,
    ObservationPoint,
    extract_feature_vector,
)
from packages.kafka import BatchAbortedError
from tests.unit.feature_generator.fakes import TOPIC, Harness, record_of
from tests.unit.features.test_extractor import _random_event
from tests.unit.features.timeline import HOST, OTHER_HOST, flow, login, process, system
from tests.unit.kafka.fakes import ConsumerRecord
from tests.unit.log_capture import JsonLogCapture
from tests.unit.normalizer.fakes import transient_error

S = timedelta(seconds=1)
M1 = timedelta(minutes=1)
P0 = (TOPIC, 0)
P1 = (TOPIC, 1)


def _expected(events: Sequence[CanonicalEvent], event: CanonicalEvent) -> dict[str, int | float]:
    """The reference vector of ``event``, from every event of its host."""
    return extract_feature_vector(events, ObservationPoint.for_event(event)).feature_values()


# ------------------------------------------------------------------------------ scoring


async def test_an_event_is_scored_once_its_partition_goes_quiet() -> None:
    harness = Harness()
    event = login()

    held = await harness.pipeline([record_of(event, offset=0)])

    assert (harness.store.vectors, held) == ({}, {P0: 0})
    assert harness.pipeline.pending == 1

    released = await harness.flush()

    assert harness.store.features(event.event_id) == _expected([event], event)
    [(vector, trace_id)] = harness.publisher.published
    assert (vector.event_id, trace_id) == (event.event_id, event.trace_id)
    assert released == {P0: 1}
    assert harness.pipeline.pending == 0


async def test_an_event_waits_until_the_stream_passes_the_lateness() -> None:
    harness = Harness()
    first, second = login(ago=20 * S), login(ago=10 * S)

    positions = await harness.pipeline([record_of(first, offset=0), record_of(second, offset=1)])

    assert harness.publisher.event_ids() == [first.event_id]
    assert positions == {P0: 1}


async def test_events_reordered_within_the_lateness_count_for_each_other() -> None:
    harness = Harness()
    first, second, third = login(ago=12 * S), login(ago=11 * S), login(ago=1 * S)

    await harness.pipeline([record_of(second, offset=0)])  # arrives before ``first``
    await harness.pipeline([record_of(first, offset=1)])
    await harness.pipeline([record_of(third, offset=2)])  # moves the watermark past both

    assert harness.store.features(second.event_id) == _expected([first, second], second)
    assert harness.store.features(second.event_id)["failed_logins_1m"] == 2
    assert harness.pipeline.stats.late_events == 0


async def test_events_later_than_the_lateness_are_counted_late() -> None:
    metrics = FeatureGeneratorMetrics()
    harness = Harness(lateness=0, metrics=metrics)
    second, first = login(ago=10 * S), login(ago=20 * S)

    await harness.pipeline([record_of(second, offset=0)])
    await harness.pipeline([record_of(first, offset=1)])

    assert harness.pipeline.stats.late_events == 1
    assert metrics.events.labels("late")._value.get() == 1
    # ``second`` was scored before ``first`` arrived: its vector misses it.
    assert harness.store.features(second.event_id)["failed_logins_1m"] == 1
    assert harness.store.features(first.event_id) == _expected([first, second], first)


async def test_a_partition_with_unread_backlog_is_never_released_as_quiet() -> None:
    """ADIS-P2-003: a starved partition is not "quiet" while Kafka still holds its records.

    ``b`` precedes ``a`` in time and is received first, but reaches this member later
    (reordered within the lateness). While partition 0 has unread records, other
    partitions' traffic and the passing quiet timeout must not release ``a``.
    """
    harness = Harness(lagging={P0})
    b, a = login(ago=12 * S), login(ago=11 * S)
    elsewhere = login(ago=11 * S, host=OTHER_HOST)

    assert await harness.pipeline([record_of(a, offset=0)]) == {P0: 0}
    harness.clock.advance(harness.lateness)
    await harness.pipeline([record_of(elsewhere, offset=0, partition=1)])
    harness.clock.advance(harness.lateness)
    positions = await harness.pipeline([])  # quiet timeout long past, backlog remains

    assert a.event_id not in harness.publisher.event_ids()
    assert harness.publisher.event_ids() == [elsewhere.event_id]
    assert positions == {P1: 1}  # partition 0 stays uncommitted at ``a``

    await harness.pipeline([record_of(b, offset=1)])
    harness.lagging.clear()  # the consumer caught up with partition 0
    assert await harness.flush() == {P0: 2}

    assert harness.store.features(a.event_id)["failed_logins_1m"] == 2
    assert harness.store.features(a.event_id) == _expected([a, b], a)
    assert harness.store.features(b.event_id) == _expected([a, b], b)
    assert harness.pipeline.stats.late_events == 0


async def test_a_caught_up_partition_is_released_by_the_quiet_rule() -> None:
    harness = Harness(lagging={P1})  # only another partition lags
    event = login()

    await harness.pipeline([record_of(event, offset=0)])
    released = await harness.flush()

    assert harness.publisher.event_ids() == [event.event_id]
    assert released == {P0: 1}


async def test_a_backlog_replay_recomputes_identical_vectors() -> None:
    """Replaying the same stream through a fresh generator yields identical vectors."""
    events = _mixed_events()

    async def run() -> dict[UUID, EventFeatureVector]:
        harness = Harness(lagging={P0, P1})
        harness.store.history = events
        records = _records(events)
        for start in range(0, len(records), 7):  # starved: few records per poll
            await harness.pipeline(records[start : start + 7])
            harness.clock.advance(harness.lateness)
            await harness.pipeline([])
        harness.lagging.clear()
        await harness.flush()
        return dict(harness.store.vectors)

    first, replayed = await run(), await run()

    assert len(first) == len(events)
    assert replayed.keys() == first.keys()
    for vector_id, vector in first.items():
        again = replayed[vector_id]
        assert again.features == vector.features
        assert (again.window_start, again.window_end) == (vector.window_start, vector.window_end)
        assert again.feature_schema_version == vector.feature_schema_version
    by_event = {vector.event_id: vector for vector in first.values()}
    for event in events:
        assert dict(by_event[event.event_id].features) == _expected(events, event)


async def test_each_event_is_scored_once() -> None:
    harness = Harness()
    event = login()

    await harness.pipeline([record_of(event, offset=0), record_of(event, offset=1)])
    await harness.flush()
    await harness.pipeline([record_of(event, offset=2)])  # redelivered after scoring
    await harness.flush()

    assert len(harness.store.vectors) == 1
    assert harness.publisher.event_ids() == [event.event_id]
    assert harness.pipeline.stats.duplicate_events == 2


async def test_events_without_a_host_get_no_vector() -> None:
    harness = Harness()

    positions = await harness.pipeline([record_of(system(host=None), offset=0)])

    assert harness.store.vectors == {}
    assert harness.pipeline.stats.unattributed == 1
    assert positions == {P0: 1}


async def test_invalid_records_are_dead_lettered_and_committed_past() -> None:
    harness = Harness()

    positions = await harness.pipeline([record_of(b"not an envelope", offset=0)])

    assert harness.dead_letter.error_types() == ["DeserializationError"]
    assert positions == {P0: 1}


# ------------------------------------------------------------------------------ history


async def test_a_new_host_is_warmed_from_the_stored_history() -> None:
    harness = Harness()
    past: list[CanonicalEvent] = [
        login(ago=90 * S),
        login(ago=100 * S, src_ip="198.51.100.1"),
        flow(ago=2 * M1),
    ]
    event = login(ago=10 * S, latency=2 * S)
    harness.store.history = [*past, event]

    await harness.pipeline([record_of(event, offset=0)])
    await harness.flush()

    assert harness.store.features(event.event_id) == _expected([*past, event], event)
    assert harness.store.features(event.event_id)["unique_source_ips_5m"] == 3
    assert harness.pipeline.stats.warmups == 1
    assert harness.store.loads == [
        (HOST, event.timestamp - MAX_AGGREGATION_WINDOW - 300 * S, event.received_at)
    ]


async def test_an_old_event_backfills_history_that_was_compacted() -> None:
    harness = Harness(slack=0)
    early, recent = login(ago=6 * M1), login(ago=10 * S)
    spooled = login(ago=330 * S, latency=330 * S)  # happened 5.5 min ago, received now
    harness.store.history = [early, recent, spooled]

    await harness.pipeline([record_of(early, offset=0), record_of(recent, offset=1)])
    await harness.flush()
    await harness.pipeline([record_of(spooled, offset=2)])
    await harness.flush()

    assert harness.pipeline.stats.backfills == 1
    assert harness.store.features(spooled.event_id) == _expected([early, recent, spooled], spooled)
    assert harness.store.features(spooled.event_id)["failed_logins_5m"] == 2


async def test_backfills_reload_compacted_events_received_after_the_scored_ones() -> None:
    """A backfill reaches up to the newest receipt seen, not only the scored events'.

    ``x`` is scored, then compacted. ``y`` (received before ``x``, arriving late) needs a
    backfill; ``w``, still pending, keeps that history marked complete and needs ``x``.
    """
    harness = Harness(slack=0)
    recent = login(ago=10 * S)
    x = login(ago=6 * M1, latency=6 * M1 - 5 * S)  # received 5 s before AS_OF
    y = login(ago=7 * M1, latency=7 * M1 - 8 * S)  # received 8 s before AS_OF
    w = login(ago=350 * S, latency=360 * S)  # received 10 s after AS_OF
    trigger = system(ago=-12 * S)
    harness.store.history = [recent, x, y, w, trigger]

    await harness.pipeline([record_of(recent, offset=0)])
    await harness.flush()
    await harness.pipeline([record_of(x, offset=1)])
    await harness.flush()
    await harness.pipeline(
        [record_of(y, offset=2), record_of(w, offset=3), record_of(trigger, offset=4)]
    )
    await harness.flush()

    everything: list[CanonicalEvent] = [recent, x, y, w, trigger]
    assert harness.store.features(w.event_id) == _expected(everything, w)
    assert harness.store.features(w.event_id)["failed_logins_5m"] == 3  # x, y, w


async def test_history_outages_are_retried() -> None:
    harness = Harness()
    event = login()
    harness.store.history_failures = [transient_error()]

    await harness.pipeline([record_of(event, offset=0)])
    await harness.flush()

    assert event.event_id in {vector.event_id for vector in harness.store.vectors.values()}
    assert harness.pipeline.stats.retries == 1


# ------------------------------------------------------------------------------ determinism


def _mixed_events() -> list[CanonicalEvent]:
    rng = random.Random(7)
    return [_random_event(rng, host=rng.choice([HOST, OTHER_HOST])) for _ in range(60)]


def _records(events: Sequence[CanonicalEvent]) -> list[ConsumerRecord]:
    ordered = sorted(events, key=lambda event: event.received_at)
    offsets = {0: 0, 1: 0}
    records = []
    for event in ordered:
        partition = 0 if event.host_id == HOST else 1
        records.append(record_of(event, offset=offsets[partition], partition=partition))
        offsets[partition] += 1
    return records


async def test_a_restart_recomputes_identical_vectors() -> None:
    events = _mixed_events()
    first = Harness()
    first.store.history = events
    await first.pipeline(_records(events))
    await first.flush()
    stored = dict(first.store.vectors)

    restarted = Harness(store=first.store)  # fresh state, same database
    await restarted.pipeline(_records(events))
    await restarted.flush()

    assert len(stored) == len(events)
    assert restarted.pipeline.stats.duplicates == len(events)
    assert restarted.pipeline.stats.conflicts == 0
    assert restarted.publisher.published == []
    assert restarted.store.vectors == stored


async def test_a_differing_recomputation_keeps_the_stored_vector() -> None:
    harness = Harness()
    event = login()
    genuine = EventFeatureVector.from_vector(
        event.event_id, extract_feature_vector([event], ObservationPoint.for_event(event))
    )
    tampered = genuine.model_copy(update={"features": {**genuine.features, "failed_logins_5m": 99}})
    harness.store.vectors[tampered.id] = tampered

    await harness.pipeline([record_of(event, offset=0)])
    await harness.flush()

    assert harness.pipeline.stats.conflicts == 1
    assert harness.publisher.published == []
    assert harness.store.vectors[tampered.id] is tampered


@pytest.mark.parametrize("seed", range(15))
async def test_streamed_vectors_equal_the_reference(seed: int) -> None:
    """Many hosts, reordered input, random batches, a resumed partition: exact vectors.

    The oldest events were scored by a previous owner (they are only in the database);
    the rest arrive in receipt order, each delayed by up to the allowed lateness.
    """
    rng = random.Random(seed)
    lateness = 20.0
    harness = Harness(lateness=lateness, slack=rng.choice([0.0, 60.0, 300.0]))
    events = sorted(
        (_random_event(rng, host=rng.choice([HOST, OTHER_HOST])) for _ in range(160)),
        key=lambda event: event.received_at,
    )
    harness.store.history = events
    streamed = events[40:]
    delays = {event.event_id: rng.uniform(0, lateness) for event in streamed}
    arrivals = sorted(streamed, key=lambda e: e.received_at + timedelta(seconds=delays[e.event_id]))
    offsets = {0: 100, 1: 100}
    records = []
    for event in arrivals:
        partition = 0 if event.host_id == HOST else 1
        records.append(record_of(event, offset=offsets[partition], partition=partition))
        offsets[partition] += 1

    while records:
        size = rng.randint(1, 12)
        await harness.pipeline(records[:size])
        records = records[size:]
    await harness.flush()

    for event in streamed:
        own = [other for other in events if other.host_id == event.host_id]
        assert harness.store.features(event.event_id) == _expected(own, event)
    assert harness.pipeline.stats.late_events == 0
    assert harness.pipeline.stats.conflicts == 0


# ------------------------------------------------------------------------------ failures


async def test_outages_are_retried_until_they_recover() -> None:
    harness = Harness()
    harness.store.failures = [transient_error(), transient_error()]
    event = login()

    await harness.pipeline([record_of(event, offset=0)])
    await harness.flush()

    assert harness.publisher.event_ids() == [event.event_id]
    assert harness.pipeline.stats.retries == 2


async def test_a_stop_during_an_outage_aborts_the_batch() -> None:
    harness = Harness()
    harness.store.failures = [transient_error()]
    harness.stopping.set()
    await harness.pipeline([record_of(login(), offset=0)])

    with pytest.raises(BatchAbortedError):
        await harness.flush()


async def test_a_vector_that_cannot_be_stored_dead_letters_its_event() -> None:
    harness = Harness()
    good, bad = login(ago=20 * S), login(ago=19 * S)
    harness.store.poison = {bad.event_id}

    await harness.pipeline([record_of(good, offset=0), record_of(bad, offset=1)])
    positions = await harness.flush()

    assert harness.publisher.event_ids() == [good.event_id]
    [dead] = harness.dead_letter.records
    assert (dead.offset, type(dead.error).__name__) == (1, "VectorPersistenceError")
    assert "secret-value" not in str(dead.error)
    assert positions == {P0: 2}


# ------------------------------------------------------------------------------ offsets


async def test_offsets_are_committed_up_to_the_first_pending_event() -> None:
    harness = Harness()
    a1, a2 = login(ago=20 * S), login(ago=10 * S)
    b1 = login(ago=15 * S, host=OTHER_HOST)

    positions = await harness.pipeline(
        [
            record_of(a1, offset=40),
            record_of(a2, offset=41),
            record_of(b1, offset=7, partition=1),
        ]
    )

    assert positions == {P0: 41, P1: 7}
    assert await harness.pipeline([]) == {}  # unchanged positions are not repeated
    assert await harness.flush() == {P0: 42, P1: 8}


async def test_a_gap_in_offsets_discards_the_partition_state() -> None:
    metrics = FeatureGeneratorMetrics()
    harness = Harness(metrics=metrics)
    first, held, later = login(ago=20 * S), login(ago=19 * S), login(ago=10 * S)
    await harness.pipeline([record_of(first, offset=0)])
    await harness.flush()
    await harness.pipeline([record_of(held, offset=1)])  # pending, not yet due
    assert harness.pipeline.pending == 1

    # Offsets 2-4 went to another member, which also owns ``held`` now.
    positions = await harness.pipeline([record_of(later, offset=5)])
    await harness.flush()

    assert harness.pipeline.stats.partition_resets == 1
    assert metrics.partition_resets._value.get() == 1
    assert harness.pipeline.stats.warmups == 2
    assert positions == {P0: 5}
    assert held.event_id not in harness.publisher.event_ids()


async def test_a_redelivery_behind_the_position_is_not_a_gap() -> None:
    harness = Harness()
    first, second = login(ago=20 * S), login(ago=10 * S)
    await harness.pipeline([record_of(first, offset=0), record_of(second, offset=1)])
    await harness.flush()

    await harness.pipeline([record_of(first, offset=0)])

    assert harness.pipeline.stats.partition_resets == 0
    assert harness.pipeline.stats.duplicate_events == 1


async def test_idle_hosts_are_forgotten() -> None:
    harness = Harness(idle_host_seconds=60)
    await harness.pipeline([record_of(process(), offset=0)])
    await harness.flush()
    assert harness.pipeline.hosts == 1

    harness.clock.advance(60)
    await harness.pipeline([])

    assert harness.pipeline.hosts == 0


# ------------------------------------------------------------------------------ observability


async def test_metrics_count_every_outcome() -> None:
    metrics = FeatureGeneratorMetrics()
    harness = Harness(metrics=metrics)
    event = login()

    await harness.pipeline(
        [
            record_of(event, offset=0),
            record_of(event, offset=1),
            record_of(system(host=None), offset=2),
            record_of(b"junk", offset=3),
        ]
    )
    await harness.flush()

    assert metrics.records._value.get() == 4
    assert metrics.vectors.labels("stored")._value.get() == 1
    assert metrics.events.labels("duplicate")._value.get() == 1
    assert metrics.events.labels("unattributed")._value.get() == 1
    assert metrics.events.labels("invalid")._value.get() == 1
    assert metrics.history_loads.labels("warmup")._value.get() == 1
    assert metrics.pending_events._value.get() == 0
    assert metrics.hosts._value.get() == 1


async def test_stored_vectors_are_logged_with_their_event(json_logs: JsonLogCapture) -> None:
    harness = Harness(log_events=True)
    event = login()

    await harness.pipeline([record_of(event, offset=0)])
    await harness.flush()

    [stored] = json_logs.with_message("feature vector stored and published")
    assert stored["event_id"] == str(event.event_id)
    assert stored["trace_id"] == event.trace_id
    assert stored["host_id"] == HOST
