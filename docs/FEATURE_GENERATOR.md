# Streaming feature generation

`apps/feature_generator` turns the normalized event stream into behavioral feature
vectors, one per event:

```
adis.security.events ──► feature generator ──► adis.features       (detection's input)
                              │    ▲
                              │    └── security_events  (history, when a host is first seen)
                              └──────► feature_vectors  (one row per event and version)
```

Run it with `make feature-generator` (`python -m apps.feature_generator`), or in a
container with `make app-up`. It needs the Kafka topics (`make kafka-topics`) and a
migrated database (`make db-upgrade`).

The features themselves (definitions, windows, leakage rules) are in
[FEATURES.md](FEATURES.md). This document covers how they are computed on a stream.

## Per poll

For every poll, and once per poll timeout when nothing arrives:

1. **Accept** each record.
   - An invalid record is dead-lettered.
   - An event without a `host_id` gets no vector.
   - Other events join their host's rolling state and wait as *pending*.
2. **Release** the pending events that are due, according to the watermark (see
   [Time-window correctness](#time-window-correctness)).
3. **Score** each host's due events in `received_at` order with its rolling state.
   - A host seen for the first time since start-up (or since a rebalance, or after a long
     idle period) is **warmed** from `security_events`.
   - A host whose retained history is too short for an older event is **backfilled**
     from it.
4. **Store and publish** in one database transaction:
   - insert the vectors, skipping those already stored;
   - compare the stored ones with their recomputation;
   - publish the new ones to `adis.features`;
   - commit.

   A stored row therefore implies a published vector.
5. **Commit** Kafka offsets only up to each partition's first pending event.

## Rolling statistics

`packages.features.HostFeatureState` keeps one host's recent events. For each window
length (1 and 5 minutes) it maintains running aggregates of the events currently in the
window:

- counts (logins, connections, spawns, events);
- sums (bytes);
- value multiplicities for the distinct counts (source addresses, destination ports,
  process names).

Scoring the next event slides each window forward. It adds the events that enter and
removes those that leave, so each event is added and removed once per window. The cost
per vector does not grow with the number of events in the window.

- **Out-of-order events.** An event older than the last one scored is computed by
  scanning the retained events. The result is still exact, and the aggregates are
  untouched.
- **Parity with the reference.** Every vector is **identical** to what
  `extract_feature_vector` computes from the stored events for the same observation
  point. `tests/unit/features/test_rolling.py` checks this on random, reordered streams
  with compaction and backfill. It also verifies that scoring 2,000 events costs at most
  one window addition per event and window.
- **Memory.** Each host retains the longest window plus
  `FEATURE_GENERATOR_HISTORY_SLACK_SECONDS` of history, behind the newest scored event
  and every pending one. A host idle for `FEATURE_GENERATOR_IDLE_HOST_SECONDS` is dropped
  and rebuilt from the database when it returns.

### Why not Redis

Redis was allowed for short-lived rolling counters. It is not used, for three reasons:

- **Ownership.** Kafka keys `adis.security.events` by `host_id`, so each host's events
  are handled by exactly one consumer. There is no state to share between replicas.
- **Exactness.** The windows are exact: microsecond boundaries, a `received_at` cutoff,
  and deduplication by `event_id`. That needs per-event records. Time-bucketed Redis
  counters would approximate the boundaries, and vectors would then differ from the
  reference definitions and from offline recomputation.
- **Source of truth.** CLAUDE.md requires anything held in Redis to be reconstructible
  from PostgreSQL. The generator rebuilds a host's state directly from `security_events`,
  so a Redis copy would add a network round trip per batch and a second copy that can
  diverge, without removing the database path.

If features ever span hosts (and so span partitions), shared state in Redis sorted sets
becomes the natural option.

## Time-window correctness

A vector covers `(window_end − window, window_end]` and counts only events received by
its `known_at`. See the [leakage rules](FEATURES.md#avoiding-future-data-leakage).

Online, the only difficulty is completeness: when an event is scored, every event of its
host received before it must already be in the state. The input is not strictly in
`received_at` order:

- the normalizer interleaves three input topics;
- API replicas publish independently;
- a batch can share one receipt time.

So the generator holds each event until one of two things happens:

- **the watermark passes:** its partition has delivered an event received
  `FEATURE_GENERATOR_ALLOWED_LATENESS_SECONDS` (default 5 s) after it; or
- **the partition goes quiet:** nothing has arrived on it for that long **and the
  consumer has caught up with it** (its position has reached the partition's high
  watermark from the latest fetch, `KafkaBatchConsumer.is_caught_up`).

"No record arrived lately" is not "no unread record": during a backlog, busy partitions
can crowd a partition out of several polls while its events wait in Kafka. Releasing it
then would score events before the reordered events they depend on arrive, storing
permanently under-counted vectors (ADIS-P2-003). A partition with unread records is
therefore released only by stream progress; a partition whose state is unknown (not
fetched yet) counts as not caught up.

Any event reordered by less than the allowed lateness is then in the state before
the events received after it are scored, and their vectors equal the offline
recomputation.

An event that arrives later than that is still scored exactly itself. It is
**counted as late** (`adis_feature_generator_events_total{outcome="late"}`,
`feature_generator_late_event` log), because vectors already scored for its host missed
it. Those vectors are not rewritten: a stored vector never changes (see below). A
rising late count means the lateness is too small for the pipeline's reordering.

**Offsets.** `KafkaBatchConsumer` commits what the pipeline returns: each partition's
first pending event. A crash or a rebalance therefore redelivers every event not yet
scored. After a restart, the state is rebuilt from the database and the redelivered
events.

**Rebalances.** `adis.security.events` offsets are consecutive (idempotent producer, no
transactions, no compaction). If a partition's next record skips offsets, another
consumer processed the records in between. The partition's host states and pending
events are then discarded and rebuilt from the database
(`adis_feature_generator_partition_resets_total`). An offset behind the current position
is a redelivery, which deduplication absorbs.

## Deterministic generation

- **Ids.** Vector ids are name-based UUIDs of `(feature_schema_version, event_id)`
  (`feature_vector_id`, a fixed namespace pinned by a test).
- **Values.** They depend only on the stored events, never on processing time.
  Replaying the input (a restart, a new consumer group, a redelivery) recomputes the
  same ids and the same values.
- **Storage.** It is idempotent: `ON CONFLICT (event_id, feature_schema_version) DO
  NOTHING`. Already stored vectors are neither rewritten nor republished.
- **Conflicts.** A recomputed vector whose features differ from the stored one is a
  **conflict**. It is counted (`vectors_total{outcome="conflict"}`) and logged
  (`feature_generator_vector_conflict`), and the stored vector is kept. Conflicts mean
  non-determinism, such as a late event on the first computation or a code change
  without a version bump, and should stay at zero.
- **Verification.** Tests prove replay determinism in memory
  (`test_a_restart_recomputes_identical_vectors`) and against real Kafka and PostgreSQL
  (`test_replaying_the_input_recomputes_identical_vectors`).

## Schema versioning

| Layer | Versioned by |
|---|---|
| Feature definitions | `FEATURE_SET_VERSION = "1.0"`; the test `test_catalog.py` pins the contract |
| `feature_vectors` rows | `feature_schema_version` column; unique with `event_id`, so versions coexist |
| `adis.features` messages | `EventFeatureVector` payload with `feature_schema_version`; envelope `event_type = features.vector_computed`, `event_version` = major version |
| Readers | `EventFeatureVector.from_envelope` refuses unsupported versions (`SUPPORTED_FEATURE_SCHEMA_VERSIONS`) and validates `features` against its version's `FeatureVector` |

A new feature set version is computed alongside the old one: its rows and messages
carry the new version, and models only read the version they were trained on.
`HostFeatureState` implements the windowed functions of the current catalog. Its
parity tests fail if the catalog gains a function it does not implement.

### `adis.features` message

Each message is an `EventEnvelope` keyed by `host_id`:

- `event_id` is the vector id;
- `timestamp` is `window_end`;
- `trace_id` continues the scored event's trace.

The payload (features abbreviated):

```json
{
  "id": "7d905be6-53bc-50d4-9fa8-59aa0bb8a3a0",
  "event_id": "0f8b0a8e-5d0c-4d7b-9d0e-2b8f3f0c9a11",
  "host_id": "web-1",
  "window_start": "2026-09-26T11:54:50Z",
  "window_end": "2026-09-26T11:59:50Z",
  "known_at": "2026-09-26T11:59:52Z",
  "feature_schema_version": "1.0",
  "features": {"failed_logins_1m": 3, "failed_logins_5m": 9, "...": 0, "event_rate": 3.6, "hour_of_day": 11, "day_of_week": 5}
}
```

## Missing-value strategy

The stream never imputes. Each kind of "missing" has one defined outcome:

| Situation | Outcome |
|---|---|
| No qualifying events in a window | The feature's spec default, `0` (`zero_when_empty`). Absence of activity is an observation. |
| A qualifying event lacks the aggregated attribute (a flow without `bytes_sent`, a login without `src_ip`) | The event is skipped for that feature and still counts for the others. |
| Calendar features | Always defined, from `window_end`. |
| The event has no `host_id` | No vector (host features need a host); counted as `unattributed`. |
| The host's history is not in memory (new host, restart, rebalance, idle host, event older than the retained history) | Loaded from `security_events` before scoring. A vector is never computed from partial history; while the database is down, scoring waits. |
| An invalid record | Dead-lettered with a value-free reason; no vector. |
| A stored vector | Always holds every feature of its version: `EventFeatureVector` and `FeatureVector` refuse partial feature sets, so readers never meet missing keys. |

Not yet distinguished: a host without a telemetry source, whose features read 0 like an
idle host's (OD-25).

## Failures

- **Outages** (database, broker) are retried until they recover, at
  `FEATURE_GENERATOR_RETRY_*` pace. A stop request interrupts the wait. The batch is then
  abandoned, and its events, never committed, are redelivered.
- **Other failures to store a vector** split the batch: each vector is retried alone
  `FEATURE_GENERATOR_MAX_ATTEMPTS` times. A vector that still fails dead-letters its
  event record, with `VectorPersistenceError` naming only the error type and SQLSTATE,
  so the stream keeps flowing.
- **History rows that no longer parse** are skipped and logged
  (`feature_generator_history_row_skipped`).

## Operations

- **Health.** `/health`, `/ready` (Kafka consumer and producer, database) and `/metrics`
  on `FEATURE_GENERATOR_HEALTH_HOST:FEATURE_GENERATOR_HEALTH_PORT` (9103). Prometheus
  scrapes `feature-generator:9103` in the compose `app` profile.
- **Metrics:**
  - `adis_feature_generator_records_total`;
  - `…_vectors_total{outcome=stored|duplicate|conflict|dead_lettered}`;
  - `…_events_total{outcome=unattributed|duplicate|invalid|late}`;
  - `…_history_loads_total{kind=warmup|backfill}`;
  - `…_partition_resets_total`, `…_retries_total{kind}`;
  - `…_pending_events`, `…_hosts`;
  - `…_batch_duration_seconds`, `…_consumer_lag{partition}`.
- **Logs.**
  - One `feature_generator_batch_processed` line per batch that did work.
  - With `LOG_EVENT_LIFECYCLE=true`, one `feature_generator_vector_stored` line per
    vector, with `event_id`, `trace_id` and `host_id`.
  - Warnings for late events, conflicts, partition resets and dead letters.
- **Configuration.** The `FEATURE_GENERATOR_*` variables are described in
  [DEVELOPMENT.md](DEVELOPMENT.md#streaming-feature-generation-featuregeneratorsettings).
  The service loads `AppSettings`, `KafkaSettings`, `DatabaseSettings` and
  `FeatureGeneratorSettings`; it needs no Supabase API keys or Redis.

## Tests

| Suite | Covers |
|---|---|
| `tests/unit/features/test_rolling.py` | Parity with the reference on reordered streams, with compaction and backfill; each event enters each window once; admission, completeness, compaction |
| `tests/unit/features/test_record.py` | Deterministic ids (pinned), validation against the version, envelope round trip, refusal of unsupported versions |
| `tests/unit/feature_generator/test_pipeline.py` | Watermark and quiet partitions, no quiet release while a partition has unread records (backlog: reordered events still counted, vectors equal the reference), replay of a starved stream recomputing identical ids, values, windows and schema version, reordering within the lateness, late events, duplicates, missing host, invalid records, warm-up, backfill (including compacted events), restart determinism, conflicts, outages, isolation and dead-lettering, commit positions, offset gaps, idle hosts, metrics, logs; 15 random multi-host streams checked against the reference |
| `tests/unit/feature_generator/test_service.py` | Consumer, pipeline and producer together; offsets withheld during outages; health, readiness and metrics; wiring from settings |
| `tests/unit/kafka/test_batch_consumer.py` | Handler-chosen commit positions, idle calls, caught-up state per partition (position vs. fetched high watermark; unknown and unassigned partitions are not caught up) |
| `tests/integration/kafka/test_caught_up.py` | Real broker, one record per poll: a partition is caught up only after its last record |
| `tests/integration/database/test_feature_vectors.py` | Idempotent storage, exact jsonb round trip (big integers, floats), constraints, RLS, history query and pagination |
| `tests/integration/feature_generator/` | Real Kafka and PostgreSQL: every event's stored vector equals the reference (history warmed from the database), vectors published to `adis.features`, replay with a new group recomputes identical vectors |

The watermark, warm-up, backfill and its history bound, gap reset, commit positions and
late detection were also mutation-tested, as were the rolling state's invariants.
Breaking any of them fails the suite.
