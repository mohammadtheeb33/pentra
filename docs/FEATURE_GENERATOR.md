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

## Network scope (Step 2.9)

Rolling state, history reads and stored vectors are keyed by `(network_id, host_id)`, so
two networks reporting the same host name never share a baseline.

- An event's network is its agent's (`packages/workspaces/networks.py`, the rule of
  trigger `assign_event_network`), resolved once per batch. The stored event row is not
  read: the normalizer publishes before it commits. Bindings are immutable, so they are
  cached for the process lifetime; an unbound agent is re-checked after
  `DETECTION_NETWORK_CACHE_SECONDS`.
- An event of no network is detected in the lab scope, or dead-lettered as
  `NetworkIdentityMissingError` under `DETECTION_UNSCOPED_POLICY=reject` (the default in
  staging and production, where `lab` is refused). Counted as `unscoped`.
- Events an agent sent before it was bound stay in the lab scope.

## Entity scope (Step 2.19)

A NetFlow exporter or a capture sensor reports every flow of a network under one
`host_id`. In a network whose `scope_mode` is `entity` (`network_profiles`, OD-50), state
is keyed by each **internal address** in the network's `cidrs` instead
(`packages/features/entity.py`):

1. **Orientation.** A bidirectional record names its initiator as source. A unidirectional
   record (`metadata.direction_model`) whose source is the service side is a reply: a port
   below 1024 against one above, else the lower port; ICMP replies by type. A reply gets no
   vector and is counted (`reply`): its request already counts.
2. **Projection.** The flow joins the state of each internal endpoint, initiator first.
   The vector is the first one's, named `ip:<address>`; an internal responder's state sees
   the flow without a vector of its own (a responder without state keeps it until its state
   is built). A flow with no internal endpoint is counted (`out_of_scope`).
3. **History.** An entity's state is warmed from the network's events with its address as
   source or destination (`find_address_history`, two partial indexes), oriented and
   projected the same way.

Scopes are read from `network_profiles` and re-read after `DETECTION_NETWORK_CACHE_SECONDS`.
Non-flow events of an entity-scoped network stay per host. Feature set 4.0 is unchanged;
its `external_*` features still mean outside RFC 1918, not outside the network's ranges.

## Bounded state and overflow (Step 2.10)

Memory is bounded at three levels and never by evicting held events silently:

| Limit | Setting | Over it |
|---|---|---|
| Events per `(network, host)` state (`M`) | `FEATURE_GENERATOR_STATE_MAX_RECORDS` | the state **overflows** |
| Events of all states of one network | `FEATURE_GENERATOR_NETWORK_MAX_RECORDS` | idle states dropped first (rebuilt from history), then the largest frozen (they overflow) |
| Events of all states | `FEATURE_GENERATOR_GLOBAL_MAX_RECORDS` | the same |
| States | `FEATURE_GENERATOR_MAX_SCOPES` | idle states dropped first |

**Overflow.** A full state holds no new event's details (`Admission.DROPPED`) and keeps a
constant-size summary of what it dropped. A vector whose windows may include a dropped
event (conservatively) is stored **incomplete**: `feature_vectors.state_complete = false`,
with `feature_vectors.ingest` set to the scope's exact one-minute ingest counters
(`packages/features/ingest.py`: events, connections, connection bytes and failed logins
received in the 60 whole seconds before the event's receipt second), which every event
updates before its details are kept or dropped. Values of an incomplete vector are lower
bounds; fusion, training and calibration never use them for models. The period is
journaled in `feature_state_gaps` and closed when:

- **compacted**: compaction passed every dropped event (windows reaching that far then
  load history), or
- **rebuilt**: the state, with no pending event and at most `FEATURE_GENERATOR_REBUILD_FRACTION`
  of its limit, is dropped and rebuilt exactly from `security_events` (also when it is idle).

Metrics: `adis_feature_generator_dropped_events`, `_incomplete_vectors`,
`_overflowing_scopes` (detection capability reduced), `_held_records`, `_memory_pressure`.
Known limits: after a restart or rebalance the ingest counters start empty (an undercount
for at most a minute); a redelivered event whose details were dropped may count twice.

## Backfill (Step 2.10)

`scripts/backfill_feature_vectors.py --feature-set 4.0 --since … --until … [--network-id]`
recomputes the vectors of a period from `security_events`, per `(network, host)`, in receipt
order through the same exact state (no limit: every vector complete), inserts idempotently
(conflicts counted, stored rows kept) and publishes nothing.

## Entity window ticks (Step 2.20)

With `FEATURE_GENERATOR_ENTITY_CADENCE=tick` (or `both`), an entity-scoped network also
produces feature set 5.0 window vectors ([FEATURES.md](FEATURES.md#feature-set-50-entity-windows),
`apps/feature_generator/windows.py`):

- Every flow is held by each of its internal endpoints, reply records included. With
  `tick`, a flow of such a network gets no per-event vector; with `both` it still does.
- **A tick closes** per partition like a pending event received at `known_at = b + L`
  (`L` the allowed lateness): once the partition delivered a record received `L` after
  it, or once the partition is quiet and caught up. Each active entity of the partition
  then gets its vector. A record arriving after a tick that reads it closed counts in
  later ticks only (`late_records`).
- **State.** An entity's state is built at its first tick from `security_events` (six
  hours of history plus the records already delivered), extended when a window reaches
  further back, compacted after every tick, and dropped after
  `FEATURE_GENERATOR_IDLE_HOST_SECONDS` without records. Beyond
  `FEATURE_GENERATOR_ENTITY_MAX_RECORDS` records the windows are incomplete.
- **Bounded memory** (Step 2.22). Every state and the records buffered before an
  entity's first tick share one budget, `FEATURE_GENERATOR_WINDOW_MAX_RECORDS` (about
  530 bytes per record): beyond it a record is dropped like one beyond an entity's own
  limit, and the windows that may read it are incomplete. Compaction and dropped
  entities return their records. At most `FEATURE_GENERATOR_WINDOW_MAX_ENTITIES`
  entities are held; records of further new entities are refused (`refused_entities`)
  and rebuilt from their stored events once there is room.
- **Storage and publication.** The closed ticks' vectors are stored in `feature_vectors`
  (`window_trigger = 'tick'`) and published to `adis.features.windows` in one transaction
  per batch; a recomputed vector that differs is a conflict (logged, stored one kept). A
  batch that cannot be stored for a non-transient reason is logged and not retried
  (`window_failures`); the backfill recomputes it.
- **Offsets.** Commits stop at the first record an open tick still needs, so a restart
  never skips an unclosed tick. Trailing ticks of an entity with no new record after a
  restart are not produced live (declared limit; the offline path computes them).
- **Profiles** are read once per network and day (`ProfileStore.snapshot`); a missing
  snapshot is asked again after `FEATURE_GENERATOR_PROFILE_RETRY_SECONDS`. A snapshot
  built inside that interval is seen late: vectors meanwhile have `profile_complete = 0`
  where the offline path, reading `built_at`, gives 1 (a counted conflict on recompute).
- Not built yet: the early `burst` trigger (a vector before the tick closes for a flagrant
  entity).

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
