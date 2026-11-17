# Behavioral features

ADIS describes each host's recent behavior as a **feature vector**: a fixed set of
numbers computed from its canonical events. Anomaly models (Phase 2) learn from
these vectors and score them. The same definitions compute them online, in the
[feature generator](FEATURE_GENERATOR.md), and offline, for training, so the two can never
disagree.

The code is in `packages/features/`:

| Module | Contents |
|---|---|
| `spec.py` | `FeatureSpec`, `FeatureType` and `DefaultBehavior`: what a feature is |
| `catalog.py` | Feature set 1.0: the 14 specs, in vector order, and `FEATURE_SET_VERSION` |
| `observation.py` | `ObservationPoint` and the visibility rules that prevent future-data leakage |
| `functions.py` | One pure function per feature |
| `vector.py` | `FeatureVector`, the model of one host's features at one point in time |
| `extractor.py` | `extract_feature_vector` and `compute_feature`, which bind each spec to its function |
| `rolling.py` | `HostFeatureState`: the same values, computed incrementally for streams ([FEATURE_GENERATOR.md](FEATURE_GENERATOR.md#rolling-statistics)) |
| `record.py` | `EventFeatureVector`: one event's vector as stored in `feature_vectors` and sent on `adis.features`, with its deterministic id |

This package only defines and computes features. Step 2.3's
[Isolation Forest](ISOLATION_FOREST.md) consumes this contract without recomputing raw telemetry.

## Why `packages/` and not `apps/detector`

The online stream (`apps/feature_generator`, feeding the detector) and offline training
(`ml/training`) must compute features with one implementation. Two implementations drift, and a model then scores
values it was never trained on (training/serving skew). `ml` may import `packages/*` but
never `apps/*` ([ARCHITECTURE.md §10](ARCHITECTURE.md#10-repository-layout-and-dependency-rules)),
so the features are a shared package. This is an addition to the CLAUDE.md layout.

## Feature definitions

Every feature has a `FeatureSpec`:

| Field | Meaning |
|---|---|
| `name` | Stable name, `^[a-z][a-z0-9_]{0,63}$`. It carries the window (`_1m`, `_5m`). |
| `type` | `count`, `distinct_count`, `sum`, `rate` (float) or `cyclic` (a calendar position). Values are integers except for `rate`. |
| `description` | The exact meaning, including which events count and which are skipped. |
| `aggregation_window` | The look-back window ending at the observation time, or `None` for calendar features. |
| `default_behavior` | `zero_when_empty` or `always_defined` (see below). |
| `default_value` | The value for an empty window: `0` (`0.0` for rates), or `None` when always defined. |
| `unit` | Unit of the value, for display. |
| `source_categories` | The canonical event categories the feature reads. |
| `maximum` | Inclusive upper bound, if any. Every feature is `>= 0`. |

The spec validates itself. Windowed features need a positive window, source categories
and `zero_when_empty` with a zero default. Calendar features have no window, no sources,
no default, and a maximum.

### Default behavior

- **`zero_when_empty`**: no qualifying events in the window gives `0`. No activity is an
  observation, not missing data.
  - Qualifying events that lack the aggregated attribute are *skipped*, not counted as
    zero. Examples are a flow without `bytes_sent` for `bytes_sent_5m`, and a login
    attempt without `src_ip` for `unique_source_ips_5m`.
- **`always_defined`**: computed from the observation time alone, so there is never a
  missing value.

A `FeatureVector` never falls back to defaults: every feature is required, so a
half-filled vector is rejected instead of being silently padded with zeros.

### Feature set 1.0

Every feature is computed per host (`host_id`). Events are recognized by category and
`event_type`. A type matches its base type or a dotted subtype: `authentication.login.ssh`
is a login attempt, while `authentication.logout` and `authentication.logins_summary`
are not.

| # | Name | Type | Window | Default | Definition |
|---|---|---|---|---|---|
| 1 | `failed_logins_1m` | count | 1 min | 0 | Login attempts (`authentication.login`) with `success=false` |
| 2 | `failed_logins_5m` | count | 5 min | 0 | Same, over 5 minutes |
| 3 | `successful_logins_5m` | count | 5 min | 0 | Login attempts with `success=true` |
| 4 | `unique_source_ips_5m` | distinct_count | 5 min | 0 | Distinct `src_ip` of login attempts and connections; attempts without `src_ip` are skipped |
| 5 | `unique_destination_ports_5m` | distinct_count | 5 min | 0 | Distinct `(protocol, dst_port)` pairs of connections (tcp/53 and udp/53 are two); portless flows are skipped |
| 6 | `connection_count_1m` | count | 1 min | 0 | Connections: network events of type `network.flow` or `network.connection_opened` |
| 7 | `connection_count_5m` | count | 5 min | 0 | Same, over 5 minutes |
| 8 | `bytes_sent_5m` | sum | 5 min | 0 | Sum of `bytes_sent` of connections; missing counters skipped |
| 9 | `bytes_received_5m` | sum | 5 min | 0 | Sum of `bytes_received` of connections; missing counters skipped |
| 10 | `process_spawn_count_5m` | count | 5 min | 0 | Process events of type `process.started` |
| 11 | `unique_processes_5m` | distinct_count | 5 min | 0 | Distinct `process_name` (exact, case-sensitive) of process events of any type |
| 12 | `event_rate` | rate | 5 min | 0.0 | The host's events of every category per minute, averaged over 5 minutes |
| 13 | `hour_of_day` | cyclic | none | always defined | Hour of `as_of` in UTC, 0–23 |
| 14 | `day_of_week` | cyclic | none | always defined | Day of `as_of` in UTC, Monday = 0 … Sunday = 6 |

The recognized event types are the constants `LOGIN_EVENT_TYPE`,
`CONNECTION_EVENT_TYPES` and `PROCESS_SPAWN_EVENT_TYPE` in `functions.py`. Connection
closings are not connections, so a source that reports both the opening and the closing
of a connection is counted once.

**Model hints.** `cyclic` features should be encoded cyclically (for example sine and
cosine), because 23:00 is next to 00:00. `count` and `sum` features are heavy-tailed, so
a log transform usually helps. These choices belong to the models, not to the vector.

### Feature set 2.0

Added by the Phase 7 remediation ([plan](PHASE_7_REMEDIATION_PLAN.md) §1.2) because 1.0
cannot tell who is on the other side of a connection or how many accounts a burst of
failures targets. 2.0 is the fourteen features of 1.0, unchanged and in the same order,
followed by seven 5-minute context features (`FeatureVectorV2`, `FEATURE_CATALOG_V2`):

| Feature | Type | Definition (the host's events in the last 5 minutes) |
|---|---|---|
| `failed_logins_external_5m` | count | failed login attempts whose `src_ip` is external |
| `failed_login_usernames_5m` | distinct count | distinct `username` values among failed login attempts |
| `login_failure_ratio_5m` | ratio (0–1) | failed / all login attempts; 0 without attempts |
| `external_connection_count_5m` | count | connections whose `src_ip` or `dst_ip` is external |
| `external_inbound_ports_5m` | distinct count | distinct `(protocol, dst_port)` of connections whose `src_ip` is external |
| `external_bytes_sent_5m` | sum | `bytes_sent` of connections whose `dst_ip` is external |
| `unique_destination_ips_5m` | distinct count | distinct `dst_ip` of connections |

**External** means outside 10/8, 172.16/12, 192.168/16, 100.64/10, 127/8, 169.254/16,
::1, fe80::/10 and fc00::/7 (IPv4-mapped IPv6 addresses are judged as IPv4). This is
part of the contract, not a setting: documentation ranges count as external because
they stand for the internet in tests and simulations.

The feature generator produces one set, `FEATURE_GENERATOR_FEATURE_SET` (default `1.0`);
the active Isolation Forest and Autoencoder must be trained on the same set (their
preprocessing records it and the registry and detectors refuse a mismatch). The
statistical detector scores the twelve windowed features of 1.0 on vectors of either
set, and `behavior/v1` fingerprints read only 1.0's activity features, so one behavior
has one fingerprint under both sets.

### Feature set 4.0 (Phase 2 development, Step 2.10)

The 26 features of 3.0, then six one-minute counts of the **observed event's own
entities** (`ObservationPoint.subject`, filled by `ObservationPoint.for_event`):

| Feature | Counts, among the host's events of the last minute |
|---|---|
| `signature_count_1m` | connections with the observed connection's signature |
| `service_count_1m` | connections to the observed connection's `(protocol, dst_port)` |
| `source_rate_1m` | login attempts and connections from the observed event's `src_ip` |
| `source_ports_1m` | distinct `(protocol, dst_port)` of connections from that source |
| `source_hosts_1m` | distinct `dst_ip` of connections from that source |
| `destination_sources_1m` | distinct `src_ip` of connections to the observed connection's `dst_ip` |

**Window, formally.** For the observed event `e` at `t = min(timestamp, received_at)`: the
window is `(t − 60 s, t]` of event time, sliding with `e` (not the calendar minute); an
event `x` counts if it is the same `(network, host)`, its event time is in the window, it
was received by `e.received_at`, and each `event_id` once. An event without the entity (a
process event, a login without a source) counts 0, as does an observation of no event.

**Exactness.** The reference (`extract_feature_vector`), the incremental state
(`HostFeatureState`) and the backfill (`scripts/backfill_feature_vectors.py`) are the same
definition. The incremental state keeps exact per-source and per-destination multisets in
the one-minute window; an observation behind its windows (an event whose event time is
older than events already processed, such as a long flow reported after short ones) is
recomputed from the retained events, and one reaching before the retained history raises
`IncompleteHistoryError`, so the history is loaded from `security_events`. Tests compare
the three on random streams, the reviewer's out-of-order case and compaction.

**Overflow.** See [FEATURE_GENERATOR.md](FEATURE_GENERATOR.md#bounded-state-and-overflow-step-210):
a vector whose windows may miss an event an overflowing state dropped is stored with
`state_complete = false` and never feeds a model.

### Feature set 5.0: entity windows

University plan Step 2.20 ([PHASE2_UNIVERSITY_PLAN.md](PHASE2_UNIVERSITY_PLAN.md)),
`packages/features/windows.py`. Sets 1.0 to 4.0 describe a host when one of its events
arrives. A sensor network (NetFlow, capture) detected per internal address (entity scope,
OD-50) needs a vector per *entity* per *tick*, with windows long enough for attacks that
unfold over hours. Set 5.0 is a separate contract: `EntityWindowVector`
(`packages/features/window_record.py`), on `adis.features.windows`, stored in
`feature_vectors` with `window_trigger = 'tick'`. `EventFeatureVector` and sets 1.0–4.0
are unchanged.

**Records.** Each flow is oriented and seen by each of its internal endpoints as a
`FlowRecord`: outbound when the entity initiated it, inbound when a peer did. A
unidirectional reply record is kept as a *reply*: it carries the answer's bytes and
answers its request, but is no flow of its own (counts count requests; byte sums count
both). *External* means outside the network's `cidrs`, not outside RFC 1918.

**Failed and answered.** A request is answered in a window when its record reports bytes
back to its initiator (bidirectional) or a reply with the same key (protocol, addresses,
ports) lies in the same window (unidirectional). It is failed when the record is
bidirectional and reports no bytes back, or unidirectional with no reply in the window.
A bidirectional record without the counter is neither.

**Ticks.** Ticks are the multiples of `FEATURE_GENERATOR_ENTITY_TICK_SECONDS` since the
Unix epoch. At tick `b` an entity is observed at `as_of = b`, `known_at = b +
FEATURE_GENERATOR_ALLOWED_LATENESS_SECONDS`, and gets a vector when it has a known record
in `(b − 5 min, b]`. `anchor_event_id` is its latest such record. The id derives from
`(5.0, network, entity, as_of, trigger)`.

| Group | Features | Detects |
|---|---|---|
| Outbound, per 1m/5m/1h | `out_flows_w`, `out_peers_w`, `out_ports_w`, `out_bytes_w`, `out_failed_w` | volume, fan-out, failure |
| Scan shape | `out_max_ports_per_peer_5m/1h` (vertical), `out_max_peers_per_port_5m/1h` (horizontal, portless under −1), `out_small_flows_5m` (< 200 bytes), `out_failed_ratio_5m` | fast and slow scans, sweeps, worms |
| External | `out_external_flows_5m`, `out_external_peers_5m`, `out_external_bytes_5m/1h` (sent, either direction), `upload_ratio_1h` | exfiltration and staging |
| Inbound, per 1m/5m/1h | `in_flows_w`, `in_sources_w`, `in_ports_w`; and `in_external_sources_5m`, `in_failed_5m`, `in_bytes_5m` | inbound scans, guessing, floods |
| DNS and administration | `dns_flows_5m`, `dns_servers_1h`, `dns_bytes_out_1h`, `out_admin_peers_1h` (internal peers on TCP 22/445/3389/5985/5986) | DNS tunnels, rogue resolvers, lateral movement |
| Novelty (1h) | `new_peers_1h`, `new_external_peers_1h`, `new_services_1h`, `new_listening_ports_1h` (answered inbound), `rare_destination_flows_1h`, `rare_destination_peers_1h` | C2, implanted services |
| Beaconing (6h) | `beacon_score_6h`, `beacon_candidates_6h`, `beacon_pairs_6h` | low-rate beaconing |
| Calendar and flags | `hour_of_day`, `day_of_week`, `window_state_complete`, `profile_complete` | seasonality, completeness |

**Beaconing.** Per pair (peer, protocol, port) of outbound requests in six hours to an
external peer that is not popular (popularity ≥ 3 in a ready snapshot), with 6 to 512
requests: `regularity = 1 − min(1, MAD(gaps)/median(gaps))` (0 when the median gap is 0),
`size_stability = 1 − min(1, MAD(bytes)/max(median(bytes), 1))`, `coverage = min(1, (last −
first)/6 h)`, `score = regularity × (0.5 + 0.5 × size_stability) × coverage`. More than 256
pairs: none is scored (`beacon_pairs_6h` still counts them).

**Profiles** (`packages/features/profiles.py`, Step 2.20-d). The daily profile of an
entity holds the exact peers, services and answered listening ports of one UTC day
(records with an event time in the day, received before 00:30 the next day), each capped
(2,000 / 500 / 200, keeping the smallest values; a capped day is *saturated*). The
snapshot of day `X` is the union of days `X − 13` to `X`, with each destination's
popularity (entities that contacted it). A vector at `as_of` uses the snapshot of
`(as_of − 1 h).date() − 1 day`, *ready* when its `built_at` is at or before the vector's
`known_at` and it covers at least 7 processed days. Without a ready snapshot, or for an
entity saturated on a day or with more than 10,000 peers, every novelty feature is 0 and
`profile_complete` is 0; training must use novelty only where `profile_complete = 1`.
These rules are constants of the contract, not settings.

**Exactness.** The reference (`extract_entity_window`), the streaming state
(`EntityWindowState`, `packages/features/window_state.py`: sliding aggregates, beaconing
records held six hours and the others one hour) and the offline path
(`ml/evaluation/detection/windows_v5.py`) are one definition; tests compare them on
random streams with out-of-order receipts, duplicates, replies, compaction and overflow,
and the live generator against the offline reference. Measured cost of the streaming
state: 65 to 83 µs per record amortized (an entity of 600 to 20,000 flows an hour).

## Avoiding future-data leakage

A feature is always computed **as of an `ObservationPoint`** `(host_id, as_of, known_at)`:

- `as_of` is where every window ends (inclusive);
- `known_at` is the latest `received_at` that may contribute, and must be `>= as_of`.

An event contributes only when all the following hold. `window_events` is the only way
feature functions read events, so every feature obeys the same rules.

1. **Event time.** An event sits at `event_time = min(timestamp, received_at)`. A source
   cannot place an event after the moment ADIS received it, so a forged future timestamp
   does not move an event out of its windows.
2. **Nothing from the future.** `event_time <= as_of`.
3. **Nothing unknown.** `received_at <= known_at`. An event that happened in the window
   but arrived later was not known to an online detector at that point, so it must not
   be known to training either.
4. **The right host.** `host_id == at.host_id`. Events without a `host_id` never count.
5. **In the window.** `as_of - window < event_time`. The start is exclusive, so adjacent
   windows never share an event.
6. **Once.** Each `event_id` counts once, because Kafka delivery is at-least-once.

The functions never read the wall clock. Given the same events and observation point, they
return the same values, whether online or in a replay a year later.

### Scoring an event

`ObservationPoint.for_event(event)` observes the event's host at `as_of = event_time(event)`
and `known_at = event.received_at`. That is exactly what an online detector scoring the
event could know: the event itself, and every earlier event of the host already received.

The test `test_offline_replay_reproduces_online_vectors` proves the parity. It scores
each event as it arrives, from the events received so far, then recomputes every vector
from the complete stored history, later events included. Both give identical vectors.

### What the rules cannot prevent

These limits are tracked as open decisions in
[ARCHITECTURE.md §11](ARCHITECTURE.md#11-open-decisions-and-known-architectural-debt):

- **Late delivery to the stream (OD-24, decided).** Parity holds when the stream has every
  event with `received_at <= known_at` when it scores. Events can reach it slightly out
  of order: API replicas publish independently, and one batch can share a `received_at`.
  The feature generator therefore waits for a watermark (the allowed lateness) before
  scoring, and counts events that arrive later still
  ([FEATURE_GENERATOR.md](FEATURE_GENERATOR.md#time-window-correctness)). The functions
  define the correct value either way.
- **Missing telemetry reads as inactivity (OD-25).** A host without a process collector
  reports `process_spawn_count_5m = 0` exactly like an idle host. Today's agent collects
  no process events, so the process features are always zero.
- **Direction is flow-relative (OD-26).** `bytes_sent` counts bytes from the flow's
  source, which may be the host or its peer, and `unique_source_ips_5m` includes the
  host's own address for outbound flows. Host-relative features need an inventory of
  each host's addresses.
- **Calendar features are in UTC (OD-27).** Working hours differ per site; per-host time
  zones are not modelled.
- **Backdated events.** A source that claims an old timestamp places its events before the
  window. That is equivalent to not reporting them, which a compromised source can always
  do. The normalizer flags only future skew.

## Versioning

The catalog is a versioned contract, like the canonical event schema:
`FEATURE_SET_VERSION = "1.0"` (the default) and `FEATURE_SET_V2 = "2.0"`, and every
`FeatureVector` carries its `feature_set_version`. A model trained on one feature set must only receive vectors of
that set. Therefore:

- The windows are part of the contract (the names carry them), not settings. Two
  deployments must never produce different values under one name. This is why they are
  constants rather than environment variables.
- Changing a feature's meaning, window, type or default, or adding, removing or reordering
  a feature, requires a new version.
- `tests/unit/features/test_catalog.py` pins the 1.0 contract (name, type, window,
  default, sources, maximum and order). Any change fails the build until someone decides
  deliberately and bumps the version.
- Stored and streamed vectors carry the version as `feature_schema_version`
  (`EventFeatureVector`), and readers refuse versions they do not support
  ([FEATURE_GENERATOR.md](FEATURE_GENERATOR.md#schema-versioning)).

## Usage

```python
from datetime import timedelta

from packages.features import ObservationPoint, extract_feature_vector, failed_logins

# Score an event with the host's recent events (any superset is fine: other hosts,
# future and duplicate events are ignored).
at = ObservationPoint.for_event(event)
vector = extract_feature_vector(recent_events, at)
vector.failed_logins_5m  # typed attribute
vector.as_array()  # floats in catalog order, for numeric models

# Periodic observation of a host, e.g. for training data.
at = ObservationPoint(host_id="web-1", as_of=tick, known_at=tick)

# One feature on its own, with any window.
failed_logins(recent_events, at, timedelta(minutes=15))
```

`MAX_AGGREGATION_WINDOW` (5 minutes) is how much history per host a vector needs.
`extract_feature_vector` selects that window once and passes it to each function.

For a stream (or an ordered backfill over stored events), keep one `HostFeatureState`
per host. It returns the same vectors incrementally:

```python
from packages.features import EventFeatureVector, EventRecord, HostFeatureState

state = HostFeatureState("web-1", complete_since=history_start)
state.backfill((EventRecord.of(e) for e in stored_history), since=history_start)
for event in events_in_receipt_order:
    state.add(EventRecord.of(event))
    vector = state.vector(ObservationPoint.for_event(event))
    record = EventFeatureVector.from_vector(event.event_id, vector)  # id, windows, version
```

## Tests

`tests/unit/features` (399 tests) covers:

- spec validation and the pinned 1.0 contract;
- the exact semantics of each function, including window boundaries, subtypes,
  protocol-scoped ports, skipped missing counters and case-sensitive names;
- the vector's bounds, strictness (no booleans or floats for counts, no NaN) and JSON
  round trip;
- the leakage properties, on 25 random histories each: future and unknown events never
  change a vector, other hosts never change it, and online scoring equals offline
  replay;
- the rolling state's parity with the reference on reordered streams with compaction and
  backfill, its cost (each event enters each window once), and the `EventFeatureVector`
  contract.

Each leakage rule was also mutation-tested. Removing the host, `as_of` or `known_at`
check, the timestamp clamp or the deduplication, or making the window start inclusive,
fails the suite. So does breaking any of the rolling state's invariants (window
admission and removal, the `known_at` filter of backward scans, the completeness check,
late admission, clamped compaction, receipt ties).
