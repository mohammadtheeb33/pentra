# Immune memory (Phase 5)

Immune memory lets ADIS answer, for a new threat: *have we seen this behavior before,
what happened then, which response was used, did it actually work, and was it a false
positive?* It is long-term defensive memory, learned only from **verified** outcomes and
used only as **advisory context**:

```text
threat resolved or dismissed by an analyst (adis.threats)
  + its Phase 4 responses, finished and verified (adis.response_actions)
  → outcome evaluation        action-outcome-v1: what actually happened
  → threat fingerprint        behavior/v1: deterministic, versioned, privacy-safe
  → memory encounter          append-only evidence, one current encounter per threat
  → memory aggregate          adis.immune_memory, revisioned (Supabase: the truth)
  → Redis hot cache           write-through after commit, revision-guarded (cache only)

new final anomaly → threat → fingerprint → lookup (Redis, else Supabase)
  → memory context (known? false-positive history? best historical action?)
  → rule policy input + reason codes, DQN known_threat component
  → recommendation → Phase 4 eligibility interlock and safety gate (unchanged)
```

Memory **never** executes, approves or authorizes anything. It cannot bypass `DRY_RUN`,
lab mode, the lab allowlist, the eligibility interlock, human approval or authorization:
its only path into Phase 4 is the rule policy's recommendation, which Phase 4 treats like
any other. A historical best action is not an authorization token.

This document is the Phase 5 architecture note (preflight, step 5.0): the contract that
steps 5.1–5.5 implement. Sections are marked with the step that implements them.

## 1. Sources of truth (5.0)

| Store | Role in Phase 5 | Never |
|---|---|---|
| Supabase PostgreSQL | The authoritative memory: fingerprints, encounters (evidence), aggregates, the learner's bookkeeping, the audit trail | — |
| Redis | A bounded, expiring copy of aggregates for fast lookup (`IMMUNE_MEMORY_CACHE_ENABLED`) | The only copy of anything; consulted when deciding whether to *learn*; trusted over a newer database revision |
| Kafka | Not used by Phase 5. Learning polls the authoritative tables; lookups are in-process | — |

Losing Redis loses nothing: every cached value is a projection of one `immune_memory` row
and is rebuilt from it on the next miss.

### 1.1 Authoritative learning sources

Memory learns from three existing authorities and from nothing else:

1. **The analyst's classification**: `adis.threats.status`. `resolved` means a real
   threat that was dealt with; `false_positive` means the activity was benign. `open`,
   `investigating` and `contained` are not final classifications and are never learned.
2. **What Phase 4 actually did**: `adis.response_actions` (status, `dry_run`,
   `started_at`, `status_reason`, `rollback_requested_by`) whose lifecycle Phase 4
   guarantees: `successful` for a real (non-dry-run) high-impact action means the
   lab's observed state was verified; `rolled_back` is recorded only after a verified
   restore. Phase 3 recommendations (`policy_decisions`) are **never** treated as
   outcomes: a recommendation says what was advised, not what worked.
3. **The behavior that opened the threat**: the opening anomaly
   (`threat_anomalies.relation = 'opened'`), its stored feature vector and its scored
   security event. This is what the fingerprint is computed from (§2).

No other table, cache or message is a learning source. In particular, cluster
assignments (run-specific and retrospective, [CLUSTERING.md](CLUSTERING.md)) and
Phase 4's `successful` alone (it also covers dry-run simulations and ADIS's own records)
are not.

## 2. Threat fingerprints (5.1)

A fingerprint identifies **behavior**, not infrastructure: the same kind of activity
against another host, from another address, at another time, must produce the same
fingerprint.

### 2.1 Inputs of `behavior/v1`

Computed from the threat's opening anomaly, which exists both when the threat is opened
(lookup) and when it is resolved (learning):

| Input | Source | Normalization |
|---|---|---|
| `event_type` | the scored security event | canonical dotted lower-case type (controlled vocabulary) |
| `protocol` | the scored event, if it has one | lower-cased, must be a canonical protocol; `null` when absent |
| `destination_port` | the scored event's `dst_port` | `"varied"` when the window touched 10 or more distinct destination ports (a scan: the scored event's port is incidental); `"ephemeral"` for ports 49152–65535; otherwise the port number as a string; `null` when absent |
| `auth_method`, `auth_success` | the scored event, for authentication events | canonical enum / boolean; `null` for other categories |
| `activity` | the feature vector (feature set 1.0) | each of `failed_logins_5m`, `successful_logins_5m`, `unique_source_ips_5m`, `unique_destination_ports_5m`, `connection_count_5m`, `process_spawn_count_5m`, `unique_processes_5m`, `event_rate` reduced to a level: `0` (none), `1` (more than 0, under 10), `2` (10 or more) |

**Excluded on purpose**: host ids, IP addresses, source ports, usernames, process names
and paths, metadata, payloads, timestamps, calendar features, trace ids, event and
anomaly ids, byte counts (volatile magnitudes), source types (sensors are not behavior),
detector scores and reason codes (they depend on model versions and warm-up, not on the
activity), cluster ids, and `threat_type` (the immune engine types every threat by
configuration, `IMMUNE_THREAT_TYPE`, and analysts may relabel it later: it carries no
behavior and would split or merge memory for reasons unrelated to behavior). Every
included value is a controlled vocabulary, a port class or a level, so a fingerprint's
input contains no secret or personal data by construction (tested).

### 2.2 Canonical form, hashing and versioning

- The normalized input is a JSON object with sorted keys, compact separators, ASCII
  escaping and **no floating-point values** (levels and ports are integers or strings),
  so its serialization is byte-identical on every runtime.
- `fingerprint = SHA-256("adis-threat-fingerprint\0behavior\0v1\0" + canonical JSON)`,
  64 lowercase hex characters. SHA-256 is an identity function here, not a password
  hash; language runtime hashes are never used.
- Every fingerprint is stored as `(fingerprint_type, fingerprint_version, fingerprint)`.
  The type and version are part of every key (database, cache, lookup), so fingerprints
  of different versions never match, even if their digests were equal.
- **Changing any normalization rule creates a new version.** `behavior/v1` is pinned by
  golden vectors (fixed inputs → fixed digests); a change that alters an existing
  digest fails the build. An unsupported version is refused, never reinterpreted.
  There is no bridging between versions: introducing `v2` means fingerprinting stored
  threats again under `v2` (their opening anomalies are stored) and relearning; `v1`
  memory stays as it is and is not consulted by `v2` lookups.
- Malformed evidence (an unknown protocol, a port outside 0–65535, a missing or negative
  feature, another feature set) is refused with an error, never defaulted.
- **Collisions** are not impossible, only negligible at 256 bits. Memory never assumes a
  fingerprint means one incident: every aggregate is backed by one encounter per
  contributing threat (§3.3), so an investigator sees each threat a fingerprint stands
  for.

### 2.3 Table `adis.threat_fingerprints`

One row per threat and fingerprint scheme, written when the immune engine opens (or first
looks up) a threat, or by the learner for threats opened before Phase 5:

| Column | Meaning |
|---|---|
| `id` | UUID, `uuid5(threat_id/type/version)` |
| `threat_id` | FK → `threats.id` (`CASCADE`: a fingerprint is derived data) |
| `fingerprint_type`, `fingerprint_version`, `fingerprint` | the identity (CHECK: `behavior`, ≥ 1, 64 hex) |
| `source_anomaly_result_id` | FK → the opening anomaly the behavior was taken from (`RESTRICT`) |
| `normalized_input` | the normalized input (§2.1): safe by construction, bounded, for investigators |
| `created_at` | |

`UNIQUE (threat_id, fingerprint_type, fingerprint_version)` makes creation idempotent
(concurrent creators insert once); an index on `(fingerprint_type, fingerprint_version,
fingerprint)` answers "which threats share this behavior". Rows are append-only (a
trigger refuses updates).

### 2.4 Code and tests

- `packages/immune_memory/fingerprint.py`: `BehaviorEvidence` (validated evidence),
  `fingerprint_behavior` (normalize, canonicalize, hash), `Fingerprint.of` and
  `require_supported` (version checks), `evidence_from_event` (from a canonical event and
  its feature vector). No I/O.
- `ImmuneMemoryRepository.ensure_fingerprint(threat_id)` reads the opening anomaly's
  stored event and vector, computes the fingerprint and stores it once;
  `threats_with(fingerprint)` lists the threats a fingerprint stands for.
- `tests/unit/immune_memory/test_fingerprint.py`: golden vectors and the documented
  formula, repetition, feature order, protocol and method case, irrelevant fields
  (timestamps, trace and event ids, addresses, users, hosts, metadata, calendar and byte
  features), material differences, level and port-class boundaries, version separation,
  unsupported types and versions, malformed evidence (never echoed), canonical JSON, and
  the absence of sensitive values.
- `tests/integration/immune_memory/test_fingerprints.py` (PostgreSQL): computed once from
  the opening anomaly (also through the real immune processor), shared and traceable
  across hosts, 8 concurrent creators → 1 row, no opening anomaly → none, malformed
  stored evidence refused with nothing stored, unsupported versions, scans, nothing raw
  persisted, and the database's refusals (duplicate scheme, CHECKs, foreign keys,
  updates) and indexes.

## 3. Persistent memory (5.2)

### 3.1 Table `adis.immune_memory`

One aggregate per fingerprint, created with its first learned encounter (a lookup, or an
open threat, never creates one):

| Column | Meaning |
|---|---|
| `id` | UUID, `uuid5(type/version/fingerprint)` |
| `fingerprint_type`, `fingerprint_version`, `fingerprint` | UNIQUE together |
| `first_seen`, `last_seen` | earliest and latest activity of every threat ever learned for it (monotonic) |
| `encounter_count` | threats whose current encounter is a verified threat or a false positive (= `verified_threat_count + false_positive_count`, CHECK) |
| `verified_threat_count`, `false_positive_count` | by classification |
| `<action>_samples`, `<action>_successes` | per containment action (`rate_limit`, `deploy_honeypot`, `block`, `isolate`): verified-threat encounters whose decisive response was an effectiveness sample, and how many succeeded (CHECK `0 <= successes <= samples`) |
| `response_sample_count` | the sum of the samples (CHECK), at most `verified_threat_count` |
| `severity_rank_sum` | sum of verified encounters' severity ranks on `severity-rank-v1` (info 0, low 1, medium 2, high 3, critical 4); the mean rank is derived, never an average of strings |
| `best_action` | `best-action-v1` (§3.4), or `NULL` |
| `revision` | starts at 1, +1 on every appended encounter; orders cache values (§5) |
| `metadata` | the fingerprint's normalized input (for investigators) |
| `created_at`, `updated_at` | |

There is deliberately **no probability or confidence column**. Rates are derived from
integer counts when read (no stored floats to drift), and how much to trust the evidence
is reported as counts and an `evidence_strength` category computed at lookup (§6).

### 3.2 Table `adis.immune_memory_encounters` (evidence)

Append-only (updates refused by trigger). One row per thing the learner concluded about
one threat:

| Column | Meaning |
|---|---|
| `id` | `uuid5(memory_id/threat_id/sequence)` |
| `memory_id`, `threat_id` | FK, `RESTRICT` (evidence keeps its provenance) |
| `sequence` | 1, 2, … per `(memory_id, threat_id)`; UNIQUE together |
| `classification` | `verified_threat`, `false_positive`, or `retracted` (the threat was reopened: it no longer counts) |
| `threat_status`, `threat_type`, `severity`, `threat_first_seen`, `threat_last_seen` | the threat as learned |
| `classified_at` | the threat's `updated_at` when learned (status changes are not journaled, OD-29) |
| `response_id`, `action`, `action_outcome`, `action_success` | the decisive response and its evaluation (§4.2) |
| `evidence`, `evidence_sha256` | bounded summary of every response considered, rule versions; its hash |
| `outcome_rule` | `action-outcome-v1` |
| `created_at` | when it was learned |

The **current** encounter of a threat is its highest `sequence`. Aggregates count only
current encounters that are not `retracted`. Earlier encounters are never rewritten:
they are the history of what memory believed and why.

### 3.3 Encounter identity and duplicate safety

- The logical identity of an encounter is *(memory, threat, evidence)*. The learner
  compares the evidence hash of the threat's current state with its current encounter:
  **equal → nothing is appended** (a replayed or repeated resolution counts once);
  different (reclassified, a response rolled back later, reopened) → a new encounter
  with the next `sequence` supersedes it.
- `UNIQUE (memory_id, threat_id, sequence)` makes two writers that both computed the
  same next sequence fail rather than double-count; the memory row lock (§4.5) makes
  it unreachable in practice.
- Two different threats with the same fingerprint are two encounters.

### 3.4 Best action: `best-action-v1`

Derived from verified-threat encounters' effectiveness samples only (never from
recommendations, never from false positives):

1. A candidate is a containment action with **at least 3 samples** and a **majority of
   successes** (`2 × successes > samples`).
2. Candidates rank by higher success ratio (compared exactly, as integer
   cross-products), then more samples, then the **less disruptive** action
   (`packages.response.DECISIONS` order).
3. No candidate → `best_action` is `NULL` ("unknown").

The minimum evidence and the majority are part of the versioned rule, not settings: the
value is stored, so two deployments must never derive different best actions from the
same evidence (the same reasoning as feature windows, [FEATURES.md](FEATURES.md)). A
different rule is a new rule version, applied by the rebuild (§4.7).

### 3.5 Table `adis.immune_memory_learning` (bookkeeping)

One mutable row per learned threat and scheme: the memory, the current encounter, its
classification and evidence hash, and the watermarks the learner last saw (the threat's
`updated_at`, the latest `updated_at` of its responses). It lets the learner find what
changed without re-evaluating every resolved threat, and is rebuildable from the
encounters. It is not evidence.

### 3.6 Code and tests

- `packages/immune_memory/memory.py`: `Contribution`, `Aggregate` (integer counters whose
  invariants are validated; `replace(old, new)` for supersession; `of(...)` to
  recompute), `best_action` (`best-action-v1`), `sample_success` (the database's
  `action_success` rule), `MemorySnapshot` (refuses a stored best action that disagrees
  with its counts). No I/O.
- `ImmuneMemoryRepository.append_encounter(fingerprint, encounter)` creates or locks the
  memory and appends; `memory`, `current_encounter`, `encounters(current_only=)`,
  `threat_encounters` and `recompute` read it back.
- `tests/unit/immune_memory/test_memory.py`: impossible aggregates and contributions
  refused, removal of what was never counted refused, supersession and retraction,
  300 random learning histories where step-by-step updates equal recomputation, and
  every best-action case (insufficient evidence, majority, ratio, samples, disruption,
  exact fractions).
- `tests/integration/immune_memory/test_memory_store.py` (PostgreSQL): creation with the
  first encounter, the same evidence ten times → one encounter, a second threat, false
  positives never sampled (also refused by the database), best action appearing at the
  third verified success, reclassification and retraction without rewriting history,
  12 concurrent threats → exact counts and revisions 1–12, 6 concurrent replays → one
  encounter, a rolled-back transaction → nothing, provenance and recompute parity, and
  each impossible row or update refused by its named constraint or guard.

## 4. Learning (5.4)

The learner runs inside the immune engine (`IMMUNE_MEMORY_LEARN_INTERVAL_SECONDS`) and as
`python -m apps.immune_engine memory learn`. Several learners may run at once.

### 4.1 Eligibility

A threat is learned when **all** hold:

1. its status is `resolved` or `false_positive`;
2. it has a `behavior/v1` fingerprint (an opening anomaly whose feature set is 1.0);
3. **none** of its responses is unfinished (`recommended`, `pending_approval`,
   `approved`, `executing`, `rollback_pending`, `rolling_back`): pending approvals and
   in-progress actions are never learned, the threat waits;
4. it has not changed for `IMMUNE_MEMORY_SETTLE_SECONDS` (a mistaken click is corrected
   before anything is learned);
5. its evidence differs from its current encounter, or it has none.

A threat with a current (non-retracted) encounter whose status is no longer `resolved`
or `false_positive` (reopened) gets a `retracted` encounter once settled: unresolved
threats never remain learned truth. `open`, `investigating` and `contained` threats are
never learned.

### 4.2 Response effectiveness: `action-outcome-v1`

Only containment responses (`rate_limit`, `deploy_honeypot`, `block`, `isolate`) are
evaluated; `monitor` and `alert` record ADIS's own work and say nothing about whether a
threat was stopped. The **decisive response** is the threat's last containment response
that was executed for real (`dry_run = false`, `started_at` set); with none, the last
containment response is recorded for history only. Its outcome:

| Response | `action_outcome` | Sample | `action_success` |
|---|---|---|---|
| `successful`, real | `verified_success` (Phase 4 records success only after the lab's observed state was verified) | yes | true |
| `failed` with `execution_failed` or `attempts_exhausted` | `execution_failed` | yes | false |
| `rolled_back` after `verification_failed` or `partial_effect` | `compensated` (verification failed, undone automatically) | yes | false |
| `rolled_back` after an operator's request | `rolled_back` | yes | false |
| `rollback_failed` | `rollback_failed` | yes | false |
| any status, `dry_run = true` | `simulated` | no | — |
| `cancelled`, or `failed` by a gate (`not_eligible`, `action_disabled`, `threat_closed`, `safety_gate_denied`, `approval_*`, …) or before starting | `not_executed` | no | — |
| `failed` with `integrity_failure`, even after it started (a broken ADIS record or contract: the action's effect is unknown) | `not_executed` | no | — |

Executed is not effective: success needs a verified, standing effect on the decisive
response of a threat the analyst resolved as real.

**Rollback semantics (conservative, deterministic):** every rollback counts as
**unsuccessful**, whoever asked for it. A compensating rollback means the effect could
not be verified; an operator undoing a verified action means it was not kept as the
response to this incident. This deliberately undercounts success where operators roll
back routinely after an incident; it never overstates it. The outcome name keeps the two
kinds apart, and the full rollback history stays on the response and in the encounter's
evidence, so a later rule version can re-derive from it (§4.7).

### 4.3 False positives

A `false_positive` threat appends a `false_positive` encounter. Its decisive response is
recorded (an executed block against benign activity is worth knowing) but is **never an
effectiveness sample**: a block that "worked" on a false positive proves nothing about
the threat. False positives are counted separately (`false_positive_count`) and stay
visible to every consumer (§6, §7); a fingerprint with a false-positive-dominated history
is never recognized as a known threat.

### 4.4 Transactions and ordering

One transaction per threat: fingerprint (if missing) → lock the memory row (created if
missing) → read the current encounter → append the encounter → update the aggregate
(revision + 1, best action) → upsert the bookkeeping row → audit entries. Before the
commit, a Redis *fence* marks the new revision (§5.3); **after** the commit, the new
aggregate is written to Redis. The database is durable before the cache changes, and a
cache failure never rolls back learning.

### 4.5 Concurrency

- The memory row is created with `INSERT … ON CONFLICT DO NOTHING` and then locked with
  `SELECT … FOR UPDATE`: every learner of the same fingerprint serializes on it, so
  aggregates are read-modify-written without lost updates, and the encounter sequence
  is computed under the lock.
- CHECK constraints make impossible states unrepresentable: negative counters,
  `successes > samples`, sums that disagree, `first_seen > last_seen`.
- Concurrent learners of one threat: the second finds the first's encounter with the same
  evidence hash and appends nothing.

### 4.6 Idempotency

Learning the same threat twice, ten times, or by two learners at once appends one
encounter. Lookups and replays of anomalies never append anything.

### 4.7 Recomputation

`python -m apps.immune_engine memory rebuild` recomputes every aggregate from the current
encounters with the same pure functions the learner uses and reports differences. It
changes nothing unless `--apply` is given (then it writes the recomputed aggregate,
bumps the revision and audits `memory.rebuilt`). Tests assert that the incrementally
maintained aggregates equal the recomputed ones, including after concurrent learning.

A correction of learned memory is an operator's decision (ADIS-P45-008): `--apply` needs
`--actor` (an operator in `RESPONSE_OPERATORS` holding `memory:correct`, which only admins
have) and `--reason` (10 to 1,000 characters); both are recorded in the `memory.rebuilt`
entry. A row whose stored aggregate is internally inconsistent (for example a best action
its counts do not support) is reported as `{"invalid": true}` and repaired by `--apply`
from its evidence; it no longer stops the rebuild (ADIS-P45-006). Until it is repaired,
lookups report it as `invalid` (never used) and learning that fingerprint fails, counted.

### 4.8 Runtime, code and tests

- **Candidates** (`ImmuneMemoryRepository.learning_candidates`, one SQL query, oldest
  change first, `IMMUNE_MEMORY_LEARN_BATCH_SIZE` per cycle): settled threats that are
  classified, have an opening anomaly and no unfinished response, and were never learned
  or changed since (their `updated_at`, or their responses' latest `updated_at`, differs
  from the bookkeeping watermarks); and settled, learned, non-retracted threats that are
  no longer classified. A threat that is re-evaluated without new evidence appends
  nothing and only moves its watermarks, so it is not re-selected. Threats opened before
  Phase 5 get their fingerprint on first learning. A threat that cannot be learned now
  (no behavior evidence, an error) stays a candidate, so the learner walks the
  candidates **round-robin**: each cycle continues after the last one's position
  (`updated_at`, id) and starts over at the end, so such threats are revisited once per
  round and never starve newer ones (ADIS-P45-002).
- **The worker** runs a cycle every `IMMUNE_MEMORY_LEARN_INTERVAL_SECONDS` beside the
  consumer. A failed cycle is logged and counted and retried with backoff (at most 10
  minutes); it never stops the consumer. Within a cycle, a transient database error ends
  the cycle, and any other error on one threat is counted and the others are learned.
- **Commands**: `memory learn` (one cycle), `memory rebuild [--apply --actor ID --reason
  TEXT]`, `memory show (--fingerprint HEX | --threat UUID)`; JSON on stdout, logs on
  stderr.
- Code: `packages/immune_memory/learning.py` (`blocker`, `outcome_of`,
  `decisive_response`, `conclude`; no I/O), `apps/immune_engine/learning.py`
  (`MemoryLearner.run_once`, `learn`, `rebuild`), migration `e6c1a4b8d392`
  (`immune_memory_learning`, the `immune_memory` audit resource).
- Tests: `tests/unit/immune_memory/test_learning.py` (the whole outcome table, executed is
  not effective, the decisive response, every eligibility rule, order-independent and
  watermark-independent evidence hashes, false positives and retractions);
  `tests/integration/immune_memory/test_learning.py` (real immune processor and response
  engine against the simulated lab: open, investigating and contained threats never
  learned; a pending approval holds learning back; a verified success; a false positive
  never sampled; failed verification never a success; a rollback after learning
  supersedes the success and keeps the history; dry runs and rejections recorded, never
  sampled; one resolution learned ten times → one encounter; four concurrent learners on
  eight threats → exact counts; best action from evidence and its tie rule; reopening
  retracts and reclassification relearns; the settle window; rebuild parity);
  `tests/integration/immune_memory/test_cli.py` (the commands, drift reported then
  repaired and audited); `tests/integration/immune_engine/test_worker.py` (the worker
  learns in the background and leaves unclassified threats alone).

## 5. Redis hot memory (5.3)

### 5.1 Keys and values

- Key: `<REDIS_KEY_PREFIX>:immune-memory:<type>:v<version>:<fingerprint>` through the
  shared `packages.redis.RedisClient` (validated key parts). The digest reveals nothing
  about the behavior beyond its identity.
- Value: `{"format": "adis.immune-memory.v1", "version": <revision>, …}`: the aggregate's
  counts, best action, first/last seen, revision. Never encounter histories. A missing
  memory is cached as a *negative* value with `version` 0, so unknown behavior (the
  common case) is cheap too.
- A value whose format, schema or types do not match is a **decode failure**: it is
  discarded (deleted), counted, and the lookup reads Supabase. A corrupt cache never
  fails a decision.

### 5.2 TTL

`IMMUNE_MEMORY_CACHE_TTL_SECONDS` (default 300) applies to every value, set in one place.
A short TTL means fresher values and more database reads; a long one means fewer reads
and, should an explicit refresh be lost, a longer stale window. Explicit refresh (§5.3)
keeps staleness short in normal operation, so the TTL only bounds the failure case.

### 5.3 Invalidation and stale-write protection

Every write goes through one atomic Lua script on the shared client
(`RedisClient.set_json_versioned`), which refuses to replace a value of an equal or newer
revision:

1. Before committing revision *N + 1*, the learner writes a **fence** `{version: N + 1,
   fence: true}`: a reader still holding revision *N* (or the negative value) can no
   longer cache it.
2. After the commit, the learner writes the new value (revision *N + 1*), which replaces
   the fence.
3. A reader that missed fills the cache only with a revision newer than what is cached
   (fences included), so the classic race — *reader misses, reads revision N, the
   learner commits N + 1 and refreshes, the reader writes N* — ends with N + 1 cached.

Failure analysis: if the fence cannot be written (Redis down), learning still commits;
if the post-commit write fails, the memory is queued and refreshed on the learner's next
cycle; if the process dies between commit and refresh, the fence (or the TTL) stops the
old value from being served for longer than the TTL. A transaction that rolls back after
its fence leaves only the fence, which makes lookups read Supabase until it expires.

### 5.4 Failure and load

- **Redis unavailable:** the lookup reads Supabase (counted as a fallback); correctness
  is unchanged, only latency degrades. Learning never depends on Redis. After a Redis
  failure the store bypasses the cache for `IMMUNE_MEMORY_CACHE_RETRY_SECONDS` (30):
  lookups read Supabase at once, fences are skipped and refreshes queued, instead of each
  call waiting for Redis's timeouts (ADIS-P45-004: a Redis that accepts connections and
  never answers cost 6.3 s per lookup; now the first lookup pays it and the next ones
  take milliseconds until the interval passes). The first lookup after the interval
  tries Redis again and, on a miss, refills it; queued refreshes are retried by the next
  learning cycle after the interval.
- **Stampede:** concurrent misses for one fingerprint within a process share one
  database read (single flight). Across processes the volume (one lookup per new
  decision on a threat) does not justify a distributed lock.

### 5.5 Code and tests

- `RedisClient.set_json_versioned` (shared client, `packages/redis`): the atomic Lua
  compare-and-set every cache write uses; values never go back a version, a fence
  blocks older values and yields to its own revision, garbage counts as absent.
- `packages/immune_memory/cache.py`: `CachedMemory` (the strict document: value,
  negative value or fence), `MemoryCache` (`get`, `put`, `fence`, `discard`; keys
  through `cache_parts`).
- `apps/immune_engine/memory.py`: `MemoryStore.read` (cache-aside, corrupt values
  discarded, Redis outage → Supabase, single flight), `MemoryStore.write` (one
  transaction; fence before, refresh after the commit; failed refreshes queued for
  `retry_refreshes`), `MemoryStore.invalidate` (explicit), `cache_from_settings`.
- Metrics: `adis_immune_memory_lookups_total{source,result}`,
  `adis_immune_memory_lookup_seconds{source}`, `adis_immune_memory_cache_total{event}`,
  `adis_immune_memory_redis_fallbacks_total`, `adis_immune_memory_database_reads_total`.
- `tests/integration/redis/test_redis.py`: versions never go back, fences, garbage
  replaced, expiry, 40 concurrent writes keep the newest.
- `tests/unit/immune_memory/test_cache.py`: the document's format, negative values,
  fences, revision consistency and tampered snapshots.
- `tests/integration/immune_memory/test_cache.py` (real Redis and PostgreSQL): miss →
  Supabase → fill, negative and positive hits, TTL expiry, explicit invalidation (a
  change made behind the store's back stays invisible until then), authoritative updates
  refresh Redis at once, a Redis outage (reads from Supabase, learning commits, the
  refresh is retried after recovery), four kinds of corrupt values and a tampered
  snapshot (discarded, Supabase read, refilled), the stale-resurrection race and fences,
  20 concurrent misses → one database read, an unreachable database fails every waiter
  instead of answering "no memory", and a wiped cache loses nothing.

## 6. Lookup contract (5.5)

`MemoryLookup.lookup(fingerprint, as_of=...)` (`apps/immune_engine/memory.py`) reads the
memory through the store (Redis, else Supabase) and returns the typed `MemoryContext` of
`recognize()` (`packages/immune_memory/recognition.py`, no I/O):

| Field | Meaning |
|---|---|
| `status` | `found`, `not_found` (a lookup ran); `no_fingerprint` (the threat's opening behavior cannot be fingerprinted), `invalid` (the stored memory failed validation and is not used), `disabled` (`IMMUNE_MEMORY_ENABLED=false`) |
| `fingerprint_type`, `fingerprint_version`, `fingerprint`, `memory_revision`, `source` | which memory, which revision, read from `cache` or `database` |
| `known_threat`, `recognition` | the recognition verdict and its reason (below); `recognition` is `null` when no lookup ran |
| `encounter_count`, `verified_threat_count`, `false_positive_count`, `false_positive_ratio`, `false_positive_history` | the evidence, false positives explicit |
| `historical_best_action`, `historical_success_ratio`, `historical_best_action_samples` | `best-action-v1` and its observed ratio and sample size; advisory history |
| `action_history`, `response_sample_count` | samples and successes of every sampled action, and their total |
| `evidence_strength` | `none` (no verified encounter), `insufficient`, `sufficient` (≥ `IMMUNE_MEMORY_KNOWN_MIN_VERIFIED`) |
| `mean_severity_rank`, `severity_scale` | verified encounters' mean rank on `severity-rank-v1` |
| `first_seen`, `last_seen` | |
| `own_encounter_excluded` | the deciding threat's own learned encounter was left out of every count (below) |
| `rules`, `thresholds` | `recognition-v1`, `best-action-v1`, `action-outcome-v1` and the thresholds applied |

Every ratio comes with its counts. There is no probability or "memory confidence" field:
no calibrated quantity exists to put there, so `evidence_strength` reports only which
side of the configured evidence threshold the counts are on.

**Known-threat semantics (`recognition-v1`):** `known_threat` is true exactly when a
memory of the **same fingerprint type and version** exists and

1. it has at least `IMMUNE_MEMORY_KNOWN_MIN_VERIFIED` (default 2) verified-threat
   encounters;
2. its false-positive share is below `IMMUNE_MEMORY_MAX_FALSE_POSITIVE_RATIO` (default
   0.5); at or above it (with at least one false positive), `false_positive_history` is
   true. The comparison is exact: the configured decimal is read as a fraction
   (`0.1` is exactly 1/10, not the slightly larger binary float);
3. its `last_seen` is at most `IMMUNE_MEMORY_RECOGNITION_MAX_AGE_DAYS` before the
   anomaly's observation time (age is measured from the anomaly, so a replay decides as
   the original did).

Otherwise `recognition` names the first reason in this order: `no_memory` (no row, or
every encounter retracted), `false_positive_history`, `insufficient_evidence`,
`stale_memory`. A single encounter, a false-positive-only history, old memory, or a
fingerprint of another version never makes a threat known.

**Versions.** A lookup reads exactly `(type, version, digest)`; nothing matches across
fingerprint versions, and `recognize()` refuses a memory of another fingerprint. A future
`behavior/v2` starts with empty memory unless an explicit, documented bridge is written.

**A threat's own outcome is never evidence about itself** (ADIS-P45-003). When the
deciding threat already has a learned encounter (a reopened threat whose retraction has
not settled, or an anomaly decided again under a new policy version), recognition uses
the memory *without* that encounter: the threat's current encounter as of the memory's
revision (exact, from the append-only evidence) is subtracted, the best action is
recomputed, and the context says `own_encounter_excluded: true`. Decisions therefore
never see the label of the incident they decide.

**Read-only.** A lookup never appends, updates or audits memory and never changes a
threat; at most it fills the Redis cache. Replays and duplicate deliveries reuse the
recorded decision and do not look up again.

**Degraded behavior:** Redis down → Supabase (`adis_immune_memory_redis_fallbacks_total`).
Supabase unavailable → the lookup raises inside the decision's transaction, nothing is
recorded, and the immune engine treats it like any database outage: the anomaly is
retried with backoff and, past the budget, the worker stops with the batch uncommitted.
No decision is ever recorded with an invented memory state. A threat whose opening
anomaly cannot be fingerprinted, a stored memory that fails validation, and a deployment
with `IMMUNE_MEMORY_ENABLED=false` each record that status explicitly, and the decision
proceeds without memory (the analyst's mark alone).

### 6.1 Code and tests

- `packages/immune_memory/recognition.py`: `RecognitionPolicy`, `recognize`,
  `MemoryContext` (refuses inconsistent states: `known_threat` without `recognized`, a
  recognized false-positive history, a revision without a found memory).
- `apps/immune_engine/memory.py`: `MemoryLookup` (store read, `invalid` handling,
  recognition metric).
- `tests/unit/immune_memory/test_recognition.py`: every rule and its order, the exact
  ratio and age boundaries, version mismatch, context consistency, determinism, settings;
  and a static check that Phase 4 code (`apps/response_engine`, `packages/execution`)
  imports nothing of immune memory.

## 7. Policy integration (5.5)

- **Rule policy.** `PolicyInput` gains an optional `memory` signal
  (`MemorySignal`: `recognized`, `false_positive_history`); `known_threat` becomes *the
  analyst's flag or immune-memory recognition*, and an input whose memory recognized the
  threat but whose `known_threat` is false is refused. Memory reaches the decision only
  through the existing, explicit rules on known threats (escalate one step, never into
  isolation; corroborate isolation; no honeypot diversion), and two reason codes, right
  after the band code, make it visible: `IMMUNE_MEMORY_RECOGNIZED` and
  `IMMUNE_MEMORY_FALSE_POSITIVE_HISTORY`. A false-positive history never *lowers* a
  response by itself: an attacker imitating a benign pattern must not buy a weaker
  response (any such rule must be explicit, opt-in and evaluated). Without memory input
  the rules and reason codes are unchanged.
- **Decision state** `rule-input-v2` (`policy_decisions.state`): `inputs` (with the
  memory signal, `null` when no lookup ran), `sources.known_threat`
  (`threat.known_threat|immune_memory` when a lookup ran), `known_threat`
  (`{"analyst": ..., "immune_memory": ...}`), and `memory`, the whole `MemoryContext`
  with its fingerprint and revision. Phase 4 validates the inputs with the same
  `PolicyInput` (the field is optional, so v1 rows stay valid).
- **DQN.** The observation component `known_threat` was trained as "immune memory
  recognizes this activity" (`ml/rl/scenarios.py`), so it now receives the same
  memory-informed value as the rule policy: no component changes meaning, position or
  scale, and `adis-rl-observation-v1` artifacts stay valid. `response_success_rate` was
  trained as the agent's *own* containment outcomes in the episode; immune memory's
  historical success ratios are a different quantity and are **not** fed into it (that
  would need a new observation version, retraining and the candidate lifecycle; a
  retrained DQN is never activated automatically). Artifacts declaring another
  observation version are refused at load. The shadow decision records where its
  `known_threat` came from (`state.sources.known_threat`).
- **Phase 4.** Unchanged. Eligibility, the safety gate, approvals, the allowlist, lab
  mode and `DRY_RUN` do not read memory, and no Phase 4 module imports it.
  `historical_best_action` is never used to choose or authorize an action: what Phase 4
  receives is the rule policy's recommendation, as before.

### 7.1 Code and tests

- `packages/response/contracts.py` (`MemorySignal`, `PolicyInput.memory`),
  `packages/response/engine.py` (the two reason codes), `packages/immune/context.py`
  (`RULE_STATE_VERSION = "rule-input-v2"`), `apps/immune_engine/processor.py` (fingerprint,
  lookup, inputs and state; `Outcome.memory_*`), `apps/immune_engine/pipeline.py`
  (metrics and log fields), `apps/immune_engine/service.py` (wiring).
- `tests/unit/response/test_memory.py`: over a grid of scores, confidences,
  criticalities and alert counts for two policies, a recognized memory decides exactly
  as an analyst's known-threat mark, a false-positive history changes no decision, an
  unknown memory adds nothing; `tests/unit/response/test_safety.py`: the input contract.
- `tests/integration/immune_memory/test_policy.py`: scenarios A to H with the real
  processor, learner, Supabase and Redis (A unknown, B recognized, C false-positive
  history, D best historical action advisory with the real Phase 4 engine denying it by
  default and requiring approval in the lab, E Redis outage, F other fingerprint version
  ignored, G lookups and replays change nothing, H shadow DQN), plus insufficient and
  stale evidence, disabled memory, unfingerprintable behavior and an unreachable
  database (no decision recorded).
- `tests/e2e/test_phase5_pipeline.py` (`TEST_E2E=1`): the whole Phase 5 path with the
  real immune and response workers, Kafka, Redis and the simulated lab, a real Redis
  container outage, and PostgreSQL stopped while the learner works.
- `tests/e2e/test_full_system.py` (`TEST_E2E=1`): the whole system in one run, Phase 0
  to Phase 5. Three incidents of one behavior enter over HTTP and pass through the real
  detectors and every worker. The first is refused by the eligibility interlock (not
  calibrated) and learned without a sample. The second is approved, executed in the
  simulated lab, verified and learned. The third is recognized from Redis, escalated to
  `block`, and still waits for an authorized human.

## 8. Audit and observability (5.2–5.5)

- **Audit** (`adis.audit_log`, resource type `immune_memory`, actor
  `system:immune-memory`): `memory.created`, `memory.encounter_appended`,
  `memory.encounter_retracted`, `memory.aggregate_updated`,
  `memory.best_action_changed`, `memory.false_positive_learned`, `memory.rebuilt`;
  written in the learning transaction, with threat, response, revision and fingerprint.
  Lookups are not audited (they change nothing); each decision stores its memory context.
- **Metrics** (`adis_immune_memory_*`; no fingerprint, threat or host labels):
  `lookups_total{source,result}` and `lookup_seconds{source}` (latency),
  `cache_total{event}` (hit, miss, fenced, corrupt, fill, fill_refused, fill_failed,
  fence, fence_failed, refresh, refresh_refused, refresh_failed, discard, invalidation),
  `redis_fallbacks_total`, `database_reads_total`,
  `recognitions_total{status,recognition}` (known/unknown outcome of each new decision),
  `policy_influence_total{reason_code}` (decisions whose reason codes carry memory),
  `learning_total{outcome}`, `learning_skips_total{reason}`,
  `best_action_changes_total`, `learning_errors_total{error}`, `learning_seconds`.
- **Logs**: the decision line (`final anomaly assessed`) carries `memory_status`,
  `memory_recognition`, `memory_fingerprint`, `memory_revision` and
  `memory_reason_codes` next to the threat and decision; learning lines carry the
  fingerprint, revision, threat and encounter.
- **Lineage**: decision → `state.memory` (fingerprint, revision) → `immune_memory` →
  encounters → threats → responses → audit; and threat → `threat_fingerprints` →
  opening anomaly → feature vector → security event.

## 9. Configuration

| Variable | Default | Meaning |
|---|---|---|
| `IMMUNE_MEMORY_ENABLED` | `true` | Look up memory for decisions and run the learner |
| `IMMUNE_MEMORY_CACHE_ENABLED` | `false` | Use Redis (`REDIS_*`) in front of Supabase |
| `IMMUNE_MEMORY_CACHE_TTL_SECONDS` | `300` | Lifetime of every cached value |
| `IMMUNE_MEMORY_CACHE_RETRY_SECONDS` | `30` | After a Redis failure, bypass the cache for this long (`0`: try every time) |
| `IMMUNE_MEMORY_LEARN_INTERVAL_SECONDS` | `60` | Learner period in the worker (`0`: only the command learns) |
| `IMMUNE_MEMORY_LEARN_BATCH_SIZE` | `100` | Threats evaluated per cycle |
| `IMMUNE_MEMORY_SETTLE_SECONDS` | `300` | How long a classification must stand before it is learned |
| `IMMUNE_MEMORY_KNOWN_MIN_VERIFIED` | `2` | Verified encounters needed for recognition |
| `IMMUNE_MEMORY_MAX_FALSE_POSITIVE_RATIO` | `0.5` | False-positive share that withholds recognition |
| `IMMUNE_MEMORY_RECOGNITION_MAX_AGE_DAYS` | `365` | Memory older than this is not recognized |

Recognition thresholds are read at lookup time (not stored), so changing them takes
effect at once and needs no rebuild. The fingerprint normalization, the outcome rule and
the best-action rule are versioned code contracts (§2.2, §3.4, §4.2).

## 10. Preflight findings: conflicts and decisions (5.0)

1. **Phase numbering.** `IMPLEMENTATION_STATUS.md` listed Phase 5 as "API and
   dashboard". The owner's Phase 5 prompts (2026-10-02) define Phase 5 as immune memory,
   so the plan is renumbered as it was for Phase 1: API and dashboard become Phase 6 and
   evaluation and hardening Phase 7 (both provisional until defined). Reports written
   before this date that say "Phase 5" for API or dashboard work mean that phase.
2. **No operator interface classifies threats (OD-29).** Learning starts from an
   analyst's `resolved` or `false_positive`, which today only
   `ThreatRepository.update_status` can set (tests; the future threat API). Building the
   investigation workflow is outside Phase 5; it stays open as OD-29 and is a
   precondition for learning in a deployment.
3. **Status changes are unrestricted and unjournaled.** A threat can be reopened or
   reclassified after it was learned, so memory cannot learn once and forget: encounters
   are superseded and retracted (§3.3, §4.1) instead.
4. **`threats.known_threat`** was documented as "recognized by immune memory" but only
   analysts set it. It stays the analyst's mark; recognition is evaluated per decision
   and recorded with it (a lookup never mutates a threat).
5. **Phase 4's `successful`** also covers dry-run simulations and ADIS's own records, so
   it is not an effectiveness signal by itself (§4.2).
6. **Several containment responses per threat** make attribution ambiguous; only the
   decisive (last real) one is scored, the others are listed in the evidence.
7. **The audit log's resource types** are limited to responses, approvals, alerts and
   configuration; a migration adds `immune_memory`.
8. **The shared Redis client** has no conditional write; it gains one versioned,
   atomic write (no second Redis abstraction). The immune engine did not use Redis
   before.
9. **DQN.** No observation change is needed (§7). Should a future version add memory
   components, it gets a new observation version, retraining and the candidate
   lifecycle.
10. **Kafka.** Phase 5 adds no topic or event: threat classifications are not published,
    and polling the authority is the same choice as OD-33.
