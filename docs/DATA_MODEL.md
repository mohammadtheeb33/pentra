# ADIS data model

Supabase PostgreSQL is the ADIS source of truth. All ADIS tables live in the private
`adis` schema, which the Supabase Data API does not expose.

- Models: `packages/database/models/`.
- Repositories: `packages/database/repositories/`.
- Migrations: `packages/database/migrations/versions/`.

| Revision | Content |
|---|---|
| `23e849fe26bd` | `agents`, `security_events`, their indexes, row-level security |
| `5b8e2c4f1a93` | Row-level security on `alembic_version` |
| `8d71974ea3aa` | `feature_vectors`, its indexes, row-level security |
| `c29a471f0d62` | `model_versions`, `model_version_events`, lifecycle constraints, immutable metadata/history triggers and RLS |
| `d8f7a6b5c4e3` | `anomaly_results`, immutable fusion evidence, source foreign keys, unique result identity, pending-delivery index and RLS |
| `f6f3db091eeb` | `threats`, `threat_events`, lifecycle/range/format constraints, identity and aggregate guard trigger, event foreign keys and RLS |
| `1f2c3adc231c` | `cluster_runs`, `clusters`, `cluster_members` (immutable clustering snapshots, one cluster per run per anomaly), `threats.cluster_id` foreign key and index, RLS |
| `9c4e2b7a1d35` | `threat_anomalies` (threat lineage), `policy_decisions` (recommendation-only decisions), `cluster_noise` (noise per clustering run), the `adis.guard_append_only()` update trigger on all three, RLS |
| `a7d3c9e1f2b4` | `event_labels` (ground truth, append-only), `detection_calibrations` (forward-only lifecycle, one approved per fusion version and environment), `execution_eligibility` (one immutable verdict per decision), RLS ([EXECUTION_ELIGIBILITY.md](EXECUTION_ELIGIBILITY.md)) |
| `b8e1f4c2d7a9` | Phase 4: `response_actions`, `response_approvals`, `defensive_events`, `alerts`, `operator_notifications`, `monitoring_requests`, the append-only `audit_log` and its guard triggers, the intake index `ix_policy_decisions_actionable`, RLS ([RESPONSE_ENGINE.md](RESPONSE_ENGINE.md)) |
| `c4a8e2f61b07` | Phase 5.1: `threat_fingerprints` (one behavior fingerprint per threat and scheme, append-only), its lookup index, RLS ([IMMUNE_MEMORY.md](IMMUNE_MEMORY.md)) |
| `d5b9f3a27c18` | Phase 5.2: `immune_memory` (one aggregate per fingerprint; counter CHECKs; identity, monotonic seen interval and +1 revision guard) and `immune_memory_encounters` (append-only evidence, one sequence per threat, one encounter per memory revision), RLS |
| `e6c1a4b8d392` | Phase 5.4: `immune_memory_learning` (the learner's per-threat bookkeeping: current encounter and watermarks; mutable, rebuildable), `audit_log` resource type `immune_memory`, RLS |
| `a69395803a7c` | ADIS-P45-009: trigger `guard_response_transition` on `response_actions` (identity immutable, status changes only along the response state machine, `rolled_back` and `cancelled` final, the execution record frozen once execution is over) |

## Model registry tables

`adis.model_versions` is the sole catalog across model families. See
[MODEL_REGISTRY.md](MODEL_REGISTRY.md) for lifecycle semantics and operator commands.

| Columns | Type / rule |
|---|---|
| `id` | UUIDv7 application primary key |
| `model_type`, `model_name`, `version` | Validated names; unique tuple; immutable identity |
| `network_id` | The network the version is trained for (NULL: the lab); part of the immutable identity (migration `4d7e2a9c1b58`) |
| `artifact_bucket`, `artifact_path`, `artifact_checksum` | Nullable before artifact registration; all present together afterward; SHA-256 is 64 lowercase hex characters |
| `feature_schema_version`, `preprocessing_version` | Required compatibility identities |
| `training_dataset`, `hyperparameters`, `metadata`, `metrics` | Required JSONB objects |
| `training_started_at`, `training_completed_at` | Aware UTC timestamps; completion is nullable until artifact registration and cannot precede start |
| `status` | CHECK: training, candidate, active, retired, failed |
| `is_active` | Must equal `(status = 'active')`; partial unique index `uq_model_versions_active_scope` on active `(model_type, network)`, the lab counting as one network |
| `validated_at`, `activated_at` | Validation required for candidate/active/retired; activation time records latest promotion |
| `created_at`, `updated_at` | Server timestamps; trigger updates `updated_at` on mutation |

The update/delete trigger forbids identity changes and deletion, seals artifact/training
metadata after artifact creation, freezes metrics after training, and validates lifecycle
transitions. Retiring and activating use a transaction-scoped family lock plus the unique
index. No cascading history deletion or implicit newest-version selection is permitted.

`adis.model_version_events` holds UUIDv7 `id`, `version_id` (RESTRICT foreign key), `action`,
`from_status`, `to_status`, `actor`, `reason`, and `created_at`. The service appends events
in the same transaction as changes; a trigger rejects updates/deletes. Both tables have
RLS with no Data API policies. Artifact objects live in private Supabase Storage, not in
PostgreSQL. The Storage bucket/policy migration is separate from Alembic.

### Network scope and detector bundles (Step 2.9, migration `4d7e2a9c1b58`)

Detection state is keyed by `(network_id, host_id)`; NULL is the lab.

| Table / column | Rule |
|---|---|
| `feature_vectors.network_id` | The network of the vector's event, written by the feature generator; index `(network_id, host_id, window_end)` |
| `anomaly_results.network_id` | Copied from the result's feature vector on insert (trigger `assign_anomaly_network`); index `(network_id, host_id, created_at)` |
| `network_profiles.agent_id` | Immutable once set (trigger `guard_network_agent`) |
| `network_profiles.detection_mode` | `learning` (default), `shadow`, `enforcing` |
| `detector_bundles` | Immutable set of one network's versions: Isolation Forest and Autoencoder (required), novelty baseline, known-threat model, fusion calibration (optional). Id derived from the content. Trigger `guard_detector_bundle` refuses updates, deletes, and members that are not validated versions of their family and of the bundle's network |
| `network_active_bundles` | At most one row per network; composite foreign key `(bundle_id, network_id)` → `detector_bundles (id, network_id)`, so a network can only decide with one of its own bundles |
| `network_detection_events` | Append-only journal of bundle activations and mode changes (actor, reason, details) |

The migration backfills `feature_vectors.network_id` from the events and
`anomaly_results.network_id` from the vectors (the immutability trigger is disabled for
that update only, inside the migration's transaction).

### Entity scope (Step 2.19, migration `b5d2e8f1c637`)

| Table / column | Rule |
|---|---|
| `network_profiles.scope_mode` | `host` (default; every network created before) or `entity`: detection keyed by each internal address of `cidrs` (OD-50). In entity scope the vectors' and results' `host_id` is `ip:<address>`; the stored events keep the exporter as their host |
| `ix_security_events_network_id_src_ip_received_at`, `..._dst_ip_...` | `(network_id, src_ip|dst_ip, received_at) WHERE network_id IS NOT NULL AND … IS NOT NULL`: an entity's history |

Downgrading refuses while a network uses `entity`.

### Entity windows and profiles (Step 2.20, migration `c7e4a9d2f851`)

| Table / column | Rule |
|---|---|
| `feature_vectors.window_trigger` | NULL for a per-event vector; `tick` (or, reserved, `burst`) for a feature set 5.0 window vector. Window rows: `event_id` is the anchor (it may repeat), `host_id` the entity, `window_end − window_start = 6 h`, id derived from the window; `(window_trigger IS NOT NULL) = (feature_schema_version = '5.0')` (CHECK). An incomplete window stores `ingest = {"window_state_complete": 0}` |
| `uq_feature_vectors_event_id` | now a unique index on `(event_id, feature_schema_version) WHERE window_trigger IS NULL` (per-event vectors only) |
| `entity_daily_profiles` | PK `(network_id, entity, day)`; `profile` jsonb (`DailyProfile.to_json`: peers, services, listening ports, saturated, counts); index `(network_id, day)`; RLS on |
| `profile_snapshots` | PK `(network_id, day)`: the day is built; `built_at` (ready from), `entities`, `days_covered` (processed days of the 14, 1–14), `checksum` (SHA-256 of the day's profiles); RLS on |
| `control_jobs.kind` | also `build_profiles` |

A built day is never rebuilt (vectors computed since read it). Downgrading refuses while
window vectors, profiles or profile jobs exist. Retention prunes window rows of
`feature_vectors` like the others; profiles are not pruned (one row per entity and day).

### Detection context and sensor gaps (Step 2.21, migration `e4b8d1f6a372`)

| Table / column | Rule |
|---|---|
| `detection_context_entries` | One reviewed exception: `network_id`, `entity` (`ip:<address>`, CHECK), `evidence_class` (`scan_sweep`, `credential`, `exfil_volume`, `flood_burst`, `beaconing`, `anomaly_other`), `target_scope` (`internal_only`, `any`), `owner`, `reason` (10–1000 characters: the request's reason), `created_by`, `created_at`, `expires_at` (CHECK: after creation, at most 180 days), `revoked_at`/`revoked_by`. Index `(network_id, entity)`; RLS on. Written only by the `manage_context_entry` job, never deleted |
| `sensor_gaps` | A period of reduced detection capability: `network_id`, `reason` (`SILENT`, `SAMPLING_CHANGED`, `CLOCK_SKEW`, `TEMPLATE_LOSS`), `started_at`, `ended_at` (NULL while open), `details`. At most one open gap per network and reason (partial unique index); index `(network_id, started_at)`; RLS on. Only `SILENT` is produced yet |
| `detection_activities.behavior_class` | also `beaconing` and `slow_burn` |
| `control_jobs.kind` | also `manage_context_entry` |

Downgrading refuses while entries, gaps, activities of the new classes or context jobs
exist.

### Role models (Step 2.21-a, migration `f2c9a4e6b183`)

| Table / column | Rule |
|---|---|
| `network_profiles.range_roles` | JSONB array of `{cidr, role}` (CHECK: an array; `[]` for every existing network). Each range lies inside `cidrs`, at most once; roles `servers`, `lab`, `staff`, `wifi`, `infrastructure` (packages/features/roles.py). Written only by the `set_range_roles` job |
| `model_versions.scope_role` | The role of a network's role model (CHECK: needs `network_id`, name pattern); NULL is the whole network. Part of the immutable identity (`guard_model_version`). `uq_model_versions_active_scope` is now `(model_type, network, COALESCE(scope_role, ''))` where active |
| `detector_bundles.feature_set`, `scope`, `scope_fingerprint` | The members' feature set (NULL in earlier bundles); the ranges and roles role models were trained for, and their SHA-256 (CHECK: both or neither). `guard_detector_bundle` now also requires network-level members without a role |
| `detector_bundle_roles` | One role model of a bundle: `bundle_id`, `role`, `family` (`isolation_forest`, `autoencoder`), `network_id`, `model_version_id`. Primary key `(bundle_id, role, family)`; foreign key `(bundle_id, network_id)` to its bundle; index on `model_version_id`; RLS on. Insert-only; `guard_detector_bundle_role` checks a validated version of that family, network and role |
| `control_jobs.kind` | also `set_range_roles` |

Downgrading refuses while role models, role assignments, bundles with a scope or
range-roles jobs exist.

## `adis.agents`

A telemetry agent installed on a monitored host.

| Column | Type | Null | Notes |
|---|---|---|---|
| `id` | `uuid` | no | Primary key. UUIDv7 from the application, `gen_random_uuid()` for raw SQL. |
| `name` | `varchar(255)` | no | |
| `hostname` | `varchar(255)` | no | |
| `os_type` | `varchar(32)` | no | `linux`, `windows`, `macos`, `other` (CHECK). |
| `agent_version` | `varchar(64)` | no | |
| `status` | `varchar(32)` | no | `pending` (default), `active`, `inactive`, `decommissioned` (CHECK). |
| `first_seen`, `last_seen` | `timestamptz` | yes | Empty until the agent first reports; `last_seen >= first_seen` (CHECK). |
| `created_at`, `updated_at` | `timestamptz` | no | `now()`; `updated_at` is refreshed by the ORM on every update. |

Decommission agents through `status` rather than deleting them. Deleting an agent keeps
its events and sets their `agent_id` to NULL.

Rows are written by the normalizer from `system.agent_registered` events
(`AgentRepository.register_agents`, [NORMALIZER.md](NORMALIZER.md#agent-registry)):

| Method | Behavior |
|---|---|
| `register_agents(registrations)` | One `INSERT … ON CONFLICT (id) DO UPDATE`. New agents become `active`; known agents get the new attributes; `first_seen` only moves earlier and `last_seen` only later (`LEAST`/`GREATEST`); `decommissioned` is preserved. Several registrations of one agent in a batch keep the latest. |
| `touch_agents({agent_id: seen_at})` | Moves `last_seen` of registered agents forward; unknown ids are ignored. |

## `adis.security_events`

One [canonical security event](EVENT_SCHEMA.md) per row, written by the
[normalizer](NORMALIZER.md), which is the table's only writer. Its rows imply that the
event was published to `adis.security.events`. **`payload` holds the complete canonical
event as JSON, including `metadata.adis_ingestion`, and is authoritative.** The other columns are an indexed
projection used for querying. `SecurityEventRecord.to_canonical()` rebuilds the event
from `payload`.

| Column | Type | Null | Notes |
|---|---|---|---|
| `id` | `uuid` | no | Primary key. Time-ordered UUIDv7 keeps inserts at the right edge of the index. |
| `event_id` | `uuid` | no | Canonical `event_id`; UNIQUE, used for deduplication. |
| `timestamp` | `timestamptz` | no | When the event occurred (source time, UTC). |
| `received_at` | `timestamptz` | no | When ADIS received it. Retention is keyed on this column. |
| `event_type` | `varchar(128)` | no | e.g. `authentication.login`. |
| `source_type`, `source_name` | `varchar(64)`, `varchar(256)` | no | |
| `agent_id` | `uuid` | yes | FK to `agents.id`, `ON DELETE SET NULL` (see [Agent linkage](#agent-linkage)). |
| `host_id` | `varchar(255)` | yes | Nullable because the canonical schema allows events without a host. |
| `severity_hint` | `varchar(16)` | yes | Nullable because the canonical field is optional. |
| `src_ip`, `dst_ip` | `inet` | yes | IPv6 zone ids (`%eth0`) cannot be stored in `inet`. The column holds the address without the zone; `payload` keeps it. |
| `src_port`, `dst_port` | `integer` | yes | 0–65535 (CHECK). |
| `protocol` | `varchar(16)` | yes | Canonical protocol name. |
| `payload` | `jsonb` | no | The full canonical event. |
| `created_at` | `timestamptz` | no | Row insertion time. |

Vocabulary columns (`severity_hint`, `protocol`) have no CHECK constraints: their values
are validated by the canonical schema and grow with minor schema versions. Only
invariants that never change (port ranges) are enforced in the database.

### Indexes

The table is append-heavy, so every index costs write throughput. There are seven
secondary indexes, merged into composites wherever a query needs time ordering anyway:

| Index | Definition | Serves |
|---|---|---|
| `uq_security_events_event_id` | `UNIQUE (event_id)` | Idempotent ingestion; `find_event` |
| `ix_security_events_timestamp` | `btree (timestamp)` | `find_events_by_time_range` across all hosts; newest-first scans |
| `ix_security_events_event_type_timestamp` | `btree (event_type, timestamp)` | Time ranges of one event type |
| `ix_security_events_host_id_timestamp` | `btree (host_id, timestamp) WHERE host_id IS NOT NULL` | `find_events_by_host`: equality on host, range and order on time |
| `ix_security_events_agent_id_timestamp` | `btree (agent_id, timestamp) WHERE agent_id IS NOT NULL` | Per-agent queries, and `ON DELETE SET NULL` without a table scan |
| `ix_security_events_src_ip` / `_dst_ip` | `btree (src_ip)` / `(dst_ip) WHERE … IS NOT NULL` | Indicator lookups by address |
| `ix_security_events_received_at_brin` | `BRIN (received_at)` | Retention deletes and ingest-time scans |

- **Standalone `host_id`/`event_type`/`agent_id` indexes are not needed.** The composites
  serve equality lookups through their leading column.
- **Partial indexes skip rows where the column is NULL.** For example, most events have
  no IP address, so the address indexes stay small.
- **Time and address indexes are b-trees**, because the API needs ordered, limited reads
  (`ORDER BY timestamp DESC LIMIT n`) and address equality.
  - Subnet searches (`<<=`) would need a GiST `inet_ops` index. Add one only if hunting
    queries require it.

### Retention

Rows are inserted in `received_at` order, which makes a BRIN index on that column
extremely selective while staying a few pages in size.

- Retention is keyed on `received_at`, not `timestamp`. Ingest time is set by ADIS,
  while source timestamps can be skewed or forged: an attacker could otherwise backdate
  events so they are purged early, or future-date them so they are kept forever.
- Retention is a batched delete (the job and its setting are future work, OD-15):

  ```sql
  DELETE FROM adis.security_events
  WHERE id IN (
      SELECT id FROM adis.security_events
      WHERE received_at < now() - interval '90 days'
      LIMIT 10000
  );
  ```

  Repeat until no rows are deleted. Because primary keys are time-ordered, the
  primary-key pages emptied by the delete are reused by new inserts instead of
  fragmenting the index.
- **Partitioning** by time (dropping whole partitions) is the next step once volumes
  demand it. It conflicts with the current global `UNIQUE (event_id)`, because PostgreSQL
  requires unique constraints on partitioned tables to include the partition key.
  Moving to it will therefore need a new deduplication strategy (OD-15).
- **The single-table delete above is only valid while nothing references the rows.**
  Since Phase 2 and 3, `anomaly_results`, `threat_events` and `threats` reference
  `security_events` with `RESTRICT`, and `policy_decisions`, `threat_anomalies` and the
  cluster tables reference `anomaly_results` and `threats` the same way. Since the
  eligibility interlock and Phase 4, `execution_eligibility`, `response_actions` and the
  records of the responses' effects reference decisions, anomalies and threats, and
  `event_labels` references `security_events`. Since Phase 5, immune memory evidence
  (`immune_memory_encounters`) references threats and responses with `RESTRICT`.

  **Learned incidents are long-term memory provenance and are kept.** A threat with a
  memory encounter is retained with everything its evidence leads to: its decisions and
  eligibility verdicts, its responses and their records, the anomaly results, feature
  vectors and security events behind them, and its fingerprint. Memory evidence is never
  a retention target: deleting encounters would make `memory rebuild` recompute smaller
  aggregates and so erase what memory learned (archiving memory evidence is an open
  decision, OD-38). A retention pass prunes the rest in this order, each step limited to
  rows older than the cut-off (`K` = `(SELECT threat_id FROM
  adis.immune_memory_encounters)`, `R` = responses whose `threat_id` is `NULL` or not in
  `K`):

  1. the records of responses in `R`: `operator_notifications`, then `alerts`,
     `defensive_events`, `monitoring_requests` and `response_approvals`;
  2. `response_actions` in `R`;
  3. `execution_eligibility` of decisions whose `threat_id` is `NULL` or not in `K`;
  4. those `policy_decisions` (`observed_at`);
  5. `cluster_runs` older than the cut-off (cascades clusters, members and noise);
  6. `threats` not in `K` whose `last_seen` is older than the cut-off (cascades
     `threat_events`, `threat_anomalies`, `threat_fingerprints` and the learner's
     bookkeeping). A threat with any newer event keeps all its events, so its old
     `security_events` cannot be pruned before the threat is;
  7. `anomaly_results` that are already published (`published_at IS NOT NULL`) and that
     no remaining link, decision, response, eligibility verdict or fingerprint refers
     to: pending results are the outbox and must never be deleted;
  8. `feature_vectors` no remaining anomaly result refers to;
  9. `event_labels` (only with their labelled data set: calibrations were measured on
     them);
  10. `security_events`, last, that no remaining threat, threat link, anomaly result or
      label refers to.

  The statements (without the cut-off conditions) are pinned by
  `tests/integration/immune_memory/test_retention.py`: run in a transaction over a
  learned and an unlearned incident, they raise no foreign-key violation, prune the
  unlearned incident, keep the learned one back to its security event, and leave the
  memory equal to its recomputation. The Phase 4 order that started with
  `operator_notifications` and deleted every old row fails since Phase 5
  (`fk_immune_memory_encounters_response_id_response_actions`, ADIS-P45-005).

  `audit_log` has no foreign key and outlives the rows it describes. Its own retention
  must run in a transaction that sets `adis.audit_retention = 'on'`; otherwise its
  triggers refuse `DELETE` and `TRUNCATE` (§ Response engine below).

  Volume: about 13 KB per event across the six tables (measured on 400 events, indexes
  and page overhead included) and up to about 20 KB on a 40-event sample, so roughly
  1.1–1.7 GB per day at one event per second. There is no retention job yet (OD-15), and
  the hosted retention pass was not timed.

  **The retention job (Step 2.18-c, migration `a3f9c2e7b415`).** `retention_run`
  (`packages/database/retention.py`) prunes steps 7, 8 and 10 only: published
  `anomaly_results`, then `feature_vectors`, then `security_events`, each older than
  `RETENTION_RESULTS_DAYS`, `RETENTION_VECTORS_DAYS`, `RETENTION_RAW_EVENTS_DAYS` and not
  referenced by any foreign key (read from the catalog at each pass). It also keeps every row
  of a network's open cycle (since it last entered `learning`, while in `learning` or
  `shadow`; since the latest TEST start while the critical gate is unverified). Steps 1–6 are
  not run, so everything a threat, response or memory encounter refers to stays. Batches of
  `RETENTION_BATCH_ROWS` rows, one transaction each, `FOR UPDATE SKIP LOCKED`, at most
  `RETENTION_MAX_SECONDS` per pass. With one vector per event, every event is referenced by
  its result, so raw events go no sooner than their results.

## Ingestion semantics

`SecurityEventRepository` (`packages/database/repositories/security_events.py`):

| Method | Behavior |
|---|---|
| `store_event(event)` | Inserts one canonical event; returns `False` if its `event_id` is already stored. |
| `store_events_batch(events)` | One `INSERT … ON CONFLICT (event_id) DO NOTHING RETURNING event_id`, paged automatically by SQLAlchemy. Returns `BatchStoreResult(inserted, duplicates)` in input order; repeats within a batch count as duplicates. |
| `find_event(event_id)` | By canonical `event_id`. |
| `find_events_by_host(host_id, since=, until=, limit=, after=)` | Newest first, `since <= timestamp < until`. |
| `find_events_by_time_range(start, end, event_type=, limit=, newest_first=, after=)` | Half-open `[start, end)`, optionally one event type. |
| `find_payloads(event_ids)` | Stored payloads by `event_id`, used by the normalizer to tell duplicates from conflicts. |

- **Idempotent.** Kafka delivery is at-least-once, so re-storing an event is a no-op, and
  `inserted` tells the caller which events are new, for example to forward only those
  downstream.
- **No commits.** Repositories run inside the caller's unit of work
  (`Database.transaction()`), so storing events and other database writes can be one
  transaction.
- **Bounded queries.** `limit` must be 1–1000. Datetimes must be timezone-aware, and
  `start` must precede `end`.
- **Deterministic order.** Results are ordered by `(timestamp, id)`.
- **Keyset pagination.** To read beyond one page, pass
  `after=EventCursor.after_record(page[-1])`. The next page continues strictly after
  that `(timestamp, id)` in the query's direction, so reading page N costs the same as
  page 1, rows sharing a timestamp are never skipped or repeated, and events inserted
  between two reads never shift a page. The cursor must be timezone-aware.

### Agent linkage

The canonical `agent_id` is a free-form identifier; the column is a foreign key.

- It is linked only when the canonical value is the UUID of a **registered** agent,
  checked in one query per batch.
- Otherwise the column is NULL and the original value stays in `payload`, and a warning
  (`security_events_unregistered_agents`) records how many events referenced unknown
  agents.
- An unknown or spoofed agent id therefore never fails a batch with a foreign-key
  violation. Events claiming to come from unregistered agents stay visible for analysis.

## `adis.feature_vectors`

The behavioral features of a host, computed when one of its events was received: one row
per scored event and feature schema version, written by the
[feature generator](FEATURE_GENERATOR.md), which is the table's only writer. A row
implies that the vector was published to `adis.features`. The contract is
`packages.features.EventFeatureVector` ([FEATURES.md](FEATURES.md)).

| Column | Type | Null | Notes |
|---|---|---|---|
| `id` | `uuid` | no | Primary key. Name-based UUID (version 5) of `(feature_schema_version, event_id)`: recomputing a vector gives the same id. |
| `event_id` | `uuid` | no | The scored event (`security_events.event_id`). No foreign key: the normalizer publishes an event before its transaction commits, so a vector can be written first, and the tables may follow different retention. |
| `host_id` | `varchar(255)` | no | The event's host. Events without a host get no vector. |
| `window_start` | `timestamptz` | no | `window_end` minus the longest window (5 minutes); exclusive. |
| `window_end` | `timestamptz` | no | The observation time: the event's time, `min(timestamp, received_at)`; inclusive. `window_start < window_end` (CHECK). |
| `feature_schema_version` | `varchar(16)` | no | Feature set of `features`, `1.0`. `UNIQUE (event_id, feature_schema_version)`. |
| `features` | `jsonb` | no | Every feature of the version, by name. Always a JSON object (CHECK); never partial. |
| `created_at` | `timestamptz` | no | `now()`. |

The observation's `known_at` is not stored: it is the event's `received_at`
(`security_events.received_at`), and `adis.features` messages carry it.

| Method (`FeatureVectorRepository`) | Behavior |
|---|---|
| `store_vectors(vectors)` | One `INSERT … ON CONFLICT (event_id, feature_schema_version) DO NOTHING RETURNING id`. Reports inserted and already stored ids; a stored vector is never rewritten. |
| `find_features(ids)` | The stored `features` of the given vectors, to compare recomputations. |

History for the feature generator comes from `security_events` through
`SecurityEventRepository.find_host_history(host_id, since=, received_until=)`: a host's
events with `timestamp > since` and `received_at <= received_until`, oldest first,
keyset-paginated on `(timestamp, id)`, served by `ix_security_events_host_id_timestamp`.

Indexes:

| Index | Serves |
|---|---|
| `uq_feature_vectors_event_id` on `(event_id, feature_schema_version)` | Idempotent inserts |
| `ix_feature_vectors_host_id_window_end` | A host's feature timeline |
| `ix_feature_vectors_created_at_brin` | Retention deletes (rows arrive in `created_at` order) |

## Authoritative anomaly results (Step 2.7)

Alembic revision `d8f7a6b5c4e3` adds `adis.anomaly_results`. Its deterministic UUID and
unique `(feature_vector_id, fusion_version)` identify one first-committed final result.
Foreign keys to `feature_vectors.id` and `security_events.event_id` use `RESTRICT`;
retention must archive/delete published anomaly rows before their inputs.

The row stores host/source/schema identity, nullable missing IF/AE/statistical scores,
mandatory bounded `final_score`, explicit degradation/reasons/effective weights, exact
model versions, and the complete versioned result payload. The confidence column is
reserved null. Original trace, producer and creation time produce an identical Kafka
envelope on retry. `published_at` is the only mutable field and can transition once
from pending to acknowledged. A database trigger protects evidence and completed delivery.
Revision `26057945f6eb` adds `detection_level` (`none` … `critical`, the level under the
host's dynamic thresholds, pentra.pdf §3 step 4), NULL for results of fusion algorithms
before `weighted-mean-v3`; CHECKs restrict its vocabulary and keep it equal to
`payload ->> 'detection_level'`, and the existing trigger freezes it. The dynamic
thresholds read earlier rows of the same host and fusion version through
`feature_vectors (host_id, window_end)` (no new index).

Host/time, creation-time BRIN and a partial pending-delivery index serve history,
retention and recovery queries. The table has RLS enabled with no client policies.
See [FUSION.md](FUSION.md#postgresql-schema) for all columns, constraints, indexes and
the commit → publish → receipt → input-acknowledgement sequence.

## Threats (Phase 3)

Alembic revision `f6f3db091eeb` adds `adis.threats` and the membership table
`adis.threat_events` (`threat_id`, `event_id`; primary key on both, so an event is linked
to a threat once but may belong to several threats). A threat's host, `first_seen`,
`last_seen` and `event_count` are derived from its linked events by `ThreatRepository`,
never supplied. A trigger keeps identity columns immutable, lets the aggregates only
grow and maintains `updated_at`. Event foreign keys use `RESTRICT`; deleting a threat
cascades to its links. Retention must remove threats before their events. Indexes serve
listing by recency, status and host, and lookups by first or linked event. See
[THREATS.md](THREATS.md) for columns, derivation, statuses, repository and API schemas.

## Threat clusters (Phase 3)

Alembic revision `1f2c3adc231c` stores DBSCAN clustering runs as immutable snapshots:
`cluster_runs` (parameters, window, input fingerprint, counts, quality), `clusters`
(metadata, centroid, explanation, stability) and `cluster_members` (anomaly result,
core flag, distance). A trigger refuses updates to all three. A composite foreign key and
a unique `(run_id, anomaly_result_id)` keep an anomaly in at most one cluster per run.
Members reference `anomaly_results` with `RESTRICT`, so retention deletes whole runs
first; deleting a run cascades and sets referencing `threats.cluster_id` to null. The
previously unconstrained `threats.cluster_id` now references `clusters.id` (dangling
values are cleared by the migration). Revision `9c4e2b7a1d35` adds `cluster_noise`
(`run_id`, `anomaly_result_id`): every anomaly a run left as noise. It cascades with its
run and restricts deleting the anomaly result. See [CLUSTERING.md](CLUSTERING.md).

## Immune runtime (Phase 3)

Alembic revision `9c4e2b7a1d35` adds the tables the immune engine writes
([IMMUNE_ENGINE.md](IMMUNE_ENGINE.md)). Both are append-only: a trigger refuses updates.

`adis.threat_anomalies` links a final anomaly result to the threat it opened or joined.

- Its primary key is `anomaly_result_id`, so an anomaly relates to at most one threat.
  The foreign key to `anomaly_results` is `RESTRICT`.
- `threat_id` references `threats` with `CASCADE`, and is indexed.
- `relation` is `opened` or `joined` (CHECK).
- Lineage runs threat → anomaly result → feature vector → security event.

`adis.policy_decisions` holds one row per anomaly, policy type and policy version:

- The unique key `(anomaly_result_id, policy_type, policy_version)` makes replays
  no-ops.
- The CHECKs:
  - `policy_type` is `rule` or `dqn`;
  - the role is `authoritative` exactly for `rule` (otherwise `shadow`);
  - `model_version_id` is set exactly for `dqn`;
  - `decision` is one of the seven actions;
  - `disruptive` is true exactly for `block`, `isolate` and `deploy_honeypot`;
  - `execution = 'recommendation_only'`;
  - the jsonb columns have their types.
- Foreign keys to `anomaly_results`, `threats` (nullable) and `model_versions` are all
  `RESTRICT`: nothing a decision references can be deleted while the decision exists.
- Indexes serve a host's decisions by policy and observation time (the recent-alert
  count and the DQN's own history) and a threat's decisions (partial, `threat_id IS NOT
  NULL`).
- `state_version` names the layout of `state`: rule decisions are `rule-input-v3` since
  2026-10-21 (the inputs carry the anomaly's `detection_level`, the sources its origin,
  `state.fusion` the level and threshold context), `rule-input-v2` since Phase 5 (the
  inputs carry the immune memory signal; `state.known_threat` and `state.memory` hold its
  two parts and the memory context, [IMMUNE_ENGINE.md](IMMUNE_ENGINE.md) §4), earlier
  rows `rule-input-v1`. Rows are never rewritten: every layout stays valid.

## Execution eligibility, labels and calibrations

Revision `a7d3c9e1f2b4`, before Phase 4 (the interlock between recommendations and
execution). `event_labels` holds one ground-truth label per stored event (append-only);
`detection_calibrations` holds measured calibrations whose measurements never change and
whose lifecycle only moves forward (`candidate → approved → retired`, at most one approved
per fusion version and environment); `execution_eligibility` holds the immune engine's
verdict on every authoritative decision (one row per decision, a trigger refuses updates;
CHECKs make `eligible` true exactly for an active response without blockers, with a
calibration). See [EXECUTION_ELIGIBILITY.md](EXECUTION_ELIGIBILITY.md).

## Response engine (Phase 4)

Revision `b8e1f4c2d7a9` adds the tables the response engine writes
([RESPONSE_ENGINE.md](RESPONSE_ENGINE.md)). Foreign keys are all `RESTRICT`.

`adis.response_actions`: one row per response, its current state.

- Identity: UNIQUE `(decision_id, generation)` (one response per authoritative decision
  and generation) and UNIQUE `idempotency_key` (64 hex characters).
- References `policy_decisions`, `anomaly_results` and `threats` (nullable).
- Trigger `guard_response_transition` (revision `a69395803a7c`, ADIS-P45-009): the
  identity never changes, a status change follows the state machine
  (`packages/execution/states.py`), `rolled_back` and `cancelled` rows are final, and once
  execution is over the execution record (start, approval, execution and verification
  results) is frozen. Immune memory learns from these rows, so a verified outcome cannot
  be rewritten behind the engine.
- CHECKs: the action domain and its impact (`high` exactly for `rate_limit`,
  `deploy_honeypot`, `block`, `isolate`); the eleven statuses; the approval modes; a
  cancelled response says why; `pending_approval` only for `human_required`, with an
  expiry; an approved human-required response names its approver; dry-run and safe
  responses never enter a rollback status; `rollback_pending` names its requester;
  finished responses have `completed_at`; every JSON column is an object.
- Indexes: work queue (partial, the six work statuses), host and time, target and action
  (high impact), threat.

`adis.response_approvals`: at most one human decision per response (UNIQUE), with the
approver, role, decision, reason (10–1,000 characters) and versions; a trigger refuses
updates.

The records of the safe effects, each UNIQUE per response (ids derived from it):
`defensive_events` (append-only), `alerts` (only acknowledgement changes),
`operator_notifications` (UNIQUE per response, kind and provider; only the delivery
status changes) and `monitoring_requests`.

`adis.audit_log`: the append-only accountability record (responses and, from Phase 5,
immune memory).

- `seq` (identity) orders entries; actor type and id (`system:` exactly for system
  actors, CHECK), event type, resource, request, trace, threat, decision, response and
  host ids, states before and after, metadata and configuration version.
- No foreign key: an audit entry must outlive the rows it describes.
- Triggers refuse `UPDATE`, and refuse `DELETE` and `TRUNCATE` unless the transaction set
  `adis.audit_retention = 'on'` (the retention hook). The table owner can still disable
  triggers: this protects against application code and mistakes, it is not
  cryptographic immutability.

`ix_policy_decisions_actionable` (partial: rule decisions other than `no_action`) serves
the response engine's intake.

## Immune memory (Phase 5)

Revision `c4a8e2f61b07` adds the first immune memory table
([IMMUNE_MEMORY.md](IMMUNE_MEMORY.md) §2).

`adis.threat_fingerprints`: a threat's behavior fingerprint, computed from its opening
anomaly.

- Identity: `id = uuid5(threat_id/type/version)`; UNIQUE `(threat_id, fingerprint_type,
  fingerprint_version)`, so concurrent writers insert one row.
- `fingerprint_type` (`behavior`), `fingerprint_version` (≥ 1) and `fingerprint` (64
  lowercase hex) are CHECKed; `normalized_input` is the canonical input that was hashed
  (a JSON object of controlled values, port classes and activity levels, never raw
  telemetry); `source_anomaly_result_id` names the opening anomaly.
- References `threats` (`CASCADE`: the fingerprint is derived data) and
  `anomaly_results` (`RESTRICT`).
- Index `(fingerprint_type, fingerprint_version, fingerprint)`: which threats showed a
  behavior. A trigger refuses updates.

Revision `d5b9f3a27c18` adds the memory itself ([IMMUNE_MEMORY.md](IMMUNE_MEMORY.md) §3).

`adis.immune_memory`: one aggregate per fingerprint (UNIQUE `(fingerprint_type,
fingerprint_version, fingerprint)`, `id = uuid5(type/version/fingerprint)`).

- Counters: `encounter_count = verified_threat_count + false_positive_count`; per
  containment action `<action>_samples` and `<action>_successes` with
  `0 <= successes <= samples`; `response_sample_count` is their sum and at most
  `verified_threat_count`; `severity_rank_sum` lies between 0 and 4 × verified (the
  `severity-rank-v1` scale). All CHECKed, so impossible counters cannot be stored.
- `best_action` (a containment action or `NULL`, rule `best-action-v1`), `revision`,
  `first_seen <= last_seen`, `metadata` (the fingerprint's normalized input).
- Trigger `guard_immune_memory`: identity and `created_at` immutable, `revision` grows by
  exactly one per update, the seen interval only grows, `updated_at` maintained.

`adis.immune_memory_encounters`: what memory concluded about one threat (append-only).

- UNIQUE `(memory_id, threat_id, sequence)`: the threat's current encounter is its
  highest sequence. UNIQUE `(memory_id, memory_revision)`: every revision was produced by
  exactly one encounter, so two writers cannot both claim one. Index on `threat_id`.
- References `immune_memory`, `threats` and `response_actions` (all `RESTRICT`: evidence
  keeps its provenance, and retention must handle memory before threats).
- CHECKs: classification matches the threat status (`verified_threat` ⇔ `resolved`,
  `false_positive` ⇔ `false_positive`, otherwise `retracted`); a response, an action and
  an outcome come together; a retraction carries none; `action_success` is exactly
  `outcome = 'verified_success'` for a verified threat's real-execution outcome and
  `NULL` otherwise; `outcome_rule`, hash format and JSON object.

`adis.immune_memory_learning` (revision `e6c1a4b8d392`): the learner's bookkeeping, one
row per learned threat and scheme (primary key `(threat_id, fingerprint_type,
fingerprint_version)`): the memory, the current encounter, its classification and
evidence hash, and the watermarks the learner saw (`threat_updated_at`,
`responses_updated_at`). It is mutable and can be rebuilt from the encounters; it is not
evidence. References `threats` (`CASCADE`) and the memory and encounter (`RESTRICT`).
The same revision lets `audit_log` record `immune_memory` resources (memory events).

## Access control

- Every table has **row-level security enabled with no policies**.
- The role that owns the tables and runs the migrations (Supabase `postgres`) is
  unaffected. Any other role is denied by default, so the tables stay closed even if the
  `adis` schema were ever exposed through the Data API.
- Verified on the Supabase Postgres image (`tests/integration/database/test_supabase_roles.py`):
  `anon` and `authenticated` have no privilege on the `adis` schema or its tables, and
  reading `adis.security_events` as either role fails with "permission denied". The
  test takes its tables from the models, so every new table (the Phase 4 tables and
  `audit_log` included) is checked without editing it.
  `adis.alembic_version` also has RLS (revision `5b8e2c4f1a93`), so every table in the
  schema denies other roles by default, as Supabase's security advisor expects.
- A least-privilege `adis_app` role (OD-11) will need explicit grants and policies.

## Changing the schema

1. Change the models.
2. Run `make db-revision m="describe the change"`, review the generated migration, and
   write values literally rather than importing application code.
3. Run `python -m pytest tests/unit/database/test_schema_migration.py`. It compares the
   migration's SQL with the models without a database.
4. With `TEST_DATABASE_URL` set, run `make test-integration`. It applies the migrations,
   runs `alembic check` for drift, and exercises the repositories.
5. Update this document.

### Lifecycle job kinds (migration `c4a8e2f61d97`, Step 2.12)

`control_jobs.kind` also accepts `train_network_detectors`, `calibrate_network_fusion`,
`activate_detector_bundle`, `start_detection_test`, `evaluate_detection_gates`,
`set_detection_mode` and `monitor_detection`. Lifecycle events are journaled in
`network_detection_events` (`test_started`, `gates_evaluated`, `test_failed`,
`critical_gate_passed`, `recalibration_recommended`, `bundle_activated`, `mode_changed`).
Downgrading refuses while a job of a new kind exists: jobs are history.

### Known-threat class and job (migration `d81f3b6a2c45`, Step 2.13)

`detection_activities.behavior_class` also accepts `known_threat` and `control_jobs.kind`
`train_known_threat`; downgrading refuses while either is in use.
