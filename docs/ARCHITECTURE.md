# ADIS architecture

> **Status.** This describes the target architecture. What is actually implemented is
> tracked in [IMPLEMENTATION_STATUS.md](IMPLEMENTATION_STATUS.md). Items marked
> *proposed* have not yet been confirmed by the project owner.

## 1. Purpose

ADIS (Adaptive Digital Immune System) is a **defensive** cybersecurity research platform.
Like a biological immune system, it senses its environment, separates normal from abnormal
behavior, remembers threats it has seen, and responds in proportion. It also measures the
quality and safety of every automated decision it makes.

ADIS never implements functionality meant to compromise systems the operator does not own
or is not explicitly authorized to test.

## 2. Biological analogy

| Immune concept | ADIS counterpart | Component |
|---|---|---|
| Sensory cells, barriers | Host and network telemetry collection | `apps/agent` |
| Innate immunity (fast, non-specific) | Behavioral features, anomaly detection, threat scoring | `apps/detector` |
| Adaptive immunity (specific recognition) | Matching against previously observed threats | `apps/immune_engine` |
| Immunological memory | Persisted threat signatures and outcomes | Supabase PostgreSQL (truth) + Redis (fast recall) |
| Effector response | Policy learning and response selection | `apps/response_engine` |
| Regulatory T cells (self-tolerance) | Safety guardrails: dry-run, lab allowlist, audit | `apps/response_engine`, `packages/security` |
| Clinical observation | Realtime dashboard | `apps/api` + `frontend` |

## 3. Components

| Component | Location | Responsibility |
|---|---|---|
| Agent | `apps/agent` | Collect telemetry on monitored hosts, normalize it to the canonical event schema, buffer it durably and send it to the ingestion API. |
| Normalizer | `apps/normalizer` | Consume accepted telemetry, normalize and deduplicate it, store it in PostgreSQL and publish it to `adis.security.events`; dead-letter invalid records. |
| Feature generator | `apps/feature_generator` | Consume normalized events (`adis.security.events`), compute one behavioral feature vector per event with rolling per-host state (`packages/features`), store it in PostgreSQL and publish it to `adis.features`. |
| Detector | `apps/detector` | Consume feature vectors (`adis.features`), run IF/AE/statistics, fuse their scores and persist/publish authoritative anomaly results. |
| Immune engine | `apps/immune_engine` | Turn final fused anomalies into threat context (open or join per-host threats, with lineage) and record the authoritative rule recommendation and an optional shadow DQN recommendation per anomaly. Recognize previously observed threats by their behavior fingerprint in immune memory (Phase 5: advisory context for the rule policy, never an authorization) and learn that memory from analysts' classifications and verified Phase 4 outcomes; threats are also clustered offline (DBSCAN, retrospective only, never used to decide). |
| Response engine | `apps/response_engine` | Turn authoritative rule recommendations into controlled responses: validate, authorize, plan, run the safe effects (defensive journal, alert, operator notification, monitoring request), let a high-impact action reach the isolated lab only through the central safety gate (never in dry-run, never outside the allowlist, with a human approval), verify, roll back and audit every step. It decides nothing: policies are learned offline (`ml/`) and recommended by the immune engine. |
| API | `apps/api` | FastAPI REST and WebSocket interface for the dashboard and operators: authentication, authorization, rate limiting. |
| Frontend | `frontend` | Next.js realtime dashboard (React, TypeScript, Tailwind, shadcn/ui, Recharts, Cytoscape.js). |
| Shared libraries | `packages/*` | Configuration, event schemas, behavioral features, Kafka, database, Redis, observability and security primitives. |
| Offline ML | `ml/*` | Datasets, training, evaluation (including decision quality and safety metrics), experiments tracked in MLflow. |

## 4. Data flow

```mermaid
flowchart LR
    agent[Agent<br/>collect + normalize] -->|HTTPS batches| ingest[Ingestion API<br/>validate + enqueue]
    ingest -->|"adis.{system,auth,network}.events"| normalizer[Normalizer<br/>normalize, dedupe, store]
    normalizer --> pg[(Supabase PostgreSQL<br/>source of truth)]
    normalizer -->|adis.security.events| features[Feature generator<br/>rolling windows, vectors]
    features --> pg
    features -->|adis.features| detector[Detector<br/>anomaly, score]
    detector -->|adis.anomalies| immune[Immune engine<br/>recognition + memory]
    immune -->|adis.threats| response[Response engine<br/>policy + DRY_RUN guard]
    response -->|adis.responses| api[API<br/>REST + WebSocket]
    detector -.->|adis.anomalies| api
    immune -.->|adis.threats| api
    immune <--> redis[(Redis<br/>fast memory lookup)]
    detector --> pg
    immune --> pg
    response -->|decisions + audit| pg
    pg --> api
    api --> ui[Dashboard]
    normalizer & features & detector & immune & response -.->|failures| dlq[(adis.deadletter)]
```

Every edge labelled with a topic is Kafka (see §5, *Event transport*). Agents never hold
Kafka credentials: they reach Kafka only through the ingestion API.

The diagram is the target. As of Phase 4, the immune engine consumes `adis.anomalies`
and writes threats, threat lineage, recommendations and their eligibility verdicts to
PostgreSQL. The response engine reads authoritative recommendations from PostgreSQL, not
from Kafka (OD-33, decided), and writes responses, their records and the audit log
there. Neither publishes anything yet: no `adis.threats` records and no records on
`adis.responses` (OD-35). Since Phase 5 the immune engine also fingerprints each
threat's opening behavior, looks up immune memory for every new decision and learns it in
the background from PostgreSQL ([IMMUNE_MEMORY.md](IMMUNE_MEMORY.md)); Redis serves only
as the optional memory cache (`IMMUNE_MEMORY_CACHE_ENABLED`), and the response engine
does not use it.

### Objective-to-component mapping

| # | Objective | Owner |
|---|---|---|
| 1 | Collect security telemetry | `apps/agent` |
| 2 | Normalize security events | `packages/events.canonical` (versioned canonical schema, [EVENT_SCHEMA.md](EVENT_SCHEMA.md)); at the edge in `apps/agent`, server-side in `apps/normalizer` ([NORMALIZER.md](NORMALIZER.md)) |
| 3 | Stream events through Kafka | `packages/kafka` |
| 4 | Extract behavioral features | `packages/features` (definitions, functions and rolling state, [FEATURES.md](FEATURES.md)), run online by `apps/feature_generator` ([FEATURE_GENERATOR.md](FEATURE_GENERATOR.md)) and offline by `ml/training` |
| 5 | Detect anomalies | `apps/detector`, models from `ml/training` |
| 6 | Calculate threat scores | `apps/detector` |
| 7 | Recognize previously observed threats | `apps/immune_engine` (lookup per decision), `packages/immune_memory` (behavior fingerprints and `recognition-v1`, [IMMUNE_MEMORY.md](IMMUNE_MEMORY.md)) |
| 8 | Learn defensive policies | `ml/training`; offline environment `ml/rl` ([REINFORCEMENT_LEARNING.md](REINFORCEMENT_LEARNING.md)); recommendation-only DQN `packages/dqn`, `ml/training/dqn` ([DQN.md](DQN.md)) |
| 9 | Select defensive responses | `apps/immune_engine` recommends (rule policy, authoritative); `apps/response_engine` validates, gates, executes in the lab only, verifies and rolls back ([RESPONSE_ENGINE.md](RESPONSE_ENGINE.md)) |
| 10 | Store immune memory | `packages/database` (truth: fingerprints, append-only encounters, revisioned aggregates), `packages/redis` (cache), `apps/immune_engine` (learner), `packages/immune_memory` (rules) ([IMMUNE_MEMORY.md](IMMUNE_MEMORY.md)) |
| 11 | Realtime dashboard | `apps/api`, `frontend` |
| 12 | Measure decision quality and safety | `ml/evaluation` (rule-versus-DQN policy evaluation and acceptance gates: `ml/evaluation/policies`, [POLICY_EVALUATION.md](POLICY_EVALUATION.md)), decision records in `packages/database`, every response's gate report, verification and audit trail (`adis.audit_log`) |

## 5. Sources of truth

| Store | Role | Never used for |
|---|---|---|
| Supabase PostgreSQL | **Source of truth**: events of record, threats, immune memory, decisions, audit log | n/a |
| Redis | Caching, fast immune-memory lookup, transient state, rate counters | Anything that must survive a flush |
| Kafka | Event transport between services | Permanent storage or queries |
| Supabase Storage / MLflow | Model artifacts and experiment tracking | Operational data |

Consequences: Redis runs without persistence in the local stack. Anything read from Redis
must be reconstructible from PostgreSQL.

### Database access (`packages/database`)

- **Driver.** Backend services use SQLAlchemy 2 async with asyncpg over a PostgreSQL
  connection. Business logic depends on sessions and repositories, never on the Supabase
  Python SDK. Model Storage uses a separate authenticated HTTP adapter.
- **`adis` schema.** All ADIS tables and the Alembic version table live in the `adis`
  schema, which is not exposed through Supabase's Data API. Supabase exposes `public`
  to anon-key holders, with default grants on new tables, so a private schema is the
  safe default.
- **Components:**
  - `Base`: declarative base with the schema, a constraint naming convention, and
    timezone-aware datetimes.
  - `create_database_engine`: the connection pool.
  - `create_session_factory`: sessions with `expire_on_commit=False`.
  - `Database`: owns the engine and sessions, the `transaction()` unit of work, the
    `provide_session` dependency, `health_check()` and `dispose()`.
  - `Repository[Model]`: never commits; the unit of work does.
- **Pooling.**
  - Direct connections and the Supavisor session pooler use a client-side queue pool
    with pre-ping and recycling.
  - The Supavisor transaction pooler (`DB_TRANSACTION_POOLER=true`) uses `NullPool` and
    pooler-safe prepared statements.
- **Migrations (OD-1, resolved).** Alembic (`alembic.ini`,
  `packages/database/migrations/`) owns the `adis` schema; autogenerate is restricted to
  it. `supabase/migrations/` holds only Supabase-platform SQL (RLS policies, storage
  buckets, auth hooks) applied with the Supabase CLI. Deploy order: Supabase migrations,
  then Alembic, then services.

Environment workflows (local, staging, production) are documented in
[DEVELOPMENT.md](DEVELOPMENT.md#database-supabase-postgresql).

### Stored data (`adis` schema)

The first schema revision creates two tables; the full reference is
[DATA_MODEL.md](DATA_MODEL.md):

- `agents` holds registered telemetry agents, with CHECK-constrained `os_type` and
  `status`.
- `security_events` holds one canonical event per row. The full event is kept as `jsonb`
  (authoritative), with an indexed projection (time, type, host, agent, addresses,
  ports, protocol).
  - Storage is idempotent on `event_id` (`ON CONFLICT DO NOTHING`), because Kafka
    delivery is at-least-once.
  - `agent_id` is linked only for registered agents, so spoofed ids never break
    ingestion.
- Indexing is deliberately small: seven secondary indexes, partial where columns are
  often NULL, plus a BRIN index on `received_at` for cheap retention. Retention is keyed
  on ingest time, which attackers cannot forge. Primary keys are time-ordered UUIDv7.
- Row-level security is enabled without policies, so only the owning role can access
  the tables.

### Ingestion API (`apps/api`)

The entry point for telemetry; the full reference is [API.md](API.md).

- **Endpoints.** `POST /api/v1/events` and `/api/v1/events/batch` validate canonical
  events with the canonical codec, and `GET /health` and `/ready` are the probes.
  OpenAPI is generated automatically.
- **Request path.** It only authenticates (per-client bearer tokens), bounds the body,
  validates, charges the rate limit and enqueues. There is no ML inference or storage in
  the request.
  - `202` is returned once Kafka acknowledged the events (`acks=all`), bounded by
    `API_PUBLISH_TIMEOUT_SECONDS`.
  - Batches are partially accepted, with per-index rejections. Retries are safe because
    ingestion is idempotent on `event_id`.
- **Trust boundary.**
  - The server overwrites `received_at`, which retention depends on.
  - Records carry `adis-ingest-client` and `adis-request-id` provenance headers.
  - Events without a `trace_id` join the request's trace.
- **Rate limiting.** A `RateLimiter` protocol charges per event and per client: an
  in-process token bucket, or (`API_RATE_LIMIT_BACKEND=redis`) one budget shared by every
  replica in Redis, falling back to the process when Redis fails (OD-17).
- **Host-bound tokens (OD-34).** A client listed in `API_INGEST_CLIENT_HOSTS` may only
  submit events for its configured hosts (`422 host_mismatch`), and staging and
  production refuse to start with an unlisted `agent-<uuid>` client. `host_id` keys
  everything downstream, so an unrestricted token could drive threats and recommendations
  against any host.
- **Agent-bound tokens.** A client id `agent-<uuid>` may only submit that agent's
  events (OD-16, OD-20).
- **Start-up and overload.** Kafka is connected in the background with retries, so the
  API survives a broker that is down at start-up (`503` meanwhile). Concurrency is
  capped (`API_MAX_CONCURRENT_REQUESTS`).
- **Dependencies.** Only `AppSettings`, `KafkaSettings` and `ApiSettings`: the API holds
  no database or Supabase credentials.

### Endpoint agent (`apps/agent`)

Defensive telemetry collection on hosts the operator owns; the full reference is
[AGENT.md](AGENT.md).

- **Pipeline.** Collectors submit canonical events to a durable local spool. A single
  batcher drains the spool to `POST /api/v1/events/batch`; collectors never send
  telemetry themselves. Since 2026-10-19 the collectors cover the four Phase 1 data types
  of the specification (OD-39): system logs (log files, Windows Event Log, a syslog
  receiver), network flows (PCAP files, live capture, NetFlow/IPFIX via GoFlow2), system
  calls (auditd log, eBPF tracer output → call sequences) and user behavior (session
  vectors from the Windows Security log and from sshd/PAM). The authentication and
  network-flow simulators remain for development.
- **Delivery.** Events are delivered at least once, and none is lost silently.
  - The spool is SQLite (WAL, `synchronous=FULL`) with a hard capacity. When it is full,
    collectors get backpressure instead of events being evicted.
  - Read positions are committed in the same transaction as the events.
  - Events leave the spool only when acknowledged. Permanent rejections go to a counted
    quarantine.
  - Retries use exponential backoff with jitter. Log events have deterministic ids, so
    re-reads deduplicate.
- **Identity.** A random UUID is persisted once in the data directory and never
  regenerated over a corrupt file. At every start the agent announces itself with an
  idempotent `system.agent_registered` event before sending telemetry. The normalizer
  keeps `adis.agents` current from these events (OD-18).
- **Data at rest.** The data directory is private: `0700`/`0600` on POSIX, an explicit
  ACL (owner and `SYSTEM` only) on Windows. Queued events are encrypted with AES-256-GCM,
  the key wrapped by DPAPI on Windows. A corrupt spool, or one the key cannot open, is
  set aside and replaced instead of stopping the agent (OD-19).
- **Boundaries.**
  - No host changes. Privileged sources stay outside the agent: the operator installs
    audit rules or runs the eBPF tracer, grants "Event Log Readers", installs Npcap or
    libpcap; the agent only reads the result. Live capture needs an explicitly named
    interface and `AGENT_LIVE_CAPTURE_AUTHORIZED=true`, captures headers only and keeps
    promiscuous mode off unless lab networks are named. Listeners (syslog, NetFlow) bind
    one address, loopback unless explicitly allowed, and accept only listed senders or
    exporters.
  - Log lines are redacted before they leave the host; secret-looking event fields are
    dropped; names typed for nonexistent accounts are withheld; command-line arguments of
    processes are never collected.
  - Simulators emit only private and documentation addresses, labelled as simulated,
    and are refused outside `development`/`test`.
  - Outside development the server URL must be https.
- **Dependencies.** `AppSettings` and `AgentSettings`, `packages/events` (canonical
  codec) and `packages/observability`. The agent holds only its ingest token: no Kafka,
  database or Supabase credentials.

### Normalization pipeline (`apps/normalizer`)

The only path from accepted telemetry to detection and storage; the full reference is
[NORMALIZER.md](NORMALIZER.md).

- **Topics.** The normalizer consumes the accepted-telemetry topics
  (`adis.{system,auth,network}.events`) and publishes one normalized stream,
  `adis.security.events`, with every category, keyed by `host_id`. Invalid records go to
  `adis.deadletter`.
- **Normalization.** Envelope-carried fields are filled in. Epoch and RFC 2822
  timestamps, IP address forms, numeric ports and protocol aliases are rewritten. Then the
  canonical schema validates strictly. Unknown values are rejected, never guessed.
  Ingestion metadata goes under the reserved `metadata.adis_ingestion`.
- **One transaction per batch.** Rows are inserted with `ON CONFLICT (event_id) DO
  NOTHING`. Only the newly inserted events are published, and the transaction commits
  after the broker acknowledged them. Kafka offsets are committed only after that.
  - A stored row implies a published event, so duplicates (resubmissions, redeliveries,
    replays) create neither rows nor publications.
  - A failed publish rolls back, so nothing is lost.
  - Output is at-least-once and rows are exactly-once.
- **Failure policy.** Outages (database, broker) are retried until they recover, so valid
  events are never dead-lettered because of an outage. Other failures split the batch,
  and an event that fails `NORMALIZER_MAX_ATTEMPTS` times alone is dead-lettered with a
  value-free reason. Kafka unreachable at start-up is retried too.
- **Integrity.** A repeated `event_id` with different content is dead-lettered as a
  conflict, never silently dropped (OD-20). Timestamps far in the future are flagged in
  `metadata.adis_ingestion` (`timestamp_skew_seconds`).
- **Agent registry.** Registration events upsert `adis.agents` in the batch's
  transaction; reporting agents' `last_seen` moves forward (OD-18).
- **Batch consumer.** `packages.kafka.KafkaBatchConsumer` hands each poll to one handler
  call and commits the polled offsets only after it returns, once per partition. A
  rebalance-refused commit is logged, not raised; assignments and revocations are
  logged.
- **Health and metrics.** `/health`, `/ready` and `/metrics` on a small asyncio listener
  (`packages.observability.health_server`), no web framework (OD-22).
- **Dependencies.** `AppSettings`, `KafkaSettings`, `DatabaseSettings` and
  `NormalizerSettings`: it needs no Supabase API keys.

### Canonical security events (`packages/events/canonical`)

All telemetry is normalized into one versioned canonical schema before detection
(full reference: [EVENT_SCHEMA.md](EVENT_SCHEMA.md)):

- **Five categories.** `SystemEvent`, `AuthenticationEvent`, `NetworkFlowEvent`,
  `ProcessEvent` and `SecurityEvent` are discriminated by `category`. `event_type` is
  prefixed by the category.
- **Shared base.** `event_id`, `schema_version`, UTC `timestamp`/`received_at`,
  `source_type`/`source_name`, `host_id`, `agent_id`, `severity_hint`, `trace_id`.
  Network, authentication and process context are composed per category, and
  vendor-specific data goes in a bounded, JSON-only `metadata` object with credential
  keys redacted.
- **Strict versus observed values.**
  - Controlled values (identifiers, enums, IPs, ports, timestamps) are validated strictly.
  - Attacker-influenced strings (usernames, process names, paths) are made storable and
    truncated but never rejected, so crafted values cannot suppress events.
- **Transport.** A canonical event travels as the payload of an `EventEnvelope`.
  `to_envelope`/`from_envelope` keep `event_id`, `event_type`, `timestamp` and
  `trace_id` identical, and `event_version` is the schema's major version.
  `telemetry_topic(category)` routes accepted system, process and security-tool events
  to `system_logs`, authentication to `auth_events` and network to
  `network_flows`. The normalizer publishes all of them, normalized, to
  `adis.security.events`.
- **Versioning.** `MAJOR.MINOR` with one module per major version (`v1.py`). Minor
  versions are additive and deployed consumers-first; major versions coexist during
  migration. A committed JSON Schema snapshot makes every contract change an explicit
  decision.

### Behavioral features (`packages/features`)

Detection starts from per-host feature vectors (full reference:
[FEATURES.md](FEATURES.md)):

- **One implementation.** The online detector and offline training must compute features
  with the same code, otherwise models score values they were never trained on. `ml`
  cannot import `apps`, so features are a shared package.
- **Definitions.** Each feature is a `FeatureSpec`: name, type, description, aggregation
  window, default behavior (`zero_when_empty` or `always_defined`), unit, source
  categories and bounds. Feature set 1.0 has 14 features (logins, source addresses,
  destination ports, connections, bytes, processes, event rate, hour and day). A
  `FeatureVector` holds all of them, each one required.
- **Pure functions.** One function per feature, independent and reusable. Each reads events
  only through `window_events`, and nothing reads the wall clock.
- **No future-data leakage.** Features are computed as of an `ObservationPoint`
  `(host_id, as_of, known_at)`:
  - An event counts when its event time, `min(timestamp, received_at)`, lies in
    `(as_of - window, as_of]`, it was received by `known_at`, and it concerns the host.
  - Each `event_id` counts once.
  - `ObservationPoint.for_event` gives an event's online observation, and a test proves
    that replaying stored history reproduces online vectors.
- **Versioning.** `FEATURE_SET_VERSION` travels in every vector. Windows are part of the
  contract, not settings. The 1.0 contract is pinned by a test.

### Streaming feature generation (`apps/feature_generator`)

The path from normalized events to detection; the full reference is
[FEATURE_GENERATOR.md](FEATURE_GENERATOR.md).

- **Topics and storage.** The feature generator consumes `adis.security.events`. It
  publishes one `EventFeatureVector` per event and feature schema version to
  `adis.features`, keyed by `host_id`, and stores it in `adis.feature_vectors`, in one
  transaction per batch (a row implies a publication).
- **Rolling statistics.** `packages.features.HostFeatureState` keeps sliding 1- and
  5-minute aggregates per host. Each event enters and leaves each window once.
  Out-of-order observations are recomputed exactly from the retained events. Results
  are identical to `extract_feature_vector`.
- **State location (OD-28).** The state is in process: Kafka keys the input by
  `host_id`, so each host has one owner. It is rebuilt from `security_events` (the source
  of truth) when a host is first seen, after a restart or rebalance, or when an older
  event needs more history. Redis is not used.
- **Time-window correctness (OD-24).** An event is scored once its partition has
  delivered an event received `FEATURE_GENERATOR_ALLOWED_LATENESS_SECONDS` later, or once
  the partition has been quiet that long. Kafka offsets are committed only up to the
  first unscored event (`KafkaBatchConsumer` handlers may return commit positions).
  Events later than the lateness are counted.
- **Determinism.** Vector ids are name-based UUIDs of `(version, event_id)`, and
  inserts are idempotent. Replays recompute identical vectors. A differing recomputation
  is counted as a conflict, and the stored vector is kept.
- **Missing values.** Nothing is imputed. Empty windows give spec defaults, missing
  attributes are skipped, events without a host get no vector, and missing history is
  loaded, never guessed.
- **Dependencies.** `AppSettings`, `KafkaSettings`, `DatabaseSettings` and
  `FeatureGeneratorSettings`: no Supabase API keys, no Redis.

### Isolation Forest detection (Step 2.3)

The implemented path is `adis.features` → `apps/detector` → per-model scores on
`adis.detector.scores` (`detector.isolation_forest_scored`, version 1; until the
pre-Phase-3 remediation they shared `adis.anomalies`). Every vector gets a score; this
is not a fused threat assessment. Full reference: [ISOLATION_FOREST.md](ISOLATION_FOREST.md).

- `packages/detection` holds shared preprocessing, inference, result models,
  normalization and artifact I/O. `ml/training` fits models and `ml/evaluation`
  measures them; services import no training modules.
- Training reads `FeatureVectorRepository.find_vectors` through a bounded, read-only
  repeatable-read snapshot. It recovers `known_at` from the source event's receipt,
  rejecting orphaned/inconsistent rows. It does not extract features from raw events.
- Explicit chronological cutoffs, receipt cutoffs and a minimum 5-minute embargo
  prevent shared feature windows between training, validation and test.
- The detector loads one explicit immutable model version at startup, validates its
  schema and dependency metadata and keeps it in its service instance. Inference
  runs off the event loop. A missing/corrupt model prevents consumption.
- Input errors are dead-lettered; model failures stop the worker with uncommitted
  offsets. Publications retry broker outages; successful scores have deterministic
  ids for at-least-once downstream deduplication.
- No new database tables. Per-model score history is not persisted in this step;
  retained canonical vectors are the source for recomputation. Kafka scores expire
  under the existing retention policy.
- The minimal `ArtifactStore` interface has exact-version reads and immutable writes.
  `LocalArtifactStore` uses `MODEL_LOCAL_CACHE` for explicit offline workflows.
  Step 2.4 supplies the authoritative registry and private Supabase Storage integration.
- `/health`, `/ready` (model loaded and Kafka reachable), `/metrics` use the existing
  health server and a per-instance Prometheus registry, on port 9104 by default.

### Model Registry (Step 2.4)

One generic `packages/model_registry` service manages all model families through
`ModelVersionRepository`. `adis.model_versions` stores immutable identity, artifact
SHA-256, feature/preprocessing versions, dataset/timing, parameters, evaluation and
lifecycle. `adis.model_version_events` journals each committed change with actor/reason.
Isolation Forest and Autoencoder have runtime validators; future families add adapters
to this same registry. Each family has its own explicitly active version.

Training → Candidate → Active → Retired is explicit. Training never activates.
Activation and rollback validate the artifact, serialize the entire family using a
transaction-scoped advisory lock, and retire/promote atomically. A partial unique index
permits at most one active row per family, across names. Zero active versions fails
runtime selection. Database triggers protect sealed metadata and append-only history.

Runtime resolves the active family/name in PostgreSQL, downloads its deterministic
versioned object from private `adis-models`, checks the independent whole-bundle SHA-256,
then validates feature schema, preprocessing, dependencies and estimator metadata before
loading. Restrictive Storage RLS excludes client roles; only the backend holds credentials.
Workers cache the verified startup model. Restart workers after activation or rollback;
scores retain the registry UUID actually used. No arbitrary or local fallback is chosen.
See [MODEL_REGISTRY.md](MODEL_REGISTRY.md) for commands and partial-failure recovery.

### Statistical detection (Step 2.5)

`packages/statistical` scores the 12 windowed numeric features against recent history
of the same host/schema; cyclic calendar coordinates are excluded. A bounded sample of
non-overlapping feature windows provides mean/stddev with configurable scale floors.
Absolute deviations map deterministically to 0..1; the maximum feature score is the
independent statistical score. Insufficient history returns explicit abstention metadata.

`DatabaseBaselineSource` reads existing feature vectors and source-event provenance in
one read-only repeatable-read PostgreSQL snapshot. Eligibility uses both historical
event time and strictly earlier knowledge time, with a five-minute current-window gap.
It waits for feature publication's database commit before scoring. PostgreSQL remains
authoritative; no Redis state, new table, trained artifact or second model registry.

`apps.detector --statistical` shares the existing worker/pipeline lifecycle via an async
runtime interface, with separate consumer group and health port. It emits
`detector.statistical_scored` on `adis.detector.scores`; Isolation Forest keeps its
existing event contract and registry workflow. They do not combine scores. See
[STATISTICAL_DETECTOR.md](STATISTICAL_DETECTOR.md) for math, replay/retention limits,
database failure behavior and bounded explanations. Step 2.7 consumes this same public result contract.

### Autoencoder detection (Step 2.6)

`packages/autoencoder` implements schema-validated log/standard preprocessing, a small
PyTorch dense Autoencoder and normalized reconstruction scores. The existing cyclic
calendar encoding yields 16 inputs. Default architecture is 16→32→16→4→16→32→16, with
configurable hidden/bottleneck dimensions, ReLU hidden activations and linear output.

Offline `ml/training/autoencoder.py` reuses the existing bounded feature source and
chronological purged split. A mandatory normal-data policy selects externally labeled
normals or an explicit reviewed host/time cohort. Only normal training fits scaler and
weights; normal validation drives early stopping and calibration. Best validation
weights are checkpointed/restored. Test data is used only for fixed-model evaluation.
Raw per-row error is mean squared normalized reconstruction error. The normal-validation
quantile gives a versioned threshold; `error/(error+threshold)` produces a finite 0..1
score, with 0.5 at that threshold. Missing labels never become invented ground truth.

The single Model Registry stores AE candidates and explicit deployments in existing
tables/private Storage. Artifacts contain a JSON manifest and restricted-loaded CPU
`state_dict`; existing whole-bundle checksums, plus internal weight checksums and strict
schema/scaler/architecture validation, guard loading. No new migrations or registry.

`apps.detector --autoencoder` loads/caches an active AE once and emits independent
`detector.autoencoder_scored` v1 events. Its group/port are separate from IF/statistics;
all three workers can consume the same feature. CPU is default, explicit CUDA failures
are errors, and no training runs online. See [AUTOENCODER.md](AUTOENCODER.md) for
calibration interpretation, operational commands, evaluation and limitations. Step 2.7
adds an authoritative fusion worker while preserving this independent mode.

### Anomaly fusion and durable results (Step 2.7)

`apps.detector --fusion` consumes canonical feature records on its own group and calls
the existing public IF, AE and statistical runtimes. `packages/fusion` validates their
scores, common lineage and loaded versions, then computes a versioned weighted mean.
Central defaults are IF 0.4, AE 0.4, statistics 0.2. Every weight is nonnegative and
finite; the sum must equal 1 within 1e-9. All output scores remain in 0..1.

Strict availability is the default. Explicit degraded mode renormalizes available
positive weights, records null missing scores, missing detector names/reasons and
effective weights, and sets `degraded=true`. Statistical warm-up is abstention.
No usable positive weight fails; invalid result lineage/scores and artifact corruption
never silently disappear. Bounded reason codes explain high contributors and agreement.
No scientific confidence or response decision is invented.

Alembic `d8f7a6b5c4e3` adds private `adis.anomaly_results`, with foreign keys to the
source event/vector, bounded score constraints, immutable evidence and unique
`(feature_vector_id, fusion_version)`. Fusion versions contain a policy SHA-256;
results record exact model registry IDs, statistical policy/baseline fingerprints,
component snapshots, configured/effective weights and original trace metadata.

Order: verify committed canonical source → infer/fuse → commit complete result with
pending delivery → publish its saved envelope → commit delivery receipt → allow input
offset commit. The first committed result wins across retries/concurrent workers.
The row doubles as the outbox: bounded scans on normal/idle polls recover pending
publications across policy changes and input retention. Replays never replace the
saved evidence. Kafka is at least once; duplicates retain identical envelopes/IDs.

Final events are `detector.anomaly_fused` on `adis.anomalies`, keyed by host: version 2
under the default `weighted-mean-v3`, which adds a detection level (low 0.3, medium 0.5,
high 0.7, critical 0.9) under thresholds adapted to the host (pentra.pdf §3 step 4,
OD-40), version 1 for earlier algorithms. It is the only event type published there,
and the only detection output later stages may consume. Component events go to the
diagnostic `adis.detector.scores`. Under the default strict policy statistical warm-up
is an expected abstention: a new host is fused from IF and AE and flagged `degraded`
with `STATISTICAL_WARMUP`. The three detectors and the host's score history are read
concurrently per vector (p95 about 100 ms at light load).
Database/Kafka outages (including during the statistical history read) are retried with
a bounded budget before anything is saved, never turned into degraded results; after the
budget the worker exits uncommitted. Inputs that can never be scored (a source that never
commits, integrity failures) are quarantined to `adis.deadletter`; genuine model/storage
failures stop with uncommitted input. Port 9107 exposes health/readiness and
bounded-label metrics; the compose `app` profile runs the worker as `fusion`.
See [FUSION.md](FUSION.md) for the failure classification, version/replay semantics,
retention ordering, evidence schema and limits.

### Immune engine runtime (Phase 3)

`python -m apps.immune_engine run` consumes `adis.anomalies` on its own group
([IMMUNE_ENGINE.md](IMMUNE_ENGINE.md)). The intake (`packages/immune`) accepts only
`detector.anomaly_fused` v1 or v2 (with a detection level) whose identity matches its
payload; component scores and
malformed records are dead-lettered. Each accepted anomaly is verified against its
stored `anomaly_results` row, or quarantined. Then, in one transaction under a per-host
advisory lock:

1. the anomaly opens or joins a threat, or relates to none below
   `IMMUNE_THREAT_MIN_SCORE` (`threat_anomalies` records the relation);
2. the rule policy (`packages/response`) records the authoritative recommendation, with
   every input and its source;
3. an explicitly activated DQN records a shadow recommendation with the operator gates it
   would violate.

Alembic `9c4e2b7a1d35` adds the append-only `threat_anomalies`, `policy_decisions` and
`cluster_noise` tables. Delivery is at least once and idempotent: offsets are committed
after the transaction or the dead letter, and unique keys make replays no-ops. Database
and broker outages are retried within a budget, then the worker stops uncommitted.
Port 9108 serves health, readiness and metrics; the compose `app` profile runs the
worker as `immune-engine`. Nothing is executed.

### Operator control plane (`apps/operator_api/control.py`, `apps/control_worker`)

The console can connect monitored networks, train detectors and baselines, change the
active model and start, stop or restart pipeline services. As in Phase 4, *recording* and
*executing* are separate processes:

```text
browser (admin) → operator API: validate, require control:manage, record the job and an
                  audit entry (adis.control_jobs, adis.audit_log) — executes nothing
control worker  → claims jobs (FOR UPDATE SKIP LOCKED), re-validates them, runs them
  (on the host)   (training/registry commands in the fusion image; docker compose for an
                  allowlist of services; agent processes for sensors), streams output
                  back, records the outcome and audit entries
```

Request columns of a job are immutable and finished jobs are final (trigger
`guard_control_jobs`); network profiles hold collector settings only, never a credential;
the worker keeps its ingest token in its own environment. The worker never starts the
response engine unless `.env` has `DRY_RUN=true` and lab mode off. Live capture needs an
explicit authorization confirmation per network and Npcap/libpcap on the sensor host.
Details: [CONTROL_PLANE.md](CONTROL_PLANE.md).

**Workspaces** (`packages/workspaces`, migration `e8c41f7a2d63`). Each network belongs to a
workspace: an operator's personal one, a team's, or the lab (telemetry no network claims).
A network's sensor speaks with an agent id fixed at registration; trigger
`assign_event_network` stamps `security_events.network_id` from the agent on insert, and
detections, threats and responses follow their event. The operator API scopes every read
to the request's workspace (`X-ADIS-Workspace`, else the caller's personal one) after
checking membership. The pipeline, models and immune memory remain shared.

### Event transport (`packages/events`, `packages/kafka`)

- **Envelope.** Every event is an immutable `EventEnvelope` (`packages/events`):
  `event_id`, `event_version`, `event_type`, `timestamp` (UTC), `producer`, `trace_id`
  (W3C format, copied into derived events), and a JSON-object `payload`. It is
  transport-independent, so the API's WebSocket stream can reuse it. Records are UTF-8
  JSON; headers mirror the metadata.
- **Topics.** There is a fixed catalogue (`packages.kafka.Topic`):
  - three accepted-telemetry topics (`adis.{system,auth,network}.events`,
    `RAW_TELEMETRY_TOPICS`);
  - the normalized stream `adis.security.events` (`NORMALIZED_EVENTS_TOPIC`);
  - per-event feature vectors, `adis.features` (`FEATURE_VECTORS_TOPIC`);
  - diagnostic per-detector component scores, `adis.detector.scores`
    (`DETECTOR_SCORES_TOPIC`), consumed by no decision-making stage;
  - one topic per later pipeline stage (`adis.anomalies`, final fused results only,
    `FINAL_ANOMALIES_TOPIC`; `adis.threats`, `adis.responses`);
  - `adis.deadletter`.
  - Broker auto-creation is disabled. `scripts/kafka_create_topics.py` creates missing
    topics from `KAFKA_TOPIC_*` settings and never alters existing ones.
- **Producer.** `acks=all`, idempotent, with bounded retries and jitter for transient
  errors. Partition keys, such as a host id, preserve per-entity ordering.
- **Consumer.**
  - Manual commits, sequential processing per partition, **at-least-once** delivery.
    Handlers must be idempotent and deduplicate by `event_id`.
  - Transient handler failures are retried; `NonRetriableError` is not.
  - Graceful stop finishes the record in progress and leaves uncommitted records to the
    next group member.
  - `KafkaBatchConsumer` is the batch variant. It hands each poll to one handler call
    and commits only after the handler returns; retries and dead-lettering are the
    handler's job. The normalizer uses it to process a batch in one transaction.
- **Dead letters.** Undecodable records, non-retriable failures and exhausted retries go
  to `adis.deadletter`:
  - Value and key are copied byte for byte. Failure context goes in `adis-dlq-*` headers
    (original topic, partition and offset; consumer group; error type and message;
    attempts; time).
  - The original offset is committed only after the dead-letter write succeeds, so
    records are never lost.
  - Replay means re-publishing value and key to the original topic; the tooling is still
    to come.
- **Security.** `PLAINTEXT`, `SSL` (system trust store), `SASL_PLAINTEXT` and `SASL_SSL`
  (`KAFKA_SASL_MECHANISM` PLAIN or SCRAM-SHA-256/512, with `KAFKA_SASL_USERNAME` and the
  secret `KAFKA_SASL_PASSWORD`) are supported. Production requires `SSL` or `SASL_SSL`
  (OD-5, OD-10).

## 6. Safety architecture

- `DRY_RUN=true` is the default in every environment. In dry-run the response engine
  records the action it *would* take, together with its inputs, and executes nothing.
- Network- or host-changing actions (blocking addresses, isolating machines, firewall
  changes, honeypot orchestration) may only target an explicitly configured, isolated
  laboratory environment: `RESPONSE_LAB_MODE=true` (refused in production) and an exact
  allowlist of lab host ids, `RESPONSE_LAB_TARGETS` (no wildcard, pattern or subnet;
  empty by default). OD-6 is resolved by these settings.
- **One central safety gate** (`packages/execution/safety.py`) decides every mutation
  outside ADIS: the action enabled (by the configuration in force), the target valid,
  the eligibility verdict, a fresh recommendation, preconditions, lab mode, the
  allowlist, authorization, a human approval where required, the claim, and `DRY_RUN`.
  Lab adapters refuse to mutate without a permit that only the gate can mint. A fresh
  deployment fails five gates on any containment. See
  [RESPONSE_ENGINE.md](RESPONSE_ENGINE.md) §5.
- Every automated decision is persisted with its inputs, scores, selected action, dry-run
  flag and outcome, so its quality and safety can be measured (objective 12).
- **Policy is separate from execution.** The deterministic baseline policy
  (`packages/response`, [RESPONSE_POLICY.md](RESPONSE_POLICY.md)) is a pure library.
  It returns recommendations (`execution="recommendation_only"`, disruptive decisions
  flagged) and imports nothing that could act; a test enforces this. It was built ahead
  of Phase 3 at the owner's request. The immune engine records its recommendations as
  authoritative decisions (`adis.policy_decisions`, `execution = 'recommendation_only'`
  by CHECK). The Phase 4 response engine (`apps/response_engine`) acts on them only
  through the central safety gate above; it never makes a decision of its own and never
  reads a shadow DQN decision.
- **Learned policies only recommend, and only in shadow.** The DQN (`packages/dqn`,
  [DQN.md](DQN.md)) returns recommendations with Q-values. Its artifact cannot declare
  an execution mode other than `recommendation_only`, and it imports nothing that can
  act. Training only seals it. It becomes a candidate only by passing configurable
  acceptance gates against the rule policy
  ([POLICY_EVALUATION.md](POLICY_EVALUATION.md)), and nothing under `ml/` activates a
  model. Only the immune engine loads it, only with `IMMUNE_DQN_ENABLED=true`, and only
  an explicitly activated version. Its decisions are stored with `role = 'shadow'` (a
  CHECK forbids an authoritative DQN) and with the operator gates they would violate
  (`packages/response/gates.py`). All of this is enforced by tests.
- **Learning is offline.** The reinforcement-learning environment (`ml/rl`,
  [REINFORCEMENT_LEARNING.md](REINFORCEMENT_LEARNING.md)) only accepts simulated or
  historical episode sources and scores action labels; it cannot execute anything,
  imports nothing that reaches Kafka, a database or the network, and no service imports
  it (all enforced by tests). No agent is ever trained through actions on a real
  system.

## 7. Security architecture

| Concern | Approach |
|---|---|
| Authentication | Ingestion clients (agents): per-client bearer tokens (`API_INGEST_TOKENS`, digests only in memory; agents send `AGENT_TOKEN` over https outside development; OD-16). Dashboard users: Supabase Auth, the API validating JWTs against `JWT_ISSUER` / `JWT_AUDIENCE` (to come). |
| Authorization | Roles viewer / analyst / admin and their permissions (`packages/security/authorization.py`), enforced for every response command: approving (isolation: admin only), rejecting, cancelling, rolling back, acknowledging alerts. Operators come from `RESPONSE_OPERATORS` until Phase 6 (API and dashboard) binds them to Supabase Auth; no operator role can execute. |
| Input validation | Pydantic v2 models at every boundary: HTTP, Kafka and configuration. |
| Rate limiting | Per-client event budgets behind the `RateLimiter` protocol: in-process token bucket, or Redis fixed windows shared by every replica with an in-process fallback (OD-17). |
| Audit | Append-only `adis.audit_log` in PostgreSQL: every response decision and state change with its actor, lineage, states before and after, redacted metadata and configuration version, written in the change's transaction; triggers refuse updates and deletions (except an explicit retention transaction). |
| Secrets | Environment only, typed `SecretStr`, never logged (see §8). |
| Least privilege | Each service loads only the configuration sections, and therefore the secrets, it needs. The service role key never reaches the frontend. ADIS tables are not exposed through the Supabase Data API. A dedicated database role is still to come (OD-11). |
| Local exposure | Compose binds every port to `127.0.0.1` and has no default passwords. |

## 8. Configuration

Centralized in **`packages/config`** (Pydantic Settings). This package is an addition to the
structure listed in CLAUDE.md, justified by CLAUDE.md's own requirement for centralized
configuration. It has no dependency on other `packages/*`.

- Configuration is split into sections: `AppSettings`, `SupabaseSettings`,
  `DatabaseSettings`, `RedisSettings`, `KafkaSettings`, `AuthSettings`,
  `ModelStorageSettings`, `ApiSettings`, `AgentSettings`, `NormalizerSettings`. Services compose sections by multiple inheritance and call
  `load_settings(...)` once at start-up, then inject the result.
- Secrets have no defaults. Non-sensitive, environment-specific values may carry a
  `DEV_DEFAULT` that applies only when `APP_ENV` is `development` or `test`. In `staging`
  and `production` they must be explicit, so misconfiguration fails at start-up rather
  than at first use.
- Validation errors never contain input values. `load_settings` converts them into a
  `ConfigurationError` that is safe to log.

The full variable reference is in [DEVELOPMENT.md](DEVELOPMENT.md#configuration).

## 9. Observability

- **Structured logs** (`packages/observability`). JSON lines on stdout with a fixed schema:
  - `timestamp`, `level`, `service`, `environment`, `message`, `request_id`, `trace_id`,
    `event_id`, `host_id`, `threat_id`, `action`, `latency_ms` (`null` when unknown),
    then `logger` and extra fields.
  - `level` is the log severity that CLAUDE.md calls *severity*. A threat's severity, when
    it exists, will be a separate domain field such as `threat_severity`.
- **Correlation context.** Ids live in `contextvars` and are bound with `log_context()`.
  - `RequestContextMiddleware` (pure ASGI, used with FastAPI) binds `request_id` (a safe
    client `X-Request-ID`, or generated) and `trace_id` (from W3C `traceparent`, or new).
    It returns both as response headers and writes one access log per request.
  - `EventEnvelope` inherits the current `trace_id`. The Kafka consumer binds the
    envelope's `trace_id`/`event_id` around the handler, falling back to the
    `adis-trace-id` header for undecodable records.
  - Together these carry one trace from an HTTP request through every Kafka hop.
- **Secret redaction.** Every record is redacted by field name at any depth and scrubbed
  by value (auth headers, JWTs, PEM keys, URL credentials, `password=`-style pairs,
  Supabase secret keys). `SecretStr` values are never rendered, and headers and query
  strings are never logged. This is a safety net on top of the rule not to log secrets.
- **Metrics.** Prometheus metrics (`PROMETHEUS_ENABLED`) from the API (`/metrics` on
  its port) and the normalizer (`/metrics` on its health listener), each in its own
  registry (`packages.observability.metrics`, no global state). The local Prometheus
  scrapes the compose `app` profile's `api`, `normalizer`, `feature-generator` and
  `fusion`, and Grafana provisions the *ADIS ingestion pipeline* dashboard (ingestion,
  normalizer, feature generator and fusion rows; a unit test checks every panel query
  against the exported metrics). Alerting rules are still to come (Phase 7, hardening).
- **Event lifecycle.** With `LOG_EVENT_LIFECYCLE=true`, each event is logged when the API
  accepts it and when the normalizer stores it (or suppresses it as a duplicate), with
  `event_id` and `trace_id`; dead letters carry them too when they can be read.

## 10. Repository layout and dependency rules

```
apps/            deployable services (import packages/*, never each other)
  normalizer/    accepted telemetry → canonical, stored, adis.security.events (addition to CLAUDE.md structure)
  feature_generator/  adis.security.events → feature vectors in adis.feature_vectors and adis.features (addition to CLAUDE.md structure)
packages/        shared libraries (never import apps/*)
  config/        centralized configuration (addition to CLAUDE.md structure)
  database/      SQLAlchemy async access + Alembic migrations for the adis schema
  events/        EventEnvelope and the versioned canonical security event schema
  features/      behavioral feature definitions and extraction, shared by detector and training (addition to CLAUDE.md structure)
  detection/     shared model preprocessing, inference, normalization and artifacts (Step 2.3)
  model_registry/ generic lifecycle, private Storage, integrity and family validators (Step 2.4)
  statistical/   pure host deviation scoring and authoritative causal history (Step 2.5)
  autoencoder/   PyTorch network, fitted preprocessing, reconstruction/calibration and artifacts (Step 2.6)
  fusion/        validated weighted scoring, versioned evidence and durable result/outbox access (Step 2.7)
  clustering/    threat clustering: cluster-features-v1, DBSCAN runs, explanations, quality (Phase 3; addition to CLAUDE.md structure: shared by the immune engine and offline evaluation)
  threats/       threat contracts: statuses, severities, request/response schemas, cursors (Phase 3; addition to CLAUDE.md structure: shared by the repository, the immune engine and the API)
  dqn/           DQN contract, observation encoding, Q network, artifact and recommendation-only inference (Phase 3; loaded in shadow by the immune engine without ml/)
  immune/        Phase 2 → Phase 3 intake contract and policy-input context (Phase 3; addition to CLAUDE.md structure: pure, shared by the immune engine and its tests)
  response/      deterministic baseline response policy and operator gate checks: explainable recommendations only, no I/O (addition to CLAUDE.md structure: shared by the immune engine, the future response engine and offline policy evaluation, which cannot import apps/*)
  observability/ JSON logging, correlation context, redaction, request middleware
  kafka/         topics, producer, consumer, retries, dead letters (depends on events)
ml/              offline ML (may import packages/*; services load artifacts, not training code); ml/rl: offline RL environment
frontend/        Next.js dashboard
infrastructure/  docker, kafka, prometheus, grafana configuration
supabase/        Supabase-platform migrations (Supabase CLI)
tests/           unit | integration | e2e
docs/, scripts/
```

One Python distribution (`adis`, `pyproject.toml` at the root) exposes the import roots
`apps`, `packages` and `ml`. Namespacing shared code under `packages.` means
`packages.redis` and `packages.kafka` never shadow the third-party `redis` and Kafka
libraries.

## 11. Open decisions and known architectural debt

| ID | Topic | Notes / recommendation |
|---|---|---|
| OD-1 | Schema migration ownership | **Resolved (2026-09-25):** Alembic owns the `adis` schema; `supabase/migrations` holds Supabase-platform SQL only. See §5. Revisit if Supabase branching or preview environments become a requirement. |
| OD-2 | Event normalization location | **Resolved (2026-09-25):** both. Agents emit canonical events, and the server-side normalizer (`apps/normalizer`) is the single choke point before storage and detection. Source-specific connectors (Zeek, Suricata, datasets) are still to come; they publish envelopes to the accepted-telemetry topics, and their source quirks are handled by the normalization rules. |
| OD-3 | Kafka topics and wire format | **Partly resolved:** canonical telemetry, `EventFeatureVector`, independent detector results and final `detector.anomaly_fused` v1/v2 (v2 adds the detection level) are defined. Feature/anomaly streams use host keys. Still open: Phase 3/4 threats and response payloads, and whether to adopt a schema registry. |
| OD-4 | Kafka version | Local broker pinned to 3.9.1 until aiokafka compatibility with Kafka 4.x is verified. |
| OD-5 | Kafka authentication | **Resolved (2026-09-26, Phase 0–1 remediation):** SASL (PLAIN, SCRAM-SHA-256/512) credentials are settings (`KAFKA_SASL_*`, password secret). Still open: client certificates (mTLS) and a custom CA bundle. |
| OD-6 | Lab allowlist configuration | **Resolved (2026-10-02, Phase 4):** `RESPONSE_LAB_MODE` (refused in production, needs `RESPONSE_LAB_STATE_PATH`) declares the deployment as the isolated lab, and `RESPONSE_LAB_TARGETS` lists the exact lab host ids (no wildcard, pattern or subnet; empty by default). Both are gates of every high-impact mutation, with `DRY_RUN=false`, the enabled action and a human approval. Still open: verifying that a lab is really isolated (only a simulated controller exists). |
| OD-7 | Model artifact storage | MLflow artifact store backed by Supabase Storage (S3-compatible) vs direct uploads to `MODEL_STORAGE_BUCKET`. |
| OD-8 | E2E test location | Python Playwright in `tests/e2e` vs TypeScript Playwright inside `frontend`. |
| OD-9 | Local Supabase | Supabase CLI locally vs a shared hosted development project. For tests, a disposable plain PostgreSQL (`postgres-test`, profile `test`) runs the suites, and the Supabase Postgres image (`supabase-db-test`, profile `supabase-test`) checks Supabase's roles, grants and RLS, also through the transaction-pooler code path. Still unverified: a hosted project (Supavisor, `sslmode=require`). |
| OD-10 | Production hardening of config | **Resolved (2026-09-26, Phase 0–1 remediation):** production rejects Kafka without TLS (`PLAINTEXT`, `SASL_PLAINTEXT`). Still open: non-https Supabase URLs. |
| OD-11 | Database roles | Services currently connect as the project's `postgres` role. Planned: a dedicated `adis_app` role with `USAGE` on schema `adis` and DML privileges only; migrations run as the schema owner. Candidate for the first schema migration. |
| OD-12 | `DB_SSL_MODE` in production | **Resolved (2026-09-26, Phase 0–1 remediation):** production requires `require`, `verify-ca` or `verify-full`. |
| OD-13 | Dead-letter replay | Replay is manual (re-publish value and key to `adis-dlq-original-topic`). A replay tool with filtering, rate limiting and audit logging is still to come. |
| OD-14 | Distributed tracing | Only a W3C `trace_id` is propagated (HTTP `traceparent` → context → envelope → Kafka header → consumer). Spans, span ids in outgoing `traceparent`, and export via OpenTelemetry are not implemented. Decide on OpenTelemetry adoption before the API phase. |
| OD-15 | Retention and partitioning | Retention is a batched `DELETE … WHERE received_at < cutoff` (BRIN-assisted); the scheduled job and its setting are not built yet. Time partitioning would make retention a `DROP PARTITION`, but requires replacing the global `UNIQUE (event_id)` (partitioned unique keys must include the partition key), e.g. with deduplication keyed on `(event_id, received_at)` or an ingestion-side cache. **Update (2026-09-30):** the job is still not built, but two facts are now measured. (1) The single-table `DELETE` above no longer works once Phase 2 and 3 rows exist: every stage references the previous one with `RESTRICT`. The order that does work is policy decisions, cluster runs, threats, published anomaly results, feature vectors, then security events ([DATA_MODEL.md](DATA_MODEL.md#retention)). (2) Volume is about 13-20 KB per event across the six tables, so roughly 1.1-1.7 GB per day at one event per second: a 500 MB database fills within hours at modest rates. Decide the retention period and build the job before any real deployment. **Update (2026-11-16, Step 2.18-c):** the job exists for the high-volume tables (`packages/database/retention.py`, control job `retention_run`, off by default, dry run first). It deletes old `anomaly_results` (published only), then `feature_vectors`, then `security_events` that **no row of any table refers to**: the references are the foreign keys read from the catalog at each pass, so a later reference protects its rows without a code change. Rows of a network in `learning`/`shadow` since it entered `learning`, and rows since the latest TEST start while the critical gate is unverified, are kept. Threats, responses, clusters and immune memory are not pruned (their events and results stay). Still open: pruning those upper tables, and time partitioning (needed only if the campus sizing rule, `scripts/campus_sizing.py`, shows the delete cannot keep up). |
| OD-16 | Agent credentials | **Partly resolved (2026-09-26):** a token whose client id is `agent-<uuid>` is bound to that agent: events claiming another `agent_id` are rejected (`422 agent_mismatch`). Tokens are still static configuration. Still open: credentials issued at registration, rotation, and possibly mTLS for agents. The binding to a host is OD-34. |
| OD-17 | Distributed rate limiting | **Resolved (2026-09-26, Phase 0–1 remediation):** `API_RATE_LIMIT_BACKEND=redis` shares one budget per client between replicas (atomic fixed windows in a Lua script); Redis failures fall back to the per-process bucket for 5 s at a time. A fixed window allows a burst of up to 2× the budget across a window boundary; GCRA would smooth it. |
| OD-18 | Agent registry | **Resolved (2026-09-26, Phase 0–1 remediation):** the normalizer upserts `adis.agents` from `system.agent_registered` events in the batch's transaction (`first_seen`/`last_seen` never rewind, `decommissioned` kept) and moves `last_seen` with each agent's telemetry. Still open: heartbeats without telemetry and an agent-offline status. |
| OD-19 | Agent data at rest | **Resolved (2026-09-26):** the data directory gets an explicit Windows ACL (owner and `SYSTEM` only; `0700`/`0600` on POSIX), a corrupt spool is set aside, and queued events are encrypted with AES-256-GCM (key wrapped by DPAPI on Windows, a `0600` file on POSIX, or supplied by `AGENT_SPOOL_KEY`). Checkpoints and counters stay unencrypted. |
| OD-20 | Conflicting duplicates | **Resolved (2026-09-26, Phase 0–1 remediation):** a duplicate whose content differs from the stored (or earlier in-batch) event, ignoring `received_at`, `trace_id` and `metadata.adis_ingestion`, is dead-lettered as `ConflictingDuplicateError` and counted; the stored event is kept. Agent-bound tokens (OD-16) stop a client from pre-submitting another agent's ids. |
| OD-21 | Numeric-string timestamps | **Resolved (2026-09-25):** numeric strings are refused like epoch numbers (`reject_numeric_timestamp`). Pydantic had parsed them as Unix time, so the API accepted `"2026"` as 1970-01-01T00:33:46Z. The normalizer still converts source epochs explicitly, with plausibility windows. |
| OD-22 | Worker health and metrics | **Resolved (2026-09-26, Phase 0–1 remediation):** the normalizer serves `/health`, `/ready` and `/metrics` (records, events by outcome, retries, batch duration, consumer lag per partition) on a small asyncio listener. |
| OD-23 | Consumer stop before start | **Resolved (2026-09-26, Phase 0–1 remediation):** both consumers clear the stop flag when `run()` returns, so a stop requested before `run()` begins is honoured. |
| OD-24 | Online feature parity | **Resolved (2026-09-26):** the feature generator scores an event once its partition has delivered an event received `FEATURE_GENERATOR_ALLOWED_LATENESS_SECONDS` (5 s) later, or once the partition has been quiet that long, and commits offsets only up to the first unscored event. Events reordered by more than the lateness are counted as late; vectors already stored are not rewritten. Still open: the lateness is static; after an upstream backlog, reordering can exceed it (watch the late count). |
| OD-25 | Missing telemetry versus inactivity | `zero_when_empty` features cannot tell an idle host from one without that telemetry. Today's agent emits no process events, so the process features are always 0. Proposed: per-host source-coverage indicators (which categories reported recently) next to the vector, and models trained only on hosts with the relevant sources. |
| OD-26 | Host-relative direction | Flow fields are relative to the flow's source, not to the host. `bytes_sent_5m` mixes the host's uploads with its peers' uploads to it, and `unique_source_ips_5m` includes the host's own address for outbound flows. Host-relative features need an inventory of host addresses (e.g. reported at agent registration). |
| OD-27 | Calendar time zone | `hour_of_day` and `day_of_week` use UTC. A site's working hours would need a per-host or per-site time zone, and the time zone would have to be recorded in the vector to keep it reproducible. |
| OD-29 | Threat status transitions | `adis.threats` accepts any status change, including reopening `resolved`/`false_positive`. Who may move a threat between states (automation vs analysts), which transitions are allowed, and whether transitions are journaled (like `model_version_events`) belong to the investigation workflow, still to be designed. The immune engine only opens threats and joins `open` or `investigating` ones; it never changes a status. |
| OD-30 | Threat clusters | **Resolved (2026-09-27):** a persisted cluster is an immutable per-run snapshot (`cluster_runs`, `clusters`, `cluster_members`; content-addressed ids); `threats.cluster_id` references `clusters.id` with `SET NULL` and an index, and clustering points threats at their dominant cluster unless they reference a newer run's. Still open: lineage linking a campaign's clusters across consecutive runs (for example by member overlap). See [CLUSTERING.md](CLUSTERING.md). |
| OD-28 | Rolling feature state location | **Resolved (2026-09-26):** in process, rebuilt from `security_events`. Kafka keys the input by host, so no state needs sharing; exact windows need per-event records rather than bucketed Redis counters; and Redis content must be reconstructible from PostgreSQL anyway. Revisit if features span hosts (then Redis sorted sets per key). |
| OD-31 | Historical RL episodes | `ml/rl` replays labelled `HistoricalStep` records, but ADIS has no exporter from stored events, anomaly results, threats and analyst verdicts (for example `false_positive`) to such records, and no labelled dataset. Replay is non-reactive, so a new policy's long-run value on recorded data needs off-policy evaluation (for example importance sampling over logged baseline decisions, which requires persisted decisions and their propensities). Decide the export contract, labelling authority and evaluation method before training on historical data. See [REINFORCEMENT_LEARNING.md](REINFORCEMENT_LEARNING.md). |
| OD-32 | Serving learned recommendations | **Partly resolved (2026-09-27, Phase 3 remediation):** the immune engine builds the DQN observation from the feature vector and the DQN's own shadow history, with the encoding recorded in the artifact (`packages/dqn/observation.py`, parity-tested). `gate_violations` checks every DQN decision against the operator gates (confidence minimums, isolation corroboration and criticality limit, the honeypot opt-in and its limits, and disruption beyond the rule decision). Rule and DQN decisions are stored side by side with their inputs and sources. Still open: the reward's trade-off between missed attack steps and false alarms (the reference DQN fails the default gates on unsafe actions and missed attack steps; [POLICY_EVALUATION.md](POLICY_EVALUATION.md)); the response success rate, which is the training prior until responses execute; and whether a DQN may ever be authoritative. |
| OD-33 | Recommendation hand-off to the response engine | **Resolved (2026-10-02, Phase 4): PostgreSQL intake.** The response engine polls authoritative rule decisions without a response (anti-join on the partial index `ix_policy_decisions_actionable`) and joins their eligibility verdicts; UNIQUE `(decision_id, generation)` makes the scan idempotent and restart-safe, and a Kafka outage cannot delay, lose or duplicate a response. A Kafka event would only have been a wake-up signal: the engine must re-read the stored row to trust it. Cost: up to one poll interval of latency. See [RESPONSE_ENGINE.md](RESPONSE_ENGINE.md) §2. |
| OD-34 | Host binding of ingestion tokens | **Resolved (2026-09-30, audit follow-up):** an agent-bound token pinned `agent_id` but not `host_id`, so a stolen token could write any host's telemetry and thereby drive detection, threats and (from Phase 4) responses against that host (demonstrated end to end). `API_INGEST_CLIENT_HOSTS` (`client=host[|host...]`) now restricts a client to its hosts (`422 host_mismatch`, per event in a batch, events without a host included); unknown clients and malformed entries fail at start-up, and staging and production refuse an `agent-<uuid>` client with no hosts. **Decision:** operator-provisioned binding, enforced at the API. Registry-based binding (trust on first use in the normalizer) was rejected: an agent's first registration is itself client-controlled, it needs a schema change (`agents` stores the host name, not the `host_id`) and renames would conflict. **Still open:** unlisted clients (connectors) may name any host and must be treated as trusted; the mapping is static configuration (no rotation, renames need an edit); verifying hosts against an inventory belongs with OD-26; Phase 4 should not execute a disruptive action on the strength of one client's telemetry alone. |
| OD-35 | Response events on Kafka | `adis.responses` stays empty in Phase 4. Publishing response lifecycle events (an outbox over `audit_log` or `response_actions`) belongs to Phase 6 (API and dashboard), with its consumer, the API's WebSocket. |
| OD-36 | Calibration retirement and pending responses | An eligibility verdict is immutable, so a detection calibration retired after a decision does not stop responses that relied on it. Retirement does not distinguish "superseded by a newer calibration" from "found wrong"; decide that distinction before re-checking calibrations at execution. |
| OD-37 | Rollback authority for isolation | Only an admin may approve an isolation, but an analyst (`responses:rollback`) may undo it. Decide whether undoing a quarantine needs the authority that approved it. |
| OD-38 | Retention of immune memory evidence | Learned incidents are memory provenance and are kept with everything their evidence references (DATA_MODEL §Retention); deleting encounters would make `memory rebuild` erase what memory learned. Decide whether, and how, old evidence may be archived (for example into a sealed summary that rebuilds can trust) before a retention job (OD-15) runs against production volumes. |
| OD-39 | Phase 1 as the specification defines it (pentra.pdf §2) | **Resolved (2026-10-19):** the raw telemetry topics carry the specification's names (`system_logs`, `auth_events`, `network_flows`; only the normalizer reads them, so later phases are unaffected), and the agent gained the specification's sources by merging the separate "muna" implementation's collectors and adding syslog, auditd/eBPF and session vectors. Process events stay on `system_logs` and session vectors are authentication events (`authentication.session_*`), so the canonical schema is unchanged (v1.0). Verified on real data in the Phase 1 lab ([report](PHASE1_REAL_DATA_VERIFICATION.md)). Open: kernel audit could not be exercised in this environment (Docker Desktop has no access to the initial PID namespace), live capture on Windows needs Npcap, and the Security log needs "Event Log Readers". |
| OD-40 | Phase 2 as the specification defines it (pentra.pdf §3) | **Resolved (2026-10-21):** fusion `weighted-mean-v3` keeps the specified score (`0.4·IF + 0.4·AE + 0.2·Stat`) and adds step 4, a detection level (`none`, `low` 0.3, `medium` 0.5, `high` 0.7, `critical` 0.9) under **dynamic thresholds** adapted per host (`adaptive-quantile-v1`, [FUSION.md](FUSION.md#detection-levels-and-dynamic-thresholds)). Decisions: (1) the context is the host's own earlier final scores, the same UTC hour over 7 days first, else its last 24 h, else the base starts; **no network-wide context**, because one noisy host would raise every host's thresholds (an evasion path) and it would cost a fleet-wide query per vector; (2) scores at or above the base high start never enter the context, so an ongoing attack is not learned as normal; (3) the shift is bounded (+0.15/−0.05 on the low start, proportionally less above; the critical start moves at most 0.021), so a slowly rising host cannot hide a critical score; (4) the history is read from PostgreSQL per vector (no cache: replays and other workers see the same truth), bounded to 2,000 rows by index range scans. The rule policy `baseline-rules-v2` (default) maps one action to each level as the specification's table does (low monitor, medium rate limit, high block, critical isolate); the specification's combined actions (high: block and isolate; critical: isolation, honeypots and forensics) stay single recommendations behind the existing gates, because every Phase 4 plan has at most one gated external effect. Still open: the levels need the deployment's own normal history to help (warm-up uses the base starts), and the specified F1 0.94 and 150 ms remain to be shown on real traffic ([PHASE2_SPEC_ALIGNMENT_REPORT.md](PHASE2_SPEC_ALIGNMENT_REPORT.md)). |
| OD-41 | Real-traffic detection quality (pentra.pdf KPIs) | **Resolved (2026-10-27):** after the [real-network review](PHASE2_REAL_NETWORK_REVIEW_20261027_AR.md) and [remediation](PHASE2_REMEDIATION_20261027_AR.md). (1) Fusion `weighted-mean-v4` (default) adds **danger escalation**: `final = max(S, danger)` with `S` the specified weighted mean, unchanged, and `danger` from explicit, model-free rules over host features (`FUSION_DANGER_RULES`); the level is at least the danger score's *base* level, so a host's noisy history cannot hide an attack pattern. Danger can raise but never lower a result, so it cannot hide what the models flag. (2) New Isolation Forest trainings calibrate the score on validation (`validation-quantile-v1`, 0.5 at the 0.99 quantile) so the forest can reach the "high" score. (3) A supervised XGBoost known-threat classifier (`packages/supervised`, JSON/UBJSON artifacts, no pickle) meets the KPIs on public benchmarks under the standard protocol; it is **not wired into the live chain** because the agent does not compute CICFlowMeter-compatible flow features (a later step). Not resolved: models trained on one network (or the lab) flag almost all of another network as anomalous; the operational answer is training on the deployment's own traffic with 7×24 coverage. |
| OD-42 | Network scope of detection (Phase 2 development, Step 2.9) | **Resolved (2026-11-13):** detection state is keyed by `(network_id, host_id)` everywhere it accumulates: the feature generator's rolling state and history, the statistical baseline, the score history behind dynamic thresholds, stored vectors and results (migration `4d7e2a9c1b58`). (1) The network is the agent's (`network_profiles.agent_id`, the rule of trigger `assign_event_network`), resolved by the feature generator per batch; the stored event row is not read because the normalizer publishes before it commits. Bindings are made immutable (`guard_network_agent`) so the resolver and the trigger always agree after binding. (2) History queries scope themselves in SQL to the stored network of the vector being scored (`same_network_as_vector`): no extra round trip, and no caller can pass a disagreeing network. (3) Events of no network are the lab's in development and test and refused in staging and production (`DETECTION_UNSCOPED_POLICY`). (4) Models are scoped by network and grouped in immutable detector bundles (`network_active_bundles` instead of a column on `network_profiles`, which would have made a foreign-key cycle). (5) Per-network model selection belongs to fusion `weighted-mean-v6` (Step 2.11): under `v2`–`v5` every network keeps the lab's models, because a registered network without models would otherwise stop strict fusion. Still open: Phase 3 threat and decision joins are by `host_id` (OD-46). |
| OD-46 | Phase 3 joins by host only | `packages/database/repositories/immune.py` and `threats.py` join threats, events and decisions on `host_id` alone, so two networks' identically named hosts would share open threats. Decide with Step 2.11, when results carry `network_id` in the event (`detector.anomaly_fused` version 3): add `network_id` to `threats` and to those joins. |
| OD-43 | Fusion `weighted-mean-v6` and joint calibration (Step 2.11) | **Resolved (2026-11-13):** per-network decisions with both a full and a model-free path, modes (`learning`, `shadow`, `enforcing`), abstention of every detector on incomplete vectors and capped surge evidence; the published severity is never lowered, response eligibility is a separate field Phase 4 reads as `DETECTION_RESTRICTED`. Baselines and calibrations are bundle members, so the fusion version hashes the network policy only. Calibration replays the whole decision on a clean period over a fixed grid and chooses from the stable feasible region (never binary search: incident counts are not monotone); infeasible means no artifact. Opt-in; `v4` stays the default until the Step 2.16 acceptance passes. |
| OD-44 | Incidents of v6 results (Step 2.11) | **Resolved (2026-11-13):** a parent incident per `(network, entity)` (the source address, else the host: a network sensor reports every flow under one host) and an activity per behavior class, joined by event-time gaps and a maximum duration in fusion's save transaction; membership in its own table because the result payload is immutable before assignment. Recall and F1 count activities, alert budgets incidents. |
| OD-47 | A network's detection lifecycle (Step 2.12) | **Resolved (2026-11-14):** per-network training, calibration and promotion are control-plane jobs run in the fusion image (`ml.training.network_lifecycle`), each with a written reason. Clean training data comes only from operator declarations, analyst-confirmed threats and the fixed danger rules, with stop conditions; calibration replays stored shadow decisions; promotion passes single-look Poisson gates on a TEST period whose design is fixed before it starts, with hour coverage and fusion-version checks. A new bundle on an enforcing network returns it to shadow; the only automatic transition is an optional demotion. |
| OD-48 | Known-threat layer (Step 2.13) | **Resolved (2026-11-14):** per-network XGBoost on graded labels (confirmed, synthetic, weak, presumed benign; annex F), a bundle member whose evidence raises a level only when eligible (enough confirmed threats, low TEST FPR, value beyond the danger rules), else shadow. The general path (a public-dataset model on the flow fields the agent sends) failed its pre-registered test (F1 0.61 and 0.15 across CICIDS-2017 and CSE-CIC-IDS2018), so no agent flow-feature path is built. |
| OD-45 | Fusion batches and round trips (Step 2.14) | **Resolved (2026-11-14):** one lookup and one receipt statement per batch, decisions still per vector in order (batch equals sequential); one-round-trip read-only transactions, autocommit receipts, `INSERT RETURNING`, a prepared score-history statement. Light load: mean 40 ms, p95 52 ms, p99 109 ms; sustained 10 vectors/s per host (5x base), capacity about 20/s (was 12/s). No cache of threshold context outside PostgreSQL (OD-40-4 kept). |
| OD-50 | Entity scope for network sensors (Step 2.19) | **Resolved (2026-11-16):** a network profile's `scope_mode` is `host` (detection per reporting host, every existing network) or `entity` (per internal address inside its `cidrs`; the default for new NetFlow, capture and PCAP networks with ranges). The CTU-13 run (level 3) showed why: one sensor's state aggregates the whole network, so host-level rules fire on almost every vector and are demoted, and models learn a mix of machines. In entity scope the feature generator orients unidirectional records (a reply is counted and left out; its request counts), keys each flow by its internal endpoints (initiator first; an internal responder's state sees the flow too), and names the vector's host `ip:<address>`. Stored events keep the exporter as host; the provenance checks of training, the statistical baseline and Phase 3 evidence accept a vector of an entity at one of the event's endpoints (`packages/features/entity.py`). Incident entities are unchanged (the initiator). |
| OD-52 | Entity windows: feature set 5.0 (Step 2.20) | **Resolved (2026-11-17):** in an entity-scoped network the detection unit is one vector per active internal address per tick (epoch-aligned, `known_at = tick + allowed lateness`), with windows of 1 min, 5 min, 1 h and, for beaconing, 6 h; unidirectional replies answer their requests instead of being dropped; novelty compares the last hour with daily profiles of the last 14 days (ready from their `built_at`, at least 7 days). A separate contract (`EntityWindowVector`, `adis.features.windows`) stored in `feature_vectors` (`window_trigger`), so sets 1.0–4.0 and every consumer of them are unchanged; opt-in per deployment (`FEATURE_GENERATOR_ENTITY_CADENCE`). Profile rules and windows are contract constants. Consumed by fusion from Step 2.21 (OD-53); the early `burst` trigger is deferred. |
| OD-53 | Fusion of entity windows, context entries, sensor gaps (Step 2.21) | **Resolved (2026-11-17):** a fusion worker with `FUSION_INPUT=windows` (its own consumer group) decides feature set 5.0 windows under `weighted-mean-v7` with the window danger rules (`FUSION_WINDOW_DANGER_RULES`: second conditions; four `evidence_only` rules that corroborate and add risk but never raise a level alone), seasonal statistics (`entity-seasonal-v1`: the entity's own complete windows at the same time of week, rises only) and no models: the network is `learning` for windows until bundles of set 5.0 exist (2.21-a), so window decisions never enforce. Detection context entries mute one evidence class of one entity until they expire (at most 180 days), by event time; muted evidence is stored with the result and re-checked. `SILENT` sensor gaps are opened and closed by the control worker. New behavior classes `beaconing` and `slow_burn` (annex A correction, §8 of the pre-registration). Earlier algorithms, payloads and versions are unchanged (new rule and evidence fields are not serialized at their defaults). |
| OD-54 | Role models of entity windows (Step 2.21-a) | **Resolved (2026-11-17):** an administrator assigns roles (`servers`, `lab`, `staff`, `wifi`, `infrastructure`) to address ranges of an entity-scoped network (`network_profiles.range_roles`, job `set_range_roles`); an address takes the most specific range's role. `train_network_detectors` with feature set 5.0 trains the network's Isolation Forest and Autoencoder on its stored windows, and one pair per role with enough data (`DETECTION_ROLE_MIN_*`, full week coverage, a vouched-for address); other roles use the network's pair, with the reason in the report. `model_versions.scope_role` is part of a version's identity and of the active uniqueness; a bundle holds its role models (`detector_bundle_roles`), its feature set and the ranges and roles it was trained for with their fingerprint. Fusion of windows scores each window with its role's models outside `learning`; per-event vectors never use a 5.0 bundle. A changed fingerprint keeps the network out of `enforcing` (`SCOPE_DEFINITION_CHANGED`). The existing version-aware preprocessing applies to 5.0 (no new encoding). Window decisions are not calibrated yet, so they never enforce. Earlier bundle ids, decisions and payloads are unchanged. |
| OD-55 | Capacity of the sensor path (Step 2.22) | **Partly resolved (2026-11-17):** the entity window states of a generator share one record budget (`FEATURE_GENERATOR_WINDOW_MAX_RECORDS`, about 530 bytes per record measured) and a cap on entities (`FEATURE_GENERATOR_WINDOW_MAX_ENTITIES`); beyond them records are dropped and windows are incomplete, as beyond one entity's limit. Before, only each entity was bounded, so a sweep across many addresses had no memory bound. Window vectors are keyed by address, so window fusion scales out by workers in one group. One sensor's flows arrive on one partition (keyed by exporter), so one generator serves one sensor (about 20,000 flow views per second measured offline); a re-keying stage by internal address is a condition of expansion, designed and not built. **Measured live (2026-11-18, test stack):** one window fusion worker decides about 20 windows per second with no window lost; a 500-address pilot gives at most 8.3, so five times its windows needs about three workers. **Open:** the 24-hour soak and the failure drills on the campus bundle ([CAMPUS_DEPLOYMENT.md](CAMPUS_DEPLOYMENT.md#10-load-and-failure-drills-step-222)); whether window decisions need a batched store path is decided by that measurement. |
| OD-56 | Evaluation of the entity path and calibration of windows (Step 2.23) | **Decided (2026-11-18):** window decisions use their bundle's calibrated operating point; the joint calibration replays windows with incidents on the address; a calibration of a bundle with role models names each role model (`family@role`). The offline protocol `ml/evaluation/level3e` (annex H) evaluates 5.0 and `v7` through `FusionRuntime`, with periods split by window quotas when the time split leaves a period too small, an explicit `PERIOD_TOO_SMALL` refusal, attack episodes per internal address, and the frozen `v6` sensor path on the same flows and periods; independent runs require the frozen manifest to match the tree. The detection-lifecycle gates count window incidents on the address. TON_IoT (one run): `v7` `CALIBRATION_INFEASIBLE`, because CAL was two thirds real attacks; annex H amendment 1 adds a CAL review of confirmed-malicious incidents for later datasets. **Open:** the live window-calibration job; level-1 sealed scenarios and LOFO; LITNET-2020 and UGR'16 (not downloaded). |
| OD-51 | Corroboration and accumulated risk (Step 2.21) | **Resolved (2026-11-17):** opt-in fusion `weighted-mean-v7` = the `v6` decision, then per-entity corroboration (a lone evidence class at medium or above needs `k` of the last `n` windows, two classes, or a calibrated danger rule at high) and accumulated risk (decayed, per-class capped evidence since the entity's last alert raises to medium or high). Earlier windows are read from stored results under the score history's causal rules; the result stores the derived hits and risk, which the validator re-checks. `v4` stays the default, and `v6` is unchanged. Not yet measured on real traffic. |
| OD-49 | Console and acceptance tooling (Steps 2.15, 2.16) | **Resolved (2026-11-14):** the Detection lifecycle page reads one network per request and changes nothing itself (every transition is a control job); analyst verdicts on incidents become `confirmed` labels (permission `detections:label`). Acceptance statistics (`ml/evaluation/acceptance`): the stratified Horvitz-Thompson FPR with block bootstrap and both bounds for undetermined reviews, clustered Wilson recall with the sample floor, and a design freeze (annex C) before any unseen family. Specification weights kept: no consistent gain (`ml/experiments/weights_20261114`). |
