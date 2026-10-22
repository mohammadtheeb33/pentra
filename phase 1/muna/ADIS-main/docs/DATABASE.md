# ADIS PostgreSQL storage (Phase 1)

Persistent storage for normalized ADIS telemetry: Windows system events, authentication
metadata, user-activity metadata, network flows, network inventory, flow summaries and ingestion
health. It is a data foundation only: no detection, scoring, immune memory or response.

## 1. Documented requirements vs. design decisions

| | Source |
|---|---|
| Phase 1 = sensing and data collection through FastAPI and Kafka (`system_logs`, `network_flows`, `auth_events`) | adis.pdf §2 |
| PostgreSQL + Redis as the "immune memory" store (threat signatures, evolved policies) | adis.pdf §6, **Phase 5**, not implemented |
| Docker Compose environments, containerized components | adis.pdf §8, §9 |
| A Phase 1 PostgreSQL database for telemetry, its schema, roles, consumer, API, retention, backups | **your request; design decisions of this implementation** |

## 2. Architecture

```
collectors ──► FastAPI gateway ──► Kafka (system_logs, auth_events, network_flows)
                                        │
                                        ▼
                         adis-db-writer (consumer group "adis-db-writer")
                         validate (NormalizedSecurityEvent) → map → dedupe → 1 transaction
                                        │                        (commit offsets afterwards)
                                        ▼
                        PostgreSQL 18.6  database adis_db, schema adis
                                        │
          ┌─────────────────────────────┼─────────────────────────────┐
   read-only query API           adis-db summarize              adis-db backup / retention
   (adis_readonly, API keys)     (flow_summaries)               (adis_migrator)
```

Roles (least privilege, created by `deploy/postgres/sql/roles.sql`):

| Role | Can | Cannot |
|---|---|---|
| `adis_migrator` | own the `adis` schema, run migrations, partition and retention maintenance, backups | superuser, create databases or roles |
| `adis_ingest` | insert events; insert/update exporters, sources, inventory, summaries | update or delete stored events, history or errors; change retention; DDL |
| `adis_readonly` | select (read-only transactions, 15 s statement timeout) | write anything |

The server listens on `127.0.0.1` only (`pg_hba.conf`: loopback, scram-sha-256). Passwords live
only in `.env` (git-ignored) and environment variables.

## 3. Entity relationship diagram

```mermaid
erDiagram
    network_segments ||--o{ network_assets : "segment_id"
    network_assets ||--o{ asset_addresses : "asset_id"
    network_segments ||--o{ network_exporters : "network_segment_id"
    network_exporters ||--o{ network_flows : "exporter_id"
    network_segments ||--o{ network_flows : "source_ / destination_segment_id"
    collection_sources ||--o{ system_events : "source_id"
    collection_sources ||--o{ authentication_events : "source_id"
    network_assets ||--o{ user_activity_events : "asset_id"
    authentication_events ||..o{ user_activity_events : "source_event_reference (event_uid, no FK)"
    collection_sources ||--o{ ingestion_history : "source_id"
    collection_sources ||--o{ processing_errors : "source_id"
    network_segments ||--o{ flow_summaries : "segment_id"
    network_exporters ||--o{ flow_summaries : "exporter_id"

    network_segments {
        bigint id PK
        text name UK
        cidr subnet_cidr UK
        text segment_type
        int vlan_id
        text data_origin
    }
    network_assets {
        bigint id PK
        text asset_identifier UK
        text hostname
        inet ip_address
        macaddr mac_address
        text device_type
        bigint segment_id FK
        text asset_status
        jsonb metadata
    }
    asset_addresses {
        bigint id PK
        bigint asset_id FK
        inet ip_address
        timestamptz first_seen
        timestamptz last_seen
    }
    network_exporters {
        bigint id PK
        text exporter_name UK
        inet exporter_ip
        text exporter_type
        text exporter_identifier
        text protocol_version
        bigint observation_domain_id
        text operational_status
    }
    network_flows {
        bigint id PK
        timestamptz event_timestamp PK
        uuid event_uid
        bigint exporter_id FK
        inet source_ip
        inet destination_ip
        smallint protocol
        bigint packets
        bigint bytes
        int sampling_rate
        text direction_model
        text flow_source
        text data_origin
    }
    system_events {
        bigint id PK
        timestamptz event_timestamp PK
        uuid event_uid
        text hostname
        int event_id
        bigint event_record_id
        jsonb safe_event_metadata
    }
    authentication_events {
        bigint id PK
        timestamptz event_timestamp PK
        uuid event_uid
        text hostname
        int event_id
        text account_identifier
        inet source_ip
        text authentication_status
    }
    user_activity_events {
        bigint id PK
        timestamptz event_timestamp PK
        uuid event_uid
        bigint asset_id FK
        text activity_type
        uuid source_event_reference
    }
    collection_sources {
        bigint id PK
        text source_name UK
        text source_type
        text health_status
    }
    ingestion_history {
        bigint id PK
        text kafka_topic UK
        int kafka_partition UK
        bigint kafka_offset UK
        uuid event_uid
        text processing_status
    }
    flow_summaries {
        bigint id PK
        timestamptz window_start UK
        int aggregation_interval UK
        text scope UK
        text data_origin UK
        bigint flow_count
        bigint byte_count
        bigint estimated_byte_count
    }
    collector_health {
        bigint id PK
        timestamptz observed_at PK
        text collector_name
        text health_status
    }
    processing_errors {
        bigint id PK
        uuid event_uid
        text error_category
        jsonb safe_error_details
    }
    retention_policies {
        text table_name PK
        int retain_days
        bool enabled
        text approved_by
    }
```

Foreign keys only where reliable: external addresses never become assets or segments; user
activity points to its authentication event by `event_uid` only (that event may be stored later
or never); `ingestion_history` links to events logically by `event_uid`.

## 4. Tables

All in schema `adis`; times are `timestamptz` (sessions run in UTC); counters `BIGINT`;
addresses `inet`/`cidr`/`macaddr`; enumerations are `text` + `CHECK` (easier to extend than enum
types); every row carries `data_origin` (`telemetry`/`configured`/`observed` vs. `synthetic`).

| Table | Partitioned | Notes |
|---|---|---|
| `network_segments` | – | name, subnet (GiST index for containment), type (students, faculty, administration, servers, monitoring, other), VLAN |
| `network_assets` | – | stable `asset_identifier` (inventory/MAC), latest IP only; an IP is never an identity |
| `asset_addresses` | – | every address an asset was seen with (DHCP history); unique (asset, ip) |
| `network_exporters` | – | observation point = exporter + type + protocol version + observation domain (unique, NULLS NOT DISTINCT); `pcap_derived` sensors kept apart from NetFlow/IPFIX/sFlow |
| `network_flows` | month | one row per exporter record, as exported; bidirectional counters; sampling rate (NULL = unknown); segments resolved at ingest (most specific); unique (event_uid, event_timestamp) |
| `system_events` | month | Windows channel/provider/Event ID/record ID promoted to columns; `safe_event_metadata` = the collector's filtered data (no message text) |
| `authentication_events` | month | 4624/4625/4634/4648/4740 metadata; status, failure category, logon type, session (logon ID); accounts optionally HMAC-pseudonymized; never secrets (rejected by the gateway) |
| `user_activity_events` | month | session start/end metadata derived from logons; linked to assets by hostname when unambiguous |
| `collection_sources` | – | collector instance (`source@hostname`), last event, health |
| `ingestion_history` | – | one row per Kafka record handled: topic/partition/offset (unique), event_uid, status stored/duplicate/rejected/failed |
| `flow_summaries` | – | 60 s / 300 s windows, scopes network/segment/exporter, separate per data_origin; observed and estimated counters; overlap removed |
| `collector_health` | month | periodic counters of `adis-db-writer` and imported collector status files |
| `processing_errors` | – | error category + safe details (topic/offset, field names, SQLSTATE, constraint) – never the payload |
| `retention_policies` | – | per table; nothing is deleted unless enabled **and** approved (CHECK constraint) |

SQLAlchemy models: `src/adis/db/models.py` (declarative, `Mapped[...]`, naming convention for
constraints). Engines per role: `src/adis/db/engine.py` (pool_pre_ping, pool sizes, connect
and statement timeouts, `hide_parameters`, UTC). Transactions: one per Kafka batch in
`src/adis/db/writer.py`; savepoints isolate a row the database refuses.

## 5. Start-up on Windows (PowerShell)

### Native PostgreSQL 18.6 (verified on this computer)

```powershell
powershell -ExecutionPolicy Bypass -File deploy\postgres\new-dev-secrets.ps1          # once: random secrets in .env
powershell -ExecutionPolicy Bypass -File deploy\postgres\windows\postgres-native.ps1 setup   # once: download (SHA-256 pinned)
powershell -ExecutionPolicy Bypass -File deploy\postgres\windows\postgres-native.ps1 init    # once: data dir, roles, adis_db
powershell -ExecutionPolicy Bypass -File deploy\postgres\windows\postgres-native.ps1 start
.\.venv\Scripts\adis-db.exe upgrade        # migrations (as adis_migrator)
.\.venv\Scripts\adis-db.exe check          # logins, revision, tables, partitions
powershell -ExecutionPolicy Bypass -File deploy\postgres\windows\postgres-native.ps1 stop    # data kept in .adis\postgres\data
```

EnterpriseDB publishes neither checksums nor signed executables for the zip; the script pins the
SHA-256 of the copy downloaded over HTTPS on 2026-10-10 and refuses anything else.

### Docker Compose (prepared, not run here: WSL 2 is not installed)

```powershell
docker compose --env-file .env -f deploy/postgres/compose.yaml up -d
docker compose --env-file .env -f deploy/postgres/compose.yaml ps      # healthy
.\.venv\Scripts\adis-db.exe upgrade
```

`postgres:18.6-bookworm`, named volume `adis_pgdata`, `restart: unless-stopped`, `pg_isready`
health check, network `adis_data`, port published on `127.0.0.1` only, roles created by
`initdb/10-adis.sh` from the same `roles.sql`. Never run `down -v` (it deletes the volume).
Use the native **or** the Docker server, not both on port 5432.

## 6. Migrations (Alembic)

`alembic.ini` + `src/adis/db/migrations/` (`script_location = adis.db:migrations`).
Migrations always run as `adis_migrator` with `search_path=public` (objects are schema-qualified).

| Revision | Content |
|---|---|
| `0001` | all tables, constraints, indexes, `updated_at` triggers, `ensure_monthly_partitions()`, default + 3 monthly partitions per partitioned table, disabled retention policies, ingest privileges narrowed |
| `0002` | `flow_summaries.data_origin` (summaries of real and synthetic data kept apart) – catalog-only change, existing rows kept |

```powershell
.\.venv\Scripts\adis-db.exe current
.\.venv\Scripts\adis-db.exe upgrade
.\.venv\Scripts\alembic.exe revision --autogenerate -m "describe the change"   # new migration
.\.venv\Scripts\alembic.exe check                                              # models == database
```

Safe migration strategy for an existing database: take `adis-db backup`, run `restore-test`,
apply the new revision on the restored copy first (`create_database`/`migrate_database` in
`adis.db.bootstrap`), then on adis_db. Prefer additive changes (new nullable columns, columns
with constant defaults, new indexes `CONCURRENTLY` outside a transaction for big tables).
`downgrade` removes data and is for development only.

## 7. Kafka ingestion: adis-db-writer

```powershell
.\.venv\Scripts\adis-db-writer.exe                          # group adis-db-writer, all three topics
.\.venv\Scripts\adis-db-writer.exe --start-at latest        # a NEW group: only new records
.\.venv\Scripts\adis-db-writer.exe --start-at 2026-10-11T08:00:00Z   # a NEW group: from a time
.\.venv\Scripts\adis-db-writer.exe --collector-status-file .adis\flow_collector_status.json
```

Pipeline per batch (default 500 records): validate each value against `NormalizedSecurityEvent`
(and the `adis-event-uid` header), route by category/topic (`user_behavior` on `auth_events` →
`user_activity_events`), map (promoted columns, minimized metadata, optional pseudonyms), resolve
sources/exporters (upsert) and segments, insert with `INSERT … SELECT unnest(…) ON CONFLICT DO
NOTHING RETURNING`, write `ingestion_history` (+ `processing_errors`), commit, **then** commit the
Kafka offsets.

Delivery guarantee (proven by design and tests, nothing stronger is claimed):

* at-least-once from Kafka, with idempotent writes: each `event_uid` appears once per table;
  redelivered records become `duplicate` history rows; a replay of the same offsets changes
  nothing;
* not end-to-end exactly-once: events that differ only in `event_uid` are different events;
* invalid records are rejected visibly (`processing_errors`) and their offsets committed;
* PostgreSQL down: the same batch is retried (1, 2, 4 … 30 s, `--max-retries 6`); afterwards
  the writer exits with code 4 **without committing**: the records stay in Kafka;
* a new consumer group commits its start position at once (no gap after an early restart);
* Kafka keeps records 7 days: the writer must not stay stopped longer than that.

Replay: stop the writer, reset the group's offsets with Kafka's tools
(`kafka-consumer-groups --reset-offsets --to-datetime …`) or use a new `--group-id` with
`--start-at <time>`; idempotency makes the re-read safe. Exit codes: 0 ok, 2 Kafka unreachable,
3 database unreachable/unconfigured at start, 4 database lost during the run.

Metrics: log line and a `collector_health` row every `--health-interval` (received, stored,
duplicates, rejected, failed, batches, database retries, commit failures).

## 8. Read-only query API

Enable with `ADIS_DB_API_ENABLED=true`; header `X-ADIS-API-Key`:
`ADIS_API_READ_KEY` (network, system, inventory, collectors) or `ADIS_API_AUTH_READ_KEY`
(also authentication and user activity). No key configured → 503; missing key → 401; wrong
scope → 403.

| Endpoint | Filters |
|---|---|
| `GET /api/database/health` | – |
| `GET /api/network/flows` | start, end, source_ip, destination_ip (address or CIDR), protocol (number or name), destination_port, exporter_id, segment_id, data_origin, include_metadata |
| `GET /api/network/summary` | start, end, interval, scope, segment_id, exporter_id, data_origin |
| `GET /api/network/assets` | ip (address or CIDR), segment_id, hostname, device_type, asset_status, data_origin |
| `GET /api/network/segments` | – |
| `GET /api/security/system-events` | start, end, hostname, event_id, event_type, channel, severity, data_origin |
| `GET /api/security/auth-events` (auth key) | start, end, hostname, event_id, event_type, status, source_ip, account, data_origin |
| `GET /api/security/user-activity` (auth key) | start, end, activity_type, account, data_origin |
| `GET /api/collectors/status` | – |

Pagination `limit` (≤ `ADIS_DB_API_MAX_PAGE_SIZE`, default 200) / `offset` (≤ 100 000),
`next_offset` in the answer; time range default 24 h, at most 31 days; bound parameters only;
`adis_readonly` with a statement timeout (504 when exceeded, 503 when the database is down).
The ingestion endpoints never wait for these queries.

## 9. Partitioning, indexes and performance

Monthly RANGE partitions on the event time (UTC month boundaries) + a DEFAULT partition so an
insert never fails. `adis-db partitions --months 3` creates months ahead (schedule it monthly,
e.g. Windows Task Scheduler); `adis-db-writer` warns when this or next month is missing. A month
whose rows already sit in the default partition is skipped with a warning (move those rows
first). Unique keys include the partition key: `(event_uid, event_timestamp)`.

Indexes: event time; (source_ip, time), (destination_ip, time), (exporter, time),
(segment, time), (protocol, destination_port) on flows; (hostname, time), (event_id, time),
(event_type, time) on system events; account, source IP, status, event ID on authentication.
Each index slows inserts: the set above is the minimum for the API filters.

Measured on this computer (`python -m adis.db.benchmark --rows 100000`, temporary database,
synthetic flows, native PostgreSQL 18.6 on Windows 11):

| Measure | Result |
|---|---|
| ingestion (validate + map + insert + history, one process, batches of 500) | **2 555 flows/s** (was 380 before switching to `unnest` bulk inserts and caching the key check) |
| storage per flow (table + indexes + ingestion_history) | **≈ 1.1 KB** (51 MB + 32 MB + 27 MB per 100 000) |
| latest 100 flows (24 h) | 0.9 ms, index, 1 partition |
| flows of one source IP (24 h) | 0.04 ms, index |
| traffic per /16 (24 h, 100 000 rows) | 14 ms |
| top 10 sources by bytes (24 h) | 19 ms |

Growth: 1 M flows/day ≈ 1.1 GB/day; 10 M/day ≈ 11 GB/day. A large campus can export tens of
millions of flow records per day: plan disk for the retention period, keep raw flows short
(e.g. 14–30 days) and summaries long, scale ingestion by running several `adis-db-writer`
instances in the same group (one per Kafka partition; raise partitions for more).
`ingestion_history` is about a quarter of the storage: give it the shortest retention.

## 10. Retention

`retention_policies` holds one row per table; all start **not configured and disabled**.

```powershell
.\.venv\Scripts\adis-db.exe retention report          # what would be removed; deletes nothing
# after review, as adis_migrator (e.g. psql):
#   UPDATE adis.retention_policies SET retain_days = 30, enabled = true,
#          approved_by = '<name>', approved_at = now() WHERE table_name = 'network_flows';
.\.venv\Scripts\adis-db.exe retention apply --confirm  # drops whole old partitions, deletes older rows in batches
```

Suggested starting points (for review, not applied): raw flows 30 days, system and
authentication events 90 days, user activity 90 days, flow summaries 365 days, collector health
30 days, ingestion history 14 days, processing errors 90 days. Kafka itself keeps 7 days.

## 11. Backup and restore

```powershell
.\.venv\Scripts\adis-db.exe backup                                   # .adis\backups\adis_db-<UTC>.dump + .sha256
.\.venv\Scripts\adis-db.exe restore-test .adis\backups\adis_db-<UTC>.dump
```

`pg_dump --format=custom --schema=adis` as `adis_migrator`; the password reaches pg_dump only via
the child process environment. `restore-test` checks the SHA-256, restores into
`adis_restore_test_<time>`, compares the migration revision, partitions, validated constraints
and the row count of every table with the live database, then drops the temporary database
(`--keep` to inspect it). adis_db is never written.

Real recovery (data loss in adis_db): stop the writer; create an empty database owned by
adis_migrator; `pg_restore -d <new> --no-owner --role adis_migrator <dump>`; check it with
`adis-db check` pointed at it (`ADIS_DB_NAME`); then rename databases (as the superuser) or
point `ADIS_DB_NAME` to it; restart the writer: it continues from its committed offsets, and
records still in Kafka (7 days) that are newer than the backup are written again (duplicates
are skipped). Backups contain every stored event: store them encrypted and off this computer.

## 12. Development seed data (SYNTHETIC)

```powershell
.\.venv\Scripts\adis-db.exe seed-synthetic --yes
```

An imaginary university (6 segments, 12 assets with a DHCP history, exporters, Windows/auth
fixtures, 600 flows in the last hour, summaries). Everything has `data_origin = 'synthetic'`;
no `ingestion_history` rows are written; refused when `ADIS_ENVIRONMENT=production`; never run
automatically. Filter with `data_origin=telemetry` in the API to see real data only.

## 13. Example queries

[sql/example_queries.sql](sql/example_queries.sql): latest flows, observed devices, traffic by
subnet, most active sources, recent Windows events, authentication failures, collector health.

## 14. Troubleshooting

| Symptom | Cause / fix |
|---|---|
| `ADIS_DB_*_PASSWORD is not set` | create `.env` with `deploy\postgres\new-dev-secrets.ps1` |
| `password authentication failed` | `.env` and the server disagree (e.g. secrets regenerated after `init`): `ALTER ROLE … PASSWORD` as postgres, or re-init a new data directory |
| writer exit 4 | PostgreSQL was down longer than the retries; start it and the writer again – nothing was committed |
| writer warns "Missing monthly partitions" | `adis-db partitions` |
| API 503 "no API key" | set `ADIS_API_READ_KEY` / `ADIS_API_AUTH_READ_KEY` |
| API 504 | narrow the time range |
| rows in `processing_errors` | see `error_category`; `schema_validation` lists failing fields; `routing_mismatch` = event on the wrong topic |
| port 5432 in use | another PostgreSQL (EDB service or Docker): stop one, or set `-Port`/`ADIS_DB_PORT` |
| Docker: "cannot find dockerDesktopLinuxEngine" | WSL 2 missing: `wsl --install --no-distribution` (administrator) and restart |

## 15. Prepared for later phases (not implemented)

Phase 2+ results (detections, anomaly scores, incidents, immune memory, response history, model
metadata) belong in **new** tables in later migrations, referencing events by
`(event_uid, event_timestamp)` or by `event_uid` (stable across systems), and flow windows via
`flow_summaries`. The documented Phase 5 store (PostgreSQL + Redis immune memory) can live in
the same server in a separate schema. Redis is not introduced now.

## 16. Verification results (2026-10-10/11, this computer)

| Check | Result |
|---|---|
| PostgreSQL 18.6 native, UTF-8 (builtin C.UTF-8), UTC, 127.0.0.1 only, scram-sha-256 | verified |
| Roles: migrator creates tables; ingest cannot create/update/delete events; readonly cannot write | verified |
| Alembic `0001` + `0002` on adis_db; `alembic check`: models match the database | verified |
| Database tests (temporary databases, 49 tests) | 49 passed |
| Full default suite | 650 passed, 63 skipped (opt-in) |
| Opt-in real systems (PostgreSQL, Kafka, GoFlow2, Windows logs) | 64 passed, 1 skipped (Security log needs elevation) |
| End-to-end: simulated exporters → GoFlow2 → collector → FastAPI → Kafka → PostgreSQL | 63 flows stored (synthetic), dedup, unauthorized and invalid handling |
| Real Windows System/Application events → PostgreSQL | 122 stored as telemetry |
| Writer totals in that run | received 232, stored 202, duplicates 30, rejected 0, failed 0 |
| PostgreSQL stopped during ingestion, restarted | 3 retries, 14 waiting flows stored afterwards, nothing lost |
| Backup + restore test of adis_db | all 13 tables identical, constraints valid, temporary database dropped |
| Docker Compose PostgreSQL | **not run** (WSL 2 not installed) |
| Real NetFlow/IPFIX devices, real university network | **not available**; simulated exporters used |
