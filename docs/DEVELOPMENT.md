# Development guide

Engineering rules live in [CLAUDE.md](../CLAUDE.md); system design lives in
[ARCHITECTURE.md](ARCHITECTURE.md). This guide covers the day-to-day workflow.

## Prerequisites

| Tool | Version | Needed for |
|---|---|---|
| Python | 3.12.x | All backend and ML code (`requires-python = ">=3.12,<3.13"`) |
| pip | ≥ 25.1 | Installing PEP 735 dependency groups (`--group dev`) |
| Docker + Compose v2 | Compose ≥ 2.20 | Local infrastructure (`docker compose up --wait`) |
| Git | any recent | Version control |
| GNU make | optional | `Makefile` shortcuts; every target has a direct equivalent below |
| Node.js | 20 LTS or newer | Frontend (not yet scaffolded) |
| Supabase CLI | optional | Running Supabase locally instead of a hosted project |

## First-time setup

```bash
python -m venv .venv
.venv/bin/python -m pip install --upgrade "pip>=25.1"      # Windows: .venv\Scripts\python.exe
.venv/bin/python -m pip install --editable . --group dev
cp .env.example .env
```

Then fill in the blank secrets in `.env` (see [Configuration](#configuration)).

The workspace is a single editable distribution (`adis`) exposing three import roots:
`apps`, `packages` and `ml`. Import with absolute paths, e.g.
`from packages.config import load_settings`.

On Windows you can skip activating the virtual environment (which may be blocked by the
PowerShell execution policy) and call `.venv\Scripts\python.exe` directly.

## Everyday commands

| `make` target | Direct command | Purpose |
|---|---|---|
| `make install` | `python -m pip install --editable . --group dev` | Install workspace and dev tools |
| `make lint` | `python -m ruff check .` and `python -m ruff format --check .` | Lint and format check |
| `make format` | `python -m ruff check --fix .` and `python -m ruff format .` | Auto-fix and format |
| `make typecheck` | `python -m mypy` | Strict type check |
| `make test` | `python -m pytest` | All tests |
| `make test-unit` | `python -m pytest tests/unit` | Unit tests only |
| `make test-integration` | `python -m pytest tests/integration` | Integration tests (`TEST_DATABASE_URL`, `TEST_KAFKA_BOOTSTRAP_SERVERS`, `TEST_REDIS_URL`; see [Testing](#testing)) |
| `make test-infra-up` | `docker compose --profile test up -d --wait kafka postgres-test redis` | Disposable broker, test database and Redis for integration and end-to-end tests |
| `make test-infra-down` | `docker compose --profile test --profile supabase-test rm --stop --force postgres-test supabase-db-test` | Remove the test databases (volumes kept) |
| `make supabase-test-up` | `docker compose --profile supabase-test up -d --wait supabase-db-test` | Disposable Supabase Postgres for the Supabase fidelity run |
| `make app-up` | `docker compose --profile app up -d --build --wait api normalizer feature-generator` | Build and run the API, normalizer and feature generator containers |
| `make app-down` | `docker compose --profile app stop api normalizer feature-generator` | Stop them |
| `make test-e2e` | `python -m pytest tests/e2e` | End-to-end tests (opt-in with `TEST_E2E=1`; stops and restarts the test containers) |
| `make verify-phase1` | `python -m tests.e2e.phase1 --report docs/PHASE1_VERIFICATION_REPORT.md` | Phase 1 end-to-end verification ([VERIFICATION.md](VERIFICATION.md)) |
| `make coverage` | `python -m pytest --cov --cov-report=term-missing` | Tests with coverage |
| `make db-upgrade` | `python -m alembic upgrade head` | Apply all migrations |
| `make db-downgrade` | `python -m alembic downgrade -1` | Revert the latest migration |
| `make db-revision m="…"` | `python -m alembic revision --autogenerate -m "…"` | Generate a migration from model changes |
| `make db-current` | `python -m alembic current` | Show the applied revision |
| `make kafka-up` | `docker compose up -d --wait kafka` | Start only the local Kafka broker |
| `make kafka-topics` | `python scripts/kafka_create_topics.py` | Create missing ADIS topics (idempotent) |
| `make api` | `python -m apps.api` | Run the ingestion API ([API.md](API.md#running-locally)) |
| `make agent` | `python -m apps.agent run` | Run the endpoint agent ([AGENT.md](AGENT.md)) |
| `make agent-simulate` | `python -m apps.agent simulate` | Run the agent with synthetic telemetry (development only) |
| `make agent-status` | `python -m apps.agent status` | Agent identity, queue, quarantine and registration as JSON |
| `make normalizer` | `python -m apps.normalizer` | Run the normalization pipeline ([NORMALIZER.md](NORMALIZER.md)) |
| `make feature-generator` | `python -m apps.feature_generator` | Run streaming feature generation ([FEATURE_GENERATOR.md](FEATURE_GENERATOR.md)) |
| – | `python -m apps.agent generate {auth,flows} --count N [--batch]` | Print synthetic canonical events (development only) |
| `make schemas` | `python scripts/generate_event_schemas.py` | Regenerate the committed canonical event JSON Schema ([EVENT_SCHEMA.md](EVENT_SCHEMA.md#versioning)) |
| `make compose-config` | `docker compose config --quiet` | Validate compose file against `.env` |
| `make infra-up` | `docker compose up -d --wait` | Start local infrastructure |
| `make infra-down` | `docker compose down` | Stop infrastructure (keeps volumes) |
| `make infra-logs` | `docker compose logs -f --tail=100` | Follow infrastructure logs |
| `make check` | all of lint, typecheck, test, compose-config | Full validation |

In the direct commands, `python` means the virtual environment's interpreter.

## Local infrastructure

`docker-compose.yml` runs the local infrastructure and, with the `app` profile, the ADIS
services. Every port binds to `127.0.0.1`, and there are no default passwords. Each
service checks its own secret when it starts (Redis, Grafana and the test databases
refuse to start without theirs), so starting Kafka alone needs no secret at all.

| Service | Profile | Image | Host port | Notes |
|---|---|---|---|---|
| Kafka (KRaft, single node) | default | `apache/kafka:3.9.1` | `KAFKA_HOST_PORT` (9092) | Topic auto-creation disabled; advertises `KAFKA_ADVERTISED_HOST` (127.0.0.1); containers use `kafka:29092` |
| Redis | default | `redis:7.4-alpine` | `REDIS_HOST_PORT` (6379) | `REDIS_PASSWORD` required; it goes into a private config file, never onto a command line; runs as `redis`; persistence disabled (transient state only) |
| Prometheus | default | `prom/prometheus:v3.5.0` | `PROMETHEUS_HOST_PORT` (9090) | Scrapes the `app` profile's `api:8000`, `normalizer:9102`, `feature-generator:9103` and `fusion:9107` (`infrastructure/prometheus/prometheus.yml`) |
| Grafana | default | `grafana/grafana:12.1.1` | `GRAFANA_HOST_PORT` (3001) | Refuses to start without `GRAFANA_ADMIN_PASSWORD`; sign-up and anonymous access disabled; provisions the Prometheus data source and the *ADIS ingestion pipeline* dashboard (`infrastructure/grafana/provisioning/dashboards/json/adis-pipeline.json`: API and normalizer throughput, errors, latency p95, consumer lag, retries; feature vectors, generator lag and held events; final anomalies by outcome, statistical warm-up, degraded and quarantined inputs, detection latency p95, fusion retries and exhausted budgets) |
| `postgres-test` | `test` | `postgres:17-alpine` | `TEST_POSTGRES_HOST_PORT` (55432) | Disposable plain PostgreSQL for integration and end-to-end tests |
| `supabase-db-test` | `supabase-test` | `supabase/postgres:17.6.1.177` | `TEST_SUPABASE_DB_HOST_PORT` (55433) | Disposable Supabase Postgres (its roles, grants and extensions) for the fidelity tests |
| `api`, `normalizer`, `feature-generator`, `fusion` | `app` | built from `infrastructure/docker/Dockerfile` (`python:3.12-slim`) | `API_HOST_PORT` (8000) for the API; workers publish no port | Non-root, read-only file system, no capabilities, `restart: unless-stopped`, health checks; settings from `.env`, with container addresses (`kafka:29092`, `redis:6379`). `fusion` (`python -m apps.detector --fusion`) needs approved active IF and AE versions and their artifacts (`SUPABASE_URL`, `SUPABASE_SERVICE_ROLE_KEY`); start it once models are activated: `docker compose --profile app up -d --build fusion` |

Supabase itself is not part of the compose stack; see
[Database](#database-supabase-postgresql).

### Run the pipeline locally

The whole Phase 1 path (agent → API → Kafka → normalizer → PostgreSQL) on one machine:

1. `.env` from `.env.example`, with `TEST_POSTGRES_PASSWORD` set, `SUPABASE_DB_URL`
   pointing at the database (for the compose test database:
   `postgresql://adis_test:<TEST_POSTGRES_PASSWORD>@127.0.0.1:55432/adis_test`), and a
   token in `API_INGEST_TOKENS` (`python -c "import secrets; print(secrets.token_urlsafe(32))"`).
2. `make test-infra-up`, then `make kafka-topics` and `make db-upgrade`.
3. In four terminals: `make api`, `make normalizer`, `make feature-generator`, and
   `make agent-simulate` with `AGENT_TOKEN` set to the token (or `make agent` with
   `AGENT_LOG_FILES`).
4. Watch `curl http://127.0.0.1:8000/ready`, `curl http://127.0.0.1:9102/ready`,
   `curl http://127.0.0.1:9103/ready`, the JSON logs (`api_event_accepted`,
   `normalizer_event_stored`, `feature_generator_vector_stored`), and
   `SELECT count(*) FROM adis.security_events;` and
   `SELECT count(*) FROM adis.feature_vectors;`.

Or run the API, normalizer and feature generator in containers: `make app-up` (in
`.env`, a database on the host is `host.docker.internal`, not `127.0.0.1`).

## Kafka

### Starting Kafka locally

1. Create `.env` from `.env.example`. Kafka needs no secret; the other services each
   check their own when they start.
2. Start the broker. `--wait` returns once the healthcheck passes, typically 20–40 s on
   first start:

   ```bash
   make kafka-up
   ```

   Without make, run `docker compose up -d --wait kafka`. `make infra-up` starts the whole
   stack instead.
3. Create the ADIS topics. The broker has auto-creation disabled, so this step is
   required. It is idempotent and never alters existing topics:

   ```bash
   make kafka-topics
   ```

   Without make, run `python scripts/kafka_create_topics.py`.
4. Services on the host connect with `KAFKA_BOOTSTRAP_SERVERS=127.0.0.1:9092`, as in
   `.env.example` (the broker advertises `KAFKA_ADVERTISED_HOST`, `127.0.0.1` by
   default). Containers on the compose network use `kafka:29092`.

Useful commands (run inside the broker container; nothing extra to install):

```bash
docker compose exec kafka /opt/kafka/bin/kafka-topics.sh --bootstrap-server localhost:29092 --describe
```

```bash
docker compose exec kafka /opt/kafka/bin/kafka-console-consumer.sh --bootstrap-server localhost:29092 --topic adis.deadletter --from-beginning --property print.key=true --property print.headers=true
```

```bash
docker compose exec kafka /opt/kafka/bin/kafka-consumer-groups.sh --bootstrap-server localhost:29092 --describe --all-groups
```

To reset every topic and consumer offset, run `docker compose down -v`. This **deletes
all local Kafka data**, and Prometheus and Grafana data too. Then repeat steps 2–3.

### Topics

| Topic | Carries | Typical producer → consumer |
|---|---|---|
| `system_logs` | Accepted host, process and security-tool telemetry, not yet normalized | ingestion API, connectors → normalizer |
| `auth_events` | Accepted authentication and authorization telemetry, not yet normalized | ingestion API, connectors → normalizer |
| `network_flows` | Accepted network telemetry, not yet normalized | ingestion API, connectors → normalizer |
| `adis.security.events` | Normalized, deduplicated, stored canonical events of every category ([NORMALIZER.md](NORMALIZER.md)) | normalizer → feature generator |
| `adis.features` | One feature vector per event and feature schema version ([FEATURE_GENERATOR.md](FEATURE_GENERATOR.md)) | feature generator → detectors |
| `adis.features.windows` | Feature set 5.0 window vectors, one per active entity of an entity-scoped network per tick (`features.entity_window`, Step 2.20) | feature generator → (fusion, Step 2.21) |
| `adis.detector.scores` | Independent per-detector component scores (`detector.*_scored`); diagnostic only, never final anomalies | standalone IF/AE/statistical workers → operators |
| `adis.anomalies` | Final fused anomaly results only (`detector.anomaly_fused`, [FUSION.md](FUSION.md)) | fusion worker → immune engine, API |
| `adis.threats` | Threat assessments and recognitions (reserved: the immune engine persists threats and decisions in PostgreSQL and publishes nothing yet, OD-33) | immune engine → response engine, API |
| `adis.responses` | Selected responses, dry-run or executed | response engine → API |
| `adis.deadletter` | Records that could not be processed | any consumer → triage |

The catalogue is `packages.kafka.Topic`. Producers and consumers cannot use any other
topic name.

### Message format

Every record value is a UTF-8 JSON `EventEnvelope` (`packages.events`):

| Field | Type | Notes |
|---|---|---|
| `event_id` | UUID | Generated if omitted. Consumers deduplicate on it. |
| `event_version` | integer ≥ 1 | Schema version of `payload` for this `event_type`. |
| `event_type` | dotted lower-case, e.g. `auth.login_failed` | |
| `timestamp` | ISO 8601, UTC | When the event occurred. Other offsets are converted to UTC; naive values are rejected. |
| `producer` | service name | Normally the producing service's `APP_NAME`. |
| `trace_id` | 32 lowercase hex characters (W3C) | Generated if omitted. Derived events copy the causing event's `trace_id`. |
| `payload` | JSON object | Event-specific. Consumers validate it against the schema for `event_type` and `event_version`. |

Headers repeat the metadata (`adis-event-id`, `adis-event-type`, `adis-event-version`,
`adis-producer`, `adis-trace-id`, `content-type`) for triage without parsing. The value is
the source of truth.

### Producing and consuming

```python
from packages.config import AppSettings, KafkaSettings, load_settings
from packages.events import EventEnvelope
from packages.kafka import (
    DeadLetterPublisher,
    KafkaConsumer,
    KafkaProducer,
    MessageContext,
    NonRetriableError,
    Topic,
)


class DetectorSettings(AppSettings, KafkaSettings):
    """Configuration for the detector service."""


settings = load_settings(DetectorSettings)

async with KafkaProducer.from_settings(settings, client_id=settings.app_name) as producer:
    await producer.publish(
        Topic.ANOMALIES,
        EventEnvelope(
            event_type="detector.anomaly_detected",
            event_version=1,
            producer=settings.app_name,
            trace_id=source_event.trace_id,  # keep the causal chain
            payload={"score": 0.93},
        ),
        key=host_id,  # same key, same partition, same order
    )

    async def handle(event: EventEnvelope, context: MessageContext) -> None:
        if event.event_version != 1:
            raise NonRetriableError("unsupported event_version")  # dead-lettered at once
        ...  # other exceptions are retried with backoff, then dead-lettered

    consumer = KafkaConsumer.from_settings(
        settings,
        topics=[Topic.SECURITY_EVENTS],
        group_id="adis-detector",
        dead_letter=DeadLetterPublisher(producer),
    )
    await consumer.run(handle)  # until consumer.request_stop() / await consumer.stop()
```

- **At-least-once delivery.** A record can be delivered more than once, after a retry,
  a rebalance or a restart, so handlers must be idempotent (deduplicate on `event_id`).
  Ordering is guaranteed per partition, which means per key.
- **Commits** happen only after the handler succeeds or the dead-letter write succeeds.
- **Graceful shutdown.** Call `consumer.request_stop()` from a signal handler, or
  `await consumer.stop()`. The record in progress finishes, uncommitted records go to the
  next consumer, and then the group is left. Stop producers last: `stop()` flushes
  pending records.

### Dead-letter handling

A record goes to `adis.deadletter` when:

- its value is not a valid envelope (a poison message; no retries);
- the handler raises `NonRetriableError`;
- the handler keeps failing after `KAFKA_RETRY_MAX_ATTEMPTS` attempts.

The dead-letter record keeps the original **value and key byte for byte** and the
original headers, and adds:

| Header | Meaning |
|---|---|
| `adis-dlq-original-topic` / `-partition` / `-offset` / `-timestamp-ms` | Where the record came from |
| `adis-dlq-consumer-group` | Which consumer failed |
| `adis-dlq-error-type` / `adis-dlq-error-message` | Exception class and message (truncated to 1024 characters) |
| `adis-dlq-attempts` | Attempts made |
| `adis-dlq-failed-at` | When it was dead-lettered (UTC) |

- Use `DeadLetterRecord.from_message(...)` to parse one programmatically.
- To replay a record after a fix, re-publish its value and key unchanged to
  `adis-dlq-original-topic`. Replay tooling is not built yet.
- If the dead-letter topic itself is unreachable, the consumer stops with an error and
  commits nothing, so the record is retried after a restart and never lost.
- Handlers must not put secrets in exception messages, because they are persisted in
  these headers.
- `KafkaConsumer` refuses to subscribe to `adis.deadletter`. Triage tools read it with
  a plain client, as in the command above.

### Kafka integration tests

Run them against the local broker, which must be disposable because the tests write
records and dead letters:

```bash
make kafka-up
```

```bash
TEST_KAFKA_BOOTSTRAP_SERVERS=127.0.0.1:9092 python -m pytest tests/integration/kafka
```

| Variable | Read by | Description |
|---|---|---|
| `TEST_KAFKA_BOOTSTRAP_SERVERS` | Kafka integration tests only (from the environment, not `.env`) | Bootstrap servers of a disposable broker. The tests create the topics themselves. |

## Database (Supabase PostgreSQL)

### Ground rules

- **Source of truth.** Supabase PostgreSQL holds all durable ADIS state. Backend services
  reach it through `packages/database` (SQLAlchemy 2 async + asyncpg) over a PostgreSQL
  connection. Business logic never imports the Supabase Python SDK. The SDK may later be
  used behind adapters for Auth or Storage only.
- **Private schema.** Every ADIS table lives in the `adis` schema, which Supabase's Data API
  (PostgREST) does not expose. Do **not** add `adis` to *Dashboard → API settings → Exposed
  schemas*. Anything exposed there is reachable with the anon key, and needs row-level
  security and reviewed policies first.
- **Two kinds of migrations.**
  - Alembic (`alembic.ini`, `packages/database/migrations/`) owns the `adis` schema.
  - `supabase/migrations/` is reserved for Supabase-platform SQL managed with the Supabase
    CLI: RLS policies, storage buckets, auth hooks.
  - Apply Supabase migrations first, then Alembic.

### Using the database from code

```python
from packages.config import AppSettings, DatabaseSettings, load_settings
from packages.database import Database


class ServiceSettings(AppSettings, DatabaseSettings):
    """Configuration for a service that uses the database."""


settings = load_settings(ServiceSettings)
database = Database.from_settings(settings, application_name=settings.app_name)

async with database.transaction() as session:  # commits on success, rolls back on error
    ...  # repositories share this session

health = await database.health_check()  # DatabaseHealth; never raises
await database.dispose()  # at shutdown (or use `async with database:`)
```

With FastAPI (once `apps/api` exists), inject one transactional session per request:

```python
database = Database.from_settings(settings, application_name=settings.app_name)


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncIterator[None]:
    yield
    await database.dispose()


app = FastAPI(lifespan=lifespan)
SessionDep = Annotated[AsyncSession, Depends(database.provide_session)]
```

- Create one `Database` per process. The engine connects lazily, so creating it at
  application construction is safe.
- The unit of work (`transaction()` or `provide_session`) owns commit and rollback.
  Repositories (subclasses of `packages.database.Repository`) never commit.
- `database.session()` is for reads. Its implicit transaction is rolled back on close.
- New ORM models subclass `packages.database.Base` and live in
  `packages/database/models/` (exported from its `__init__`), which `env.py` imports so
  autogenerate sees every table. The tables are described in
  [DATA_MODEL.md](DATA_MODEL.md).

### Migrations

- `make db-upgrade` applies migrations. `env.py` reads `SUPABASE_DB_URL` and `DB_*` exactly
  like the services, including the `APP_ENV` fail-fast rules.
- `make db-revision m="add hosts table"` autogenerates a revision from model changes, then
  runs ruff on it. Always review the generated file. Autogenerate only ever looks at the
  `adis` schema.
- `python -m alembic upgrade head --sql` renders the SQL without connecting, for review.
- Run migrations over a direct connection or the session pooler, never the transaction
  pooler. For long migrations, raise `DB_COMMAND_TIMEOUT_SECONDS` for that run.

### Local Supabase

1. Install the [Supabase CLI](https://supabase.com/docs/guides/local-development/cli/getting-started)
   (Windows: Scoop, or `npx supabase`). It needs Docker Desktop running.
2. First time only: run `supabase init` at the repository root and commit the generated
   `supabase/config.toml`. `supabase/migrations/` already exists.
3. `supabase start`. Then `supabase status` prints the API URL (`http://127.0.0.1:54321`),
   the database URL (`postgresql://postgres:postgres@127.0.0.1:54322/postgres`), and the
   anon and service_role keys. Newer CLI versions call these the publishable and secret keys.
4. Set these in `.env`:

   ```dotenv
   APP_ENV=development
   SUPABASE_URL=http://127.0.0.1:54321
   SUPABASE_ANON_KEY=<anon key from supabase status>
   SUPABASE_SERVICE_ROLE_KEY=<service_role key from supabase status>
   SUPABASE_DB_URL=postgresql+asyncpg://postgres:postgres@127.0.0.1:54322/postgres
   DB_SSL_MODE=disable
   ```

   The `postgres`/`postgres` credentials are the CLI's local defaults and exist only on
   your machine.
5. `make db-upgrade`.
6. `supabase db reset` wipes the local database and re-applies `supabase/migrations/`. Run
   `make db-upgrade` again afterwards. Studio is at `http://127.0.0.1:54323`.

### Integration tests

Integration tests run only when `TEST_DATABASE_URL` is set, and are skipped otherwise. It
must point at a **disposable** database: the tests create and drop tables and run
migrations. Never point it at staging or production.

- **Against the compose test database** (recommended). Set `TEST_POSTGRES_PASSWORD` in
  `.env`, run `make test-infra-up` (Kafka plus `postgres-test`, profile `test`), then:

  ```bash
  export TEST_DATABASE_URL=postgresql://adis_test:<TEST_POSTGRES_PASSWORD>@127.0.0.1:55432/adis_test
  export TEST_KAFKA_BOOTSTRAP_SERVERS=127.0.0.1:9092
  make test-integration
  ```

- **Beside a running live stack** (the `adis` project's containers up): run the test
  services under their own project and network, so the live services never see the test
  broker as `kafka`:

  ```bash
  COMPOSE_PROJECT_NAME=adis-test docker compose --profile test up -d --wait kafka postgres-test redis
  export TEST_KAFKA_CONTAINER=adis-test-kafka-1 TEST_DATABASE_CONTAINER=adis-test-postgres-test-1 TEST_REDIS_CONTAINER=adis-test-redis-1
  ```

  For the Storage harness under that project, also set
  `TEST_STORAGE_NETWORK=adis-test_default`. On Windows, Hyper-V may reserve the default
  test ports (55432–55434; see `netsh interface ipv4 show excludedportrange
  protocol=tcp`): then set `TEST_POSTGRES_HOST_PORT`, `TEST_SUPABASE_DB_HOST_PORT` and
  `TEST_STORAGE_HOST_PORT` to free ports and use them in `TEST_DATABASE_URL`.

- **Against local Supabase:**
  `TEST_DATABASE_URL=postgresql+asyncpg://postgres:postgres@127.0.0.1:54322/postgres`.

The migration role's default schema must not be `adis`, or autogenerate would propose
re-creating every table. A role *named* `adis` gets that default from the standard
`search_path` (`"$user", public`). This is why the test role is `adis_test`, and
migrations refuse such a connection with instructions.

- **Against Supabase Postgres** (`make supabase-test-up`, profile `supabase-test`): the
  same suites against the image Supabase projects run, with its `anon`/`authenticated`
  roles. `tests/integration/database/test_supabase_roles.py` then checks that those roles
  cannot reach `adis.*`; on plain PostgreSQL it is skipped, unless
  `TEST_DATABASE_IS_SUPABASE=1` requires the roles:

  ```bash
  export TEST_DATABASE_URL=postgresql://postgres:<TEST_SUPABASE_DB_PASSWORD>@127.0.0.1:55433/postgres
  export TEST_DATABASE_IS_SUPABASE=1
  python -m pytest tests/integration/database
  DB_TRANSACTION_POOLER=true python -m pytest tests/integration/database
  ```

  The second run exercises the transaction-pooler settings (`NullPool`, no prepared
  statement cache) against it. A hosted project (Supavisor, `sslmode=require`) is still
  to be verified before production.

| Variable | Read by | Description |
|---|---|---|
| `TEST_DATABASE_URL` | integration tests only (from the environment, not `.env`) | DSN of a disposable PostgreSQL database. |
| `TEST_DATABASE_IS_SUPABASE` | Supabase fidelity tests | `1` makes missing Supabase roles a failure instead of a skip. |

### Staging and production Supabase

- **One project per environment.** Staging and production are separate Supabase projects.
  Never share a database across environments, and never point a development machine at
  production.
- **Choosing the connection string** (*Dashboard → Connect*):

  | Mode | Endpoint | Use for | Settings |
  |---|---|---|---|
  | Direct | `db.<project-ref>.supabase.co:5432` | Long-running services, migrations (IPv6 unless the IPv4 add-on is enabled) | `DB_TRANSACTION_POOLER=false` |
  | Session pooler (Supavisor) | `<pooler-host>:5432`, user `postgres.<project-ref>` | Long-running services and migrations from IPv4-only networks | `DB_TRANSACTION_POOLER=false` |
  | Transaction pooler (Supavisor) | `<pooler-host>:6543`, user `postgres.<project-ref>` | Many short-lived or serverless workers. Never migrations | `DB_TRANSACTION_POOLER=true` |

- **Connection string pitfalls** (seen on the first hosted setup):
  - The pooler host is `aws-0-<region>` or `aws-1-<region>` depending on the project;
    copy it from *Dashboard → Connect*. The wrong one answers "tenant/user not found".
  - Reserved characters in the password must be percent-encoded (`@` → `%40`). A raw
    `@` is refused at start-up with that hint; otherwise part of the password would
    become the host name and fail as a DNS error.
  - The direct host is IPv6-only without the IPv4 add-on; on an IPv4-only network it
    does not even resolve. Use the session pooler.
  - Behind Supavisor, `application_name` reads `Supavisor`: the name each ADIS service
    sets is not visible in `pg_stat_activity`. Use the service logs to tell them apart.
- **Latency to a distant region.** Each round trip costs the network latency, and a
  pooled query takes several (the first connection, with TLS and SCRAM through the
  pooler, many more). From a network about 300 ms away, the first connection took about
  6 s: raise `DB_CONNECT_TIMEOUT_SECONDS` (20) and `DB_HEALTH_CHECK_TIMEOUT_SECONDS`
  (15), or choose a region close to the services.
- **Pool sizing.** Each process holds up to `DB_POOL_SIZE + DB_MAX_OVERFLOW` connections.
  Keep that times the number of replicas below the project's connection limit (set by its
  compute size), with headroom for migrations, Studio and Supabase's own services.
- **TLS.** Use `DB_SSL_MODE=require` at minimum. `verify-full` also verifies the server
  certificate:
  - Download the CA certificate from *Dashboard → Database settings → SSL configuration*.
  - Point `PGSSLROOTCERT` at it. asyncpg falls back to `~/.postgresql/root.crt`, or
    `%APPDATA%\postgresql\root.crt` on Windows.
  - Also enable *Enforce SSL* on the project.
- **Secrets.** The deployment platform's secret store supplies them as environment
  variables. They never go in committed files, or in `.env` on shared machines.
  `APP_ENV=staging` or `production` makes every development default invalid, so each
  endpoint and `DB_SSL_MODE` must be set explicitly.
- **Deploy order:**
  1. If `supabase/migrations/` changed, apply it: `supabase link --project-ref <ref>`, then
     `supabase db push`.
  2. Run `python -m alembic upgrade head` from a trusted CI runner with that environment's
     variables, over a direct or session connection.
  3. Roll out the services.

## Configuration

### How it works

All configuration is read through `packages/config`, built on Pydantic Settings.

- **Sections.** Variables are grouped into sections (`AppSettings`, `SupabaseSettings`,
  `DatabaseSettings`, `RedisSettings`, `KafkaSettings`, `AuthSettings`,
  `ModelStorageSettings`). Each service composes only the sections it needs, so a service
  never holds a secret it has no use for:

  ```python
  from packages.config import AppSettings, KafkaSettings, RedisSettings, load_settings


  class DetectorSettings(AppSettings, KafkaSettings, RedisSettings):
      """Configuration for the detector service."""


  settings = load_settings(DetectorSettings)  # once, at start-up
  ```

  Pass the resulting object to components through dependency injection. Do not store it in
  module-level state.
- **Sources and precedence.** Real environment variables, then a `.env` file in the working
  directory, then defaults. Names are unprefixed and case-insensitive. Empty values count as
  unset.
- **Environments.** `APP_ENV=development` and `APP_ENV=test` may fall back to the
  *development defaults* listed below. In `staging` and `production`, every variable that
  has a development default must be set explicitly, or start-up fails.
- **Secrets** have no default in any environment. A missing or blank secret always fails
  start-up.
- **Fail fast, all at once.** `load_settings` raises `ConfigurationError`, which lists
  every missing or invalid variable in one message.
- **Immutable.** Settings objects cannot be modified after loading.

### Never log secrets

- Secret fields are `SecretStr`. `repr`, `str` and `model_dump(mode="json")` show
  `**********`. Call `.get_secret_value()` only where the value is handed to a client.
- To log the effective configuration, use `settings.redacted()`. It is keyed by variable
  name and masks every secret.
- `ConfigurationError` names variables but never their values, and it does not chain the
  underlying pydantic error, so it is safe to log.
- Always load through `load_settings`. Never log `ValidationError.errors()` from a settings
  class yourself, because that output includes raw input values.

### Variable reference: ADIS services

*Staging / production* says what happens when the variable is unset while `APP_ENV` is
`staging` or `production`.

#### Application: `AppSettings` (every service)

| Variable | Allowed values | Secret | Development default | Staging / production | Description |
|---|---|---|---|---|---|
| `APP_ENV` | `development`, `test`, `staging`, `production` (case-insensitive) | no | `development` | Must be set; if unset the process runs as development | Deployment environment; decides whether development defaults are allowed. |
| `APP_NAME` | `[A-Za-z0-9][A-Za-z0-9._-]{0,63}` | no | `adis` | Optional (`adis`) | Service name used in logs and metrics. Set it per service, e.g. `adis-detector`. |
| `LOG_LEVEL` | `DEBUG`, `INFO`, `WARNING`, `ERROR`, `CRITICAL` (case-insensitive) | no | `INFO` | Optional (`INFO`) | Minimum log level. |
| `DRY_RUN` | boolean (`true`/`false`, `1`/`0`, `yes`/`no`, `on`/`off`) | no | `true` | Optional (`true`) | Global safety switch. When true, response actions are recorded but never executed. Defaults to `true` in every environment. |
| `PROMETHEUS_ENABLED` | boolean | no | `true` | Optional (`true`) | Whether the API and the normalizer serve Prometheus metrics at `/metrics`. |
| `LOG_EVENT_LIFECYCLE` | boolean | no | `true` | Optional (`true`) | Log one line per event with its `event_id` and `trace_id`: the API's `api_event_accepted`, and the normalizer's `normalizer_event_stored`/`normalizer_event_duplicate`. Turn it off only if the volume is a problem; tracing then relies on Kafka headers and `metadata.adis_ingestion`. |

#### Supabase platform API: `SupabaseSettings`

| Variable | Allowed values | Secret | Development default | Staging / production | Description |
|---|---|---|---|---|---|
| `SUPABASE_URL` | http(s) URL | no | `http://127.0.0.1:54321` (Supabase CLI) | **Required** | Supabase project API URL, e.g. `https://<project-ref>.supabase.co`. |
| `SUPABASE_ANON_KEY` | non-blank string | **yes** | none | **Required** | Anon (publishable) key; access is limited by row-level security. |
| `SUPABASE_SERVICE_ROLE_KEY` | non-blank string | **yes** | none | **Required** | Service role key; bypasses row-level security. Backend services only; never expose it to the frontend. |

#### Supabase PostgreSQL: `DatabaseSettings`

| Variable | Allowed values | Secret | Development default | Staging / production | Description |
|---|---|---|---|---|---|
| `SUPABASE_DB_URL` | single-host DSN, scheme `postgresql://`, `postgres://` or `postgresql+asyncpg://` (the asyncpg driver is always used) | **yes** | none | **Required** | Connection to the source-of-truth database. Local CLI: `postgresql+asyncpg://postgres:<password>@127.0.0.1:54322/postgres`. See [choosing the connection string](#staging-and-production-supabase). |
| `DB_SSL_MODE` | `disable`, `prefer`, `require`, `verify-ca`, `verify-full` (case-insensitive) | no | `prefer` | **Required**; production: `require`, `verify-ca` or `verify-full` | TLS mode with libpq semantics. Production refuses `disable` and `prefer`. Hosted Supabase: `require` or stricter. |
| `DB_TRANSACTION_POOLER` | boolean | no | `false` | Optional (`false`) | Set `true` only when `SUPABASE_DB_URL` targets the Supavisor transaction pooler (port 6543). SQLAlchemy then skips client-side pooling and prepared statements are made pooler-safe. The pool variables below are ignored. |
| `DB_POOL_SIZE` | integer 1–100 | no | `5` | Optional (`5`) | Connections kept open per process. |
| `DB_MAX_OVERFLOW` | integer 0–100 | no | `10` | Optional (`10`) | Extra connections allowed under burst load, closed when returned. |
| `DB_POOL_TIMEOUT_SECONDS` | number > 0, ≤ 300 | no | `30` | Optional (`30`) | Maximum wait for a free pooled connection before failing. |
| `DB_POOL_RECYCLE_SECONDS` | integer 60–86400 | no | `1800` | Optional (`1800`) | Connections older than this are replaced, which avoids server-side idle disconnects. |
| `DB_CONNECT_TIMEOUT_SECONDS` | number > 0, ≤ 300 | no | `10` | Optional (`10`) | Timeout for establishing a new connection. |
| `DB_COMMAND_TIMEOUT_SECONDS` | number > 0, ≤ 86400 | no | `60` | Optional (`60`) | Client-side timeout per statement. Raise it for long migration runs. |
| `DB_HEALTH_CHECK_TIMEOUT_SECONDS` | number > 0, ≤ 60 | no | `5` | Optional (`5`) | Upper bound for `Database.health_check()`. |

#### Redis: `RedisSettings`

| Variable | Allowed values | Secret | Development default | Staging / production | Description |
|---|---|---|---|---|---|
| `REDIS_URL` | `redis://` or `rediss://` DSN | **yes** | none | **Required** | Cache, fast immune-memory lookup, transient state and rate counters. For the compose stack: `redis://:<REDIS_PASSWORD>@localhost:6379/0`. |
| `REDIS_KEY_PREFIX` | `[a-z][a-z0-9_-]{0,31}` | no | `adis` | Optional (`adis`) | First segment of every key (`<prefix>:<namespace>:...`), so several deployments can share one Redis. |
| `REDIS_CONNECT_TIMEOUT_SECONDS` | number > 0, ≤ 60 | no | `2` | Optional (`2`) | Timeout for opening a connection. |
| `REDIS_SOCKET_TIMEOUT_SECONDS` | number > 0, ≤ 60 | no | `2` | Optional (`2`) | Timeout for one command; a slow Redis fails fast instead of blocking requests. |
| `REDIS_HEALTH_CHECK_TIMEOUT_SECONDS` | number > 0, ≤ 60 | no | `2` | Optional (`2`) | Upper bound for the `PING` health check. |

#### Kafka: `KafkaSettings`

| Variable | Allowed values | Secret | Development default | Staging / production | Description |
|---|---|---|---|---|---|
| `KAFKA_BOOTSTRAP_SERVERS` | comma-separated `host:port` (IPv6 as `[addr]:port`) | no | `localhost:9092` | **Required** | Brokers to bootstrap from. Whitespace around entries is removed. |
| `KAFKA_CLIENT_ID` | `[A-Za-z0-9][A-Za-z0-9._-]{0,63}` | no | `adis` | Optional (`adis`) | Client id reported to brokers. Set it per service. |
| `KAFKA_SECURITY_PROTOCOL` | `PLAINTEXT`, `SSL`, `SASL_PLAINTEXT`, `SASL_SSL` (case-insensitive) | no | `PLAINTEXT` | **Required**; production: `SSL` or `SASL_SSL` | Broker connection protocol. `SSL` and `SASL_SSL` verify the broker against the system trust store. `SASL_*` need `KAFKA_SASL_MECHANISM`, `KAFKA_SASL_USERNAME` and `KAFKA_SASL_PASSWORD`. Production refuses unencrypted protocols. |
| `KAFKA_TOPIC_PARTITIONS` | integer 1–1000 | no | `3` | Optional (`3`) | Partitions per topic when `make kafka-topics` creates it. Existing topics are never changed. |
| `KAFKA_TOPIC_REPLICATION_FACTOR` | integer 1–10 | no | `1` | **Required** | Replicas per partition at creation time. Use 3 on production clusters; `min.insync.replicas` becomes 2 from a factor of 3 upward. |
| `KAFKA_TOPIC_RETENTION_HOURS` | integer 1–87600 | no | `168` | Optional (`168`) | Retention of every topic except the dead-letter topic. |
| `KAFKA_DEADLETTER_RETENTION_HOURS` | integer 1–87600 | no | `720` | Optional (`720`) | Retention of `adis.deadletter`, longer so failures can be triaged. |
| `KAFKA_RETRY_MAX_ATTEMPTS` | integer 1–20 | no | `5` | Optional (`5`) | Total attempts, including the first, for publishing and for message handlers before dead-lettering. |
| `KAFKA_RETRY_INITIAL_BACKOFF_MS` | integer 1–60000 | no | `100` | Optional (`100`) | Backoff ceiling before the first retry. It doubles per retry, with jitter. |
| `KAFKA_RETRY_MAX_BACKOFF_MS` | integer 1–300000, ≥ `KAFKA_RETRY_INITIAL_BACKOFF_MS` | no | `10000` | Optional (`10000`) | Upper bound of any single backoff. |
| `KAFKA_SASL_MECHANISM` | `PLAIN`, `SCRAM-SHA-256`, `SCRAM-SHA-512` | no | none | Required with `SASL_*` | SASL mechanism; required, with the username and password, when `KAFKA_SECURITY_PROTOCOL` is `SASL_SSL` or `SASL_PLAINTEXT`. |
| `KAFKA_SASL_USERNAME` | string | no | none | Required with `SASL_*` | SASL user name. |
| `KAFKA_SASL_PASSWORD` | string | **yes** | none | Required with `SASL_*` | SASL password. |

#### JWT validation: `AuthSettings`

| Variable | Allowed values | Secret | Development default | Staging / production | Description |
|---|---|---|---|---|---|
| `JWT_AUDIENCE` | non-empty string | no | `authenticated` | **Required** | Expected `aud` claim of Supabase-issued access tokens. |
| `JWT_ISSUER` | http(s) URL, compared verbatim | no | `http://127.0.0.1:54321/auth/v1` | **Required** | Expected `iss` claim. For Supabase this is `<SUPABASE_URL>/auth/v1`. |

#### Model storage: `ModelStorageSettings`

| Variable | Allowed values | Secret | Development default | Staging / production | Description |
|---|---|---|---|---|---|
| `MODEL_STORAGE_BUCKET` | 3–63 characters of `[a-z0-9._-]`, starting and ending alphanumeric | no | `adis-models` | **Required** | Supabase Storage bucket that holds trained model artifacts. |
| `MODEL_LOCAL_CACHE` | filesystem path | no | `ml/models` (relative to the working directory) | **Required** | Local directory where model artifacts are cached. Never committed. |
| `MODEL_STORAGE_TIMEOUT_SECONDS` | >0 and ≤300 seconds | no | `60` | `60` | Total bound for each private Storage request; supplied by `SupabaseStorageSettings`. |

#### Ingestion API: `ApiSettings`

| Variable | Allowed values | Secret | Development default | Staging / production | Description |
|---|---|---|---|---|---|
| `API_HOST` | IP address or hostname | no | `127.0.0.1` | **Required** | Listen address. Use `0.0.0.0` inside a container. |
| `API_PORT` | integer 1–65535 | no | `8000` | Optional (`8000`) | Listen port. |
| `API_MAX_REQUEST_BYTES` | integer 1024–33554432 | no | `1048576` | Optional (`1048576`) | Largest accepted request body. Checked against `Content-Length` and while streaming, so oversized bodies are never buffered. A single event is also capped at 131,072 bytes by the canonical schema. |
| `API_MAX_BATCH_SIZE` | integer 1–10000 | no | `500` | Optional (`500`) | Most events per `POST /api/v1/events/batch`. |
| `API_RATE_LIMIT_EVENTS` | integer ≥ `API_MAX_BATCH_SIZE` | no | `6000` | Optional (`6000`) | Events each client may submit per window (token bucket; a batch costs one unit per event). |
| `API_RATE_LIMIT_WINDOW_SECONDS` | integer 1–3600 | no | `60` | Optional (`60`) | Window in which the rate-limit budget fully refills. |
| `API_PUBLISH_TIMEOUT_SECONDS` | number > 0, ≤ 60 | no | `5` | Optional (`5`) | Upper bound for Kafka acknowledgements per request. When exceeded the API answers `503`, and the readiness check uses the same bound. |
| `API_MAX_CONCURRENT_REQUESTS` | integer 1–100000 | no | `256` | Optional (`256`) | Requests handled at once (uvicorn `limit_concurrency`); extra requests get `503` at once instead of queuing in memory. |
| `API_RATE_LIMIT_BACKEND` | `memory`, `redis` | no | `memory` | Optional (`memory`) | `memory`: a budget per process. `redis`: one budget shared by every replica (needs `REDIS_URL`); if Redis fails, the API falls back to the per-process budget and reports `redis: unavailable` in `/ready`. |
| `API_INGEST_TOKENS` | `client:token[,client:token…]`; client `[A-Za-z0-9._-]`, token 32–256 of `[A-Za-z0-9._~+/=-]` | **yes** | none | **Required** | Per-client bearer tokens. The client id labels rate limits, logs and the `adis-ingest-client` Kafka header. Generate tokens with `python -c "import secrets; print(secrets.token_urlsafe(32))"`. |
| `API_INGEST_CLIENT_HOSTS` | `client=host[\|host…][,client=host…]`; client as in `API_INGEST_TOKENS`, host a canonical `host_id` | no | empty | **Required for every `agent-<uuid>` client** (staging, production) | Hosts each client's token may write. A listed client gets `422 host_mismatch` for any other `host_id` (or none). Unlisted clients may name any host, so an unlisted agent-bound token could drive threats and recommendations against another host (OD-34). Start-up fails on an unknown client, a malformed entry, or, in staging and production, an unlisted agent-bound client. |

#### Endpoint agent: `AgentSettings`

| Variable | Allowed values | Secret | Development default | Staging / production | Description |
|---|---|---|---|---|---|
| `AGENT_SERVER_URL` | http(s) URL | no | `http://127.0.0.1:8000` | **Required, https only** | Base URL of the ingestion API. |
| `AGENT_TOKEN` | non-blank string | **yes** | none | **Required** | Bearer token; must match an entry of `API_INGEST_TOKENS`. |
| `AGENT_NAME` | `[A-Za-z0-9][A-Za-z0-9._-]{0,63}` | no | the host name | Optional (host name) | Human-readable agent name used in registration and `source_name`. |
| `AGENT_DATA_DIR` | directory path | no | `.adis-agent` | **Required** | Holds the stable identity (`agent_id`) and the local spool (`spool.sqlite3`). Must persist across restarts. |
| `AGENT_FLUSH_INTERVAL_SECONDS` | number > 0, ≤ 3600 | no | `5` | Optional (`5`) | Longest wait before buffered events are sent; a full batch is sent immediately. |
| `AGENT_BATCH_SIZE` | integer 1–10000 | no | `100` | Optional (`100`) | Events per request. Keep it ≤ the server's `API_MAX_BATCH_SIZE`; the agent halves it after a `413`. |
| `AGENT_MAX_QUEUE_EVENTS` | integer 1–10000000 | no | `100000` | Optional (`100000`) | Most events buffered locally. When full, collectors pause; nothing is dropped. |
| `AGENT_RETRY_INITIAL_BACKOFF_SECONDS` | number > 0, ≤ 3600 | no | `1` | Optional (`1`) | First retry delay. It doubles per failure, with jitter. |
| `AGENT_RETRY_MAX_BACKOFF_SECONDS` | number ≥ initial, ≤ 86400 | no | `300` | Optional (`300`) | Retry delay ceiling. Retries continue indefinitely. |
| `AGENT_HTTP_TIMEOUT_SECONDS` | number > 0, ≤ 300 | no | `10` | Optional (`10`) | Timeout per HTTP request. |
| `AGENT_LOG_FILES` | comma-separated paths | no | empty | Optional | Log files to tail; empty disables the log collector. |
| `AGENT_LOG_POLL_INTERVAL_SECONDS` | number > 0, ≤ 3600 | no | `1` | Optional (`1`) | How often log files are checked for new lines. |
| `AGENT_LOG_READ_FROM_START` | boolean | no | `false` | Optional (`false`) | For files without a checkpoint, start at the beginning instead of the end. |
| `AGENT_SIMULATE_AUTH_PER_MINUTE` | integer 0–60000 | no | `0` | Must be `0` | Synthetic authentication events per minute (development and test only). |
| `AGENT_SIMULATE_FLOWS_PER_MINUTE` | integer 0–60000 | no | `0` | Must be `0` | Synthetic network flows per minute (development and test only). |
| `AGENT_SPOOL_ENCRYPTION` | boolean | no | `true` | Optional (`true`) | Encrypt queued and quarantined events at rest with AES-256-GCM ([AGENT.md](AGENT.md#encryption-at-rest)). |
| `AGENT_SPOOL_KEY` | 32 bytes, base64url | **yes** | none (optional) | Optional | Supplies the spool key from a secret store instead of the key file in `AGENT_DATA_DIR`. Changing it makes the queued events unreadable (the spool is set aside). |
| `AGENT_WINDOWS_EVENTLOG_CHANNELS` | comma-separated channel names | no | empty | Optional | Windows Event Log channels for system logs (e.g. `System,Application`); empty disables the collector. |
| `AGENT_WINDOWS_EVENTLOG_LEVELS` | comma list of `critical`, `error`, `warning`, `information`, `verbose` | no | `critical,error,warning` | Optional | Levels collected from those channels. |
| `AGENT_WINDOWS_EVENTLOG_EXTRA_EVENT_IDS` | comma-separated integers 0–65535 | no | `1,12,13,19,104,1033,1034,1074,6005,6006,7040,7045,11707,11724` | Optional | Event IDs collected at any level (time change, boot/shutdown, log cleared, service installed, software installed/removed...). |
| `AGENT_WINDOWS_EVENTLOG_EXCLUDE_EVENT_IDS` | comma-separated integers 0–65535 | no | `10016` | Optional | Event IDs never collected. |
| `AGENT_WINDOWS_EVENTLOG_BACKFILL_MINUTES` | integer 0–10080 | no | `0` | Optional (`0`) | First run only: also collect this many minutes of history (Event Log collectors). |
| `AGENT_WINDOWS_EVENTLOG_POLL_INTERVAL_SECONDS` | number > 0, ≤ 3600 | no | `5` | Optional (`5`) | How often the Event Log channels are read. |
| `AGENT_WINDOWS_EVENTLOG_INCLUDE_MESSAGE` | boolean | no | `false` | Optional (`false`) | Also send the rendered message text (redacted, truncated). |
| `AGENT_WINDOWS_SECURITY_ENABLED` | boolean | no | `false` | Optional | Collect logons and logoffs from the Security log (needs "Event Log Readers" or an elevated agent). |
| `AGENT_WINDOWS_SECURITY_EXCLUDE_LOGON_TYPES` | comma-separated integers 0–15 | no | `5` | Optional (`5`) | Logon types never collected (5 = service). |
| `AGENT_SESSION_LOGON_TYPES` | comma-separated integers 0–15 | no | `2,7,10,11` | Optional | Windows logon types that open a session vector (interactive, unlock, remote interactive, cached). |
| `AGENT_SESSION_FAILURE_WINDOW_SECONDS` | integer 60–86400 | no | `3600` | Optional (`3600`) | Failed logons in this window before a session count in its vector. |
| `AGENT_SESSION_MAX_OPEN` | integer 10–100000 | no | `1000` | Optional (`1000`) | Most sessions (and accounts with failures) tracked at once. |
| `AGENT_PCAP_FILES` | comma-separated paths | no | empty | Optional | PCAP/PCAPNG files to turn into flows (read once, again when changed); empty disables the collector. |
| `AGENT_FLOW_IDLE_TIMEOUT_SECONDS` | number > 0, ≤ 3600 | no | `30` | Optional (`30`) | A flow ends after this long without packets. |
| `AGENT_FLOW_ACTIVE_TIMEOUT_SECONDS` | number ≥ idle, ≤ 86400 | no | `120` | Optional (`120`) | Long flows are reported in pieces of this length. |
| `AGENT_FLOW_MAX_ACTIVE` | integer 100–5000000 | no | `100000` | Optional | Flow table size (bounded memory); the oldest flow ends when it is full. |
| `AGENT_FLOW_ALLOWED_NETWORKS` | comma-separated CIDRs | no | empty | Optional; required with promiscuous capture | Only flows touching these networks are reported; with promiscuous capture they also limit the capture filter. |
| `AGENT_LIVE_CAPTURE_INTERFACE` | interface name, `#index` or description | no | empty | Optional | Interface to capture packet headers on (needs Npcap or libpcap, installed by an administrator); empty disables live capture. |
| `AGENT_LIVE_CAPTURE_AUTHORIZED` | boolean | no | `false` | **Must be `true` with an interface** | Explicit confirmation that you own the network or are authorized to monitor it. |
| `AGENT_LIVE_CAPTURE_PROMISCUOUS` | boolean | no | `false` | Optional (`false`) | Capture other hosts' traffic too (lab networks only; needs `AGENT_FLOW_ALLOWED_NETWORKS`). |
| `AGENT_LIVE_CAPTURE_SNAPLEN` | integer 96–65535 | no | `160` | Optional (`160`) | Bytes captured per packet: headers only. |
| `AGENT_LIVE_CAPTURE_FILTER` | BPF expression | no | empty | Optional | Extra capture filter, combined with the built-in own-traffic filter. |
| `AGENT_NETFLOW_EXPORTERS` | `NAME=ADDRESS[,...]` | no | empty | Required for flow collection | Authorized NetFlow/IPFIX exporters; records from other addresses are refused. The name becomes the flows' `host_id`. |
| `AGENT_NETFLOW_GOFLOW2_PATH` | file path | no | empty | Optional | GoFlow2 executable the agent runs as a child process. |
| `AGENT_NETFLOW_MAPPING_FILE` | file path | no | `infrastructure/goflow2/adis-mapping.yaml` | Optional | GoFlow2 output mapping used with `AGENT_NETFLOW_GOFLOW2_PATH`. |
| `AGENT_NETFLOW_LISTEN` | `HOST:PORT` (one address, never `0.0.0.0`) | no | `127.0.0.1:2055` | Optional | Where the agent's GoFlow2 receives exports. |
| `AGENT_NETFLOW_ALLOW_NON_LOOPBACK` | boolean | no | `false` | Optional | Allow a non-loopback `AGENT_NETFLOW_LISTEN` (an approved management interface only). |
| `AGENT_NETFLOW_RECORDS_FILE` | file path | no | empty | Optional | JSON output file of a separately run GoFlow2, read with a checkpoint. |
| `AGENT_SYSLOG_UDP_LISTEN` | `HOST:PORT` (one address, never `0.0.0.0`) | no | empty | Optional | Syslog over UDP; empty disables it. |
| `AGENT_SYSLOG_TCP_LISTEN` | `HOST:PORT` (one address, never `0.0.0.0`) | no | empty | Optional | Syslog over TCP (octet-counted or newline-framed); empty disables it. |
| `AGENT_SYSLOG_ALLOWED_SENDERS` | comma-separated CIDRs | no | `127.0.0.0/8,::1/128` | Optional | Senders accepted; other senders are counted and dropped. |
| `AGENT_SYSLOG_ALLOW_NON_LOOPBACK` | boolean | no | `false` | Optional | Allow non-loopback syslog listen addresses (an approved collection interface only). |
| `AGENT_SYSLOG_MAX_MESSAGE_BYTES` | integer 480–65536 | no | `8192` | Optional (`8192`) | Longest message kept; longer ones are truncated. |
| `AGENT_SYSLOG_MAX_PENDING_EVENTS` | integer 100–1000000 | no | `10000` | Optional (`10000`) | Most received events held in memory while the spool is full: beyond it UDP messages are dropped and counted, and TCP senders are no longer read (backpressure). |
| `AGENT_AUDIT_LOG_FILE` | file path | no | empty | Optional | Linux audit log to read `SYSCALL` records from (rules: `infrastructure/auditd/adis.rules`). |
| `AGENT_EBPF_EVENTS_FILE` | file path | no | empty | Optional | Output file of `infrastructure/ebpf/adis-syscalls.bt`. |
| `AGENT_SYSCALL_WINDOW_SECONDS` | number > 0, ≤ 3600 | no | `10` | Optional (`10`) | Length of one process's call sequence window. |
| `AGENT_SYSCALL_MAX_SEQUENCE` | integer 8–4096 | no | `256` | Optional (`256`) | Most calls in one sequence; a full sequence is sent at once. |
| `AGENT_SYSCALL_READ_FROM_START` | boolean | no | `false` | Optional (`false`) | For files without a checkpoint, start at the beginning instead of the end. |

#### Normalization pipeline: `NormalizerSettings`

| Variable | Allowed values | Secret | Development default | Staging / production | Description |
|---|---|---|---|---|---|
| `NORMALIZER_CONSUMER_GROUP` | `[A-Za-z0-9][A-Za-z0-9._-]{0,63}` | no | `adis-normalizer` | Optional (`adis-normalizer`) | Kafka consumer group. Replicas share it to split the input partitions. Changing it restarts consumption from the earliest retained offset; stored rows deduplicate the replay. |
| `NORMALIZER_BATCH_MAX_RECORDS` | integer 1–10000 | no | `500` | Optional (`500`) | Most records processed together: one database transaction and one publish round per batch. |
| `NORMALIZER_POLL_TIMEOUT_MS` | integer 10–60000 | no | `1000` | Optional (`1000`) | Longest wait for new records per poll. |
| `NORMALIZER_PUBLISH_TIMEOUT_SECONDS` | number > 0, ≤ 300 | no | `30` | Optional (`30`) | Upper bound for the Kafka acknowledgements of one batch. The database transaction stays open meanwhile; when exceeded, the batch is rolled back and retried. |
| `NORMALIZER_RETRY_INITIAL_BACKOFF_SECONDS` | number > 0, ≤ 3600 | no | `0.5` | Optional (`0.5`) | First delay after a failure. It doubles per failure, with jitter. |
| `NORMALIZER_RETRY_MAX_BACKOFF_SECONDS` | number ≥ initial, ≤ 3600 | no | `30` | Optional (`30`) | Backoff ceiling. Database and Kafka outages are retried at this pace until they recover; events are never dead-lettered because of an outage. |
| `NORMALIZER_MAX_ATTEMPTS` | integer 1–20 | no | `3` | Optional (`3`) | Attempts per event for failures other than outages (for example a row the database refuses) before the record is dead-lettered. |
| `NORMALIZER_HEALTH_HOST` | IP address or hostname | no | `127.0.0.1` | **Required** | Listen address of the normalizer's `/health`, `/ready` and `/metrics`. |
| `NORMALIZER_HEALTH_PORT` | integer 0–65535 | no | `9102` | Optional (`9102`) | Port of that listener; `0` disables it. |
| `NORMALIZER_MAX_FUTURE_SKEW_SECONDS` | integer 0–31536000 | no | `300` | Optional (`300`) | Events whose `timestamp` is further ahead of `received_at` are kept but flagged (`metadata.adis_ingestion.timestamp_skew_seconds`) and counted. |

#### Streaming feature generation: `FeatureGeneratorSettings`

| Variable | Allowed values | Secret | Development default | Staging / production | Description |
|---|---|---|---|---|---|
| `FEATURE_GENERATOR_CONSUMER_GROUP` | `[A-Za-z0-9][A-Za-z0-9._-]{0,63}` | no | `adis-feature-generator` | Optional (`adis-feature-generator`) | Kafka consumer group. Replicas share it to split the input partitions (each host's events stay on one partition). Changing it replays the retained input; deterministic vector ids deduplicate the replay. |
| `FEATURE_GENERATOR_BATCH_MAX_RECORDS` | integer 1–10000 | no | `500` | Optional (`500`) | Most records polled together; the vectors that become due are stored in one transaction and published in one round. |
| `FEATURE_GENERATOR_POLL_TIMEOUT_MS` | integer 10–60000 | no | `1000` | Optional (`1000`) | Longest wait for new records per poll; also the pace of idle checks. |
| `FEATURE_GENERATOR_ALLOWED_LATENESS_SECONDS` | number 0–3600 | no | `5` | Optional (`5`) | Tolerated reordering of the input. An event is scored once its partition holds an event received this much later, or once the partition has been idle this long. Larger values tolerate more reordering at the cost of latency ([FEATURE_GENERATOR.md](FEATURE_GENERATOR.md#time-window-correctness)). |
| `FEATURE_GENERATOR_HISTORY_SLACK_SECONDS` | integer 0–86400 | no | `300` | Optional (`300`) | History kept per host beyond the longest window, so events slightly older than the host's latest need no database read. |
| `FEATURE_GENERATOR_IDLE_HOST_SECONDS` | integer 60–86400 | no | `900` | Optional (`900`) | A host's rolling state is dropped after this long without events, and rebuilt from the database when it returns. |
| `FEATURE_GENERATOR_PUBLISH_TIMEOUT_SECONDS` | number > 0, ≤ 300 | no | `30` | Optional (`30`) | Upper bound for the Kafka acknowledgements of one batch of vectors. The database transaction stays open meanwhile; when exceeded, it is rolled back and retried. |
| `FEATURE_GENERATOR_RETRY_INITIAL_BACKOFF_SECONDS` | number > 0, ≤ 3600 | no | `0.5` | Optional (`0.5`) | First delay after a failure. It doubles per failure, with jitter. |
| `FEATURE_GENERATOR_RETRY_MAX_BACKOFF_SECONDS` | number ≥ initial, ≤ 3600 | no | `30` | Optional (`30`) | Backoff ceiling. Database and Kafka outages are retried at this pace until they recover. |
| `FEATURE_GENERATOR_MAX_ATTEMPTS` | integer 1–20 | no | `3` | Optional (`3`) | Attempts per vector for failures other than outages before its event is dead-lettered. |
| `FEATURE_GENERATOR_HEALTH_HOST` | IP address or hostname | no | `127.0.0.1` | **Required** | Listen address of the feature generator's `/health`, `/ready` and `/metrics`. |
| `FEATURE_GENERATOR_HEALTH_PORT` | integer 0–65535 | no | `9103` | Optional (`9103`) | Port of that listener; `0` disables it. |
| `FEATURE_GENERATOR_FEATURE_SET` | `1.0`, `2.0`, `3.0` or `4.0` | no | `1.0` | Optional (`1.0`) | Feature set of the produced vectors ([FEATURES.md](FEATURES.md)); the active Isolation Forest and Autoencoder must be trained on the same set. |
| `FEATURE_GENERATOR_STATE_MAX_RECORDS` | integer 1000–10000000 | no | `200000` | Optional | Events one `(network, host)` rolling state holds. Beyond it new events' details are dropped (overflow): vectors whose windows may miss one are stored incomplete (`feature_vectors.state_complete = false`, with exact ingest counters) and the period is journaled in `feature_state_gaps`. Must not exceed the network limit. |
| `FEATURE_GENERATOR_NETWORK_MAX_RECORDS` | integer 1000–100000000 | no | `2000000` | Optional | Events all states of one network hold, so one network cannot starve the others. Over it, idle states are dropped first (rebuilt from history), then the largest states are frozen (they overflow). Must not exceed the global limit. |
| `FEATURE_GENERATOR_GLOBAL_MAX_RECORDS` | integer 1000–500000000 | no | `5000000` | Optional | Events all states of the process hold; the same response. |
| `FEATURE_GENERATOR_MAX_SCOPES` | integer 10–10000000 | no | `50000` | Optional | `(network, host)` states kept; beyond it idle states are dropped first. |
| `FEATURE_GENERATOR_REBUILD_FRACTION` | number in (0, 1) | no | `0.5` | Optional | An overflowed state with no pending event is dropped and rebuilt exactly from `security_events` once it holds at most this share of its limit. |
| `FEATURE_GENERATOR_ENTITY_CADENCE` | `event`, `tick` or `both` | no | `event` | Optional | Entity-scoped networks (Step 2.20): per-flow vectors of the configured set, feature set 5.0 window vectors per active entity per tick (`adis.features.windows`), or both. |
| `FEATURE_GENERATOR_ENTITY_TICK_SECONDS` | integer 10–3600 | no | `60` | Optional | Spacing of the ticks, aligned on the Unix epoch. |
| `FEATURE_GENERATOR_ENTITY_MAX_RECORDS` | integer 1000–10000000 | no | `100000` | Optional | Records one entity's window state holds (an hour of flows, six hours of beaconing candidates); beyond it vectors report `window_state_complete = 0`. |
| `FEATURE_GENERATOR_WINDOW_MAX_RECORDS` | integer 10000–500000000 | no | `10000000` | Optional | Records every entity window state of the process holds together (about 530 bytes each, so about 5.3 GB by default); beyond it records are dropped and the windows that may read them are incomplete. Size it to an hour of flow views (a flow between two internal addresses counts twice). |
| `FEATURE_GENERATOR_WINDOW_MAX_ENTITIES` | integer 10–10000000 | no | `50000` | Optional | Entity window states held at most; records of further new entities are refused (counted), and their stored events rebuild them once there is room. |
| `FEATURE_GENERATOR_PROFILE_RETRY_SECONDS` | number 10–86400 | no | `60` | Optional | How long a profile snapshot found missing is remembered before it is read again. |
| `DETECTION_UNSCOPED_POLICY` | `lab`, `reject` or empty | no | empty | Optional (`reject`; `lab` is refused) | Detection state is keyed by `(network_id, host_id)`. An event whose agent is bound to no registered network is detected in the lab scope (`lab`) or dead-lettered as `NetworkIdentityMissingError` (`reject`). Empty means `lab` in development and test and `reject` in staging and production. |
| `DETECTION_NETWORK_CACHE_SECONDS` | number 0–3600 | no | `30` | Optional (`30`) | How long the feature generator remembers that an agent is bound to no network. Bindings are immutable (trigger `guard_network_agent`), so they are cached for the process lifetime. |
| `DETECTION_TRAIN_DAYS` | number 7–90 | no | `7` | Optional (`7`) | TRAIN length of `train_network_detectors` (a full week, every weekday and hour). |
| `DETECTION_VALIDATION_DAYS` | number in (0, 30] | no | `1` | Optional (`1`) | VAL length (thresholds, early stopping). |
| `DETECTION_HOLDOUT_DAYS` | number in (0, 30] | no | `1` | Optional (`1`) | The trainers' held-out partition, one embargo after VAL (reported metrics only). |
| `DETECTION_CALIBRATION_MIN_DAYS` | number 1–30 | no | `2` | Optional (`2`) | Shortest `CAL` period of `calibrate_network_fusion`. |
| `DETECTION_EMBARGO_SECONDS` | number 300–604800 | no | `86400` | Optional (`86400`) | Gap between TRAIN, VAL, CAL and TEST (the longest feature look-back). |
| `DETECTION_MAX_EXCLUDED_SHARE` | number in (0, 1) | no | `0.2` | Optional (`0.2`) | Training stops (`BASELINE_NOT_REPRESENTATIVE`) when more of TRAIN is excluded. |
| `DETECTION_MAX_SLOT_LOSS` | number in (0, 1) | no | `0.5` | Optional (`0.5`) | …or a weekday-hour slot loses more than this share (or is empty). |
| `DETECTION_MAX_HOST_LOSS` | number in (0, 1) | no | `0.5` | Optional (`0.5`) | …or a vouched host loses more than this share. |
| `DETECTION_MAX_RULE_SHARE` | number in (0, 1) | no | `0.05` | Optional (`0.05`) | …or one safety rule excludes more than this share (review its value for the network). |
| `DETECTION_INCIDENT_BUDGET_MEDIUM` | number > 0 | no | `5` | Optional (`5`) | Medium-or-higher false incidents per day on a presumed-clean period (pre-registration §2). |
| `DETECTION_INCIDENT_BUDGET_HIGH` | number > 0 | no | `1` | Optional (`1`) | High-or-higher per day. |
| `DETECTION_INCIDENT_BUDGET_CRITICAL_PER_WEEK` | number > 0 | no | `1` | Optional (`1`) | Critical per week. |
| `DETECTION_VECTOR_BUDGET_MEDIUM` | number in (0, 0.05) | no | `0.01` | Optional (`0.01`) | Alerting share of vectors at medium or above. |
| `DETECTION_VECTOR_BUDGET_HIGH` | number in (0, 0.05) | no | `0.001` | Optional (`0.001`) | At high or above. |
| `DETECTION_GATE_MEDIUM_DAYS` | integer | no | `3` | Optional (`3`) | Medium gate design (days); with `DETECTION_GATE_MEDIUM_MAX_INCIDENTS` (`8`) it must be a pre-registered design bounding the budget. |
| `DETECTION_GATE_MEDIUM_MAX_INCIDENTS` | integer | no | `8` | Optional (`8`) | Most medium incidents the design accepts. |
| `DETECTION_GATE_HIGH_DAYS` | integer | no | `5` | Optional (`5`) | High gate design; designs `(3, 0)`, `(5, 1)`, `(7, 2)`. |
| `DETECTION_GATE_HIGH_MAX_INCIDENTS` | integer | no | `1` | Optional (`1`) | Most high incidents the design accepts. |
| `DETECTION_GATE_CRITICAL_DAYS` | integer | no | `21` | Optional (`21`) | Critical gate design; designs `(21, 0)`, `(34, 1)`, `(45, 2)`. |
| `DETECTION_GATE_CRITICAL_MAX_INCIDENTS` | integer | no | `0` | Optional (`0`) | Most critical incidents the design accepts. |
| `DETECTION_CALIBRATION_VECTOR_MARGIN` | number in (0, 1] | no | `0.5` | Optional (`0.5`) | Calibration targets this share of the vector budgets. |
| `DETECTION_CALIBRATION_MAX_INCOMPLETE_SHARE` | number in [0, 1) | no | `0.01` | Optional (`0.01`) | Calibration refuses a period with more incomplete vectors. |
| `DETECTION_TEST_MIN_COVERAGE` | number in (0, 1] | no | `0.9` | Optional (`0.9`) | A gate fails when results cover fewer of its hours (an outage is not zero incidents). |
| `DETECTION_MONITOR_INTERVAL_SECONDS` | number 3600–604800 | no | `86400` | Optional (`86400`) | How often the control worker queues `monitor_detection` for enforcing networks. |
| `DETECTION_MONITOR_WINDOW_DAYS` | integer 1–60 | no | `14` | Optional (`14`) | Complete days each monitoring run reads. |
| `DETECTION_MONITOR_SUSTAINED_DAYS` | integer 1–30 | no | `3` | Optional (`3`) | Consecutive days over budget that recommend recalibration. |
| `KNOWN_SYNTHETIC_LABEL_WEIGHT` | number 0–1 | no | `0.5` | Optional (`0.5`) | Training weight of lab-injection labels (annex F-a). |
| `KNOWN_WEAK_LABEL_WEIGHT` | number 0–1 | no | `0` | Optional (`0`) | Training weight of unreviewed danger-rule hits; 0 keeps them out (never positives). |
| `KNOWN_PRESUMED_BENIGN_WEIGHT` | number in (0, 1] | no | `1` | Optional (`1`) | Training weight of unlabelled vectors of the declared clean period. |
| `KNOWN_THREAT_FPR_MAX` | number in (0, 0.05) | no | `0.005` | Optional (`0.005`) | False-positive bound of the SELECT operating point and of the TEST eligibility check. |
| `KNOWN_THREAT_MIN_CONFIRMED` | integer ≥ 1 | no | `20` | Optional (`20`) | Distinct confirmed threats in FIT and SELECT a model needs to be eligible. |
| `KNOWN_THREAT_MIN_TEST_CONFIRMED` | integer ≥ 1 | no | `5` | Optional (`5`) | Confirmed threats in TEST needed for eligibility. |
| `KNOWN_THREAT_MIN_ADDED_SHARE` | number 0–1 | no | `0.1` | Optional (`0.1`) | Share of TEST's confirmed attacks found that no danger rule fires on. |
| `DETECTION_AUTO_DEMOTE` | boolean | no | `false` | Optional (`false`) | Return a network to shadow after a sustained excess (demotion only). |
| `DETECTION_ROLE_MIN_ENTITIES` | integer 1–100000 | no | `10` | Optional (`10`) | Feature set 5.0 (Step 2.21-a): a role with fewer clean addresses in TRAIN uses the network's models. |
| `DETECTION_ROLE_MIN_VECTORS` | integer 100–10000000 | no | `20000` | Optional (`20000`) | A role with fewer clean TRAIN windows uses the network's models. |

### Variable reference: local infrastructure only

These are read by `docker-compose.yml`, never by ADIS services.

| Variable | Secret | Default | Description |
|---|---|---|---|
| `KAFKA_HOST_PORT` | no | `9092` | Host port for the Kafka `HOST` listener; also the advertised port. |
| `KAFKA_ADVERTISED_HOST` | no | `127.0.0.1` | Address advertised by the `HOST` listener. The port is published on 127.0.0.1 only; advertising `localhost` would make clients try `::1` first (about 2 s per connection on Windows). |
| `TEST_POSTGRES_HOST_PORT` | no | `55432` | Host port of the disposable `postgres-test` database (profile `test`). |
| `TEST_POSTGRES_PASSWORD` | **yes** | none (required by `postgres-test`) | Password of the `adis_test` user of `postgres-test`; part of `TEST_DATABASE_URL`. |
| `TEST_SUPABASE_DB_HOST_PORT` | no | `55433` | Host port of the disposable Supabase Postgres `supabase-db-test` (profile `supabase-test`). |
| `TEST_SUPABASE_DB_PASSWORD` | **yes** | none (required by `supabase-db-test`) | Password of the `postgres` user of `supabase-db-test`; part of `TEST_DATABASE_URL` for the Supabase fidelity run. |
| `REDIS_HOST_PORT` | no | `6379` | Host port for Redis. |
| `REDIS_PASSWORD` | **yes** | none (required by `redis`) | Redis `requirepass`, written to a private config file inside the container (never on a command line). URL-safe characters only; must match the password in `REDIS_URL`. |
| `API_HOST_PORT` | no | `8000` | Host port of the `api` container (profile `app`). |
| `PROMETHEUS_HOST_PORT` | no | `9090` | Host port for Prometheus. |
| `PROMETHEUS_RETENTION` | no | `7d` | Prometheus TSDB retention period. |
| `GRAFANA_HOST_PORT` | no | `3001` | Host port for Grafana (3000 is reserved for the frontend). |
| `GRAFANA_ADMIN_USER` | no | `admin` | Grafana administrator user name. |
| `GRAFANA_ADMIN_PASSWORD` | **yes** | none (required by `grafana`) | Grafana administrator password; Grafana refuses to start without it. |

### Adding a variable

1. Add a typed field to the right section in `packages/config/sections.py`, or add a new
   section and list it in `SETTINGS_SECTIONS`. The field name is the lower-case variable
   name.
2. Secrets are `SecretStr` (optionally with a format validator) and **never** get a default.
3. Non-sensitive, environment-specific values may get a default only if it is marked
   `DEV_DEFAULT`, so staging and production must set them explicitly.
4. Add the variable to `.env.example` (secrets left blank) and document it in this guide.
   `tests/unit/config/test_documentation.py` fails if either step is missed.

## Logging conventions

All logging goes through the standard `logging` module and is rendered by
`packages/observability` as one JSON object per line on stdout.

### Setup

```python
from packages.observability import RequestContextMiddleware, configure_logging

settings = load_settings(ServiceSettings)  # includes AppSettings
configure_logging(settings)  # first thing at start-up

# HTTP services (FastAPI):
app.add_middleware(RequestContextMiddleware, quiet_paths={"/health"})
```

- `APP_NAME` becomes `service`, `APP_ENV` becomes `environment`, and `LOG_LEVEL` sets
  the threshold. Python warnings are logged too.
- When `apps/api` is served, start uvicorn with `log_config=None` and
  `access_log=False`. The middleware writes the access log, and all output stays JSON.

### Log line schema

Every line has these fields, `null` when unknown, then `logger`, then any `extra=` fields:

| Field | Source |
|---|---|
| `timestamp` | Record time, ISO 8601 UTC with milliseconds (`2026-09-25T06:41:12.345Z`). |
| `level` | `DEBUG` to `CRITICAL`. |
| `service`, `environment` | `APP_NAME`, `APP_ENV`. Cannot be overridden by `extra=`. |
| `message` | The rendered message, scrubbed of secrets. |
| `request_id` | HTTP request correlation (see below). |
| `trace_id` | Causal chain across HTTP and Kafka (see below). |
| `event_id` | The event being handled (bound by the Kafka consumer). |
| `host_id` | The monitored host concerned (bound by detectors and agents). |
| `threat_id` | The threat concerned (bound by the immune and response engines). |
| `action` | Stable machine-readable name of what happened (`extra=`). |
| `latency_ms` | Duration in milliseconds (`extra=`). |
| `exception` | `{type, message, stacktrace}` when logged with `exc_info`, scrubbed. |

```json
{"timestamp": "2026-09-25T06:41:12.345Z", "level": "WARNING", "service": "adis-detector", "environment": "production", "message": "event handler failed; retrying", "request_id": null, "trace_id": "4bf92f3577b34da6a3ce929d0e0e4736", "event_id": "0f8b0a8e-5d0c-4d7b-9d0e-2b8f3f0c9a11", "host_id": null, "threat_id": null, "action": "kafka_handler_retry", "latency_ms": null, "logger": "packages.kafka.consumer", "topic": "adis.security.events", "attempt": 1, "error_type": "ConnectionError", "retry_in_ms": 96}
```

### Writing log statements

- Use a module logger: `logger = logging.getLogger(__name__)`.
- **Messages are short, static and lower-case**, such as `"database health check failed"`.
  Put data in `extra=`, never in the message, so lines stay searchable and
  secrets cannot slip into free text.
- **`action`** is snake_case `<component>_<what>`, for example `kafka_publish_retry` or
  `http_request`. Dashboards and alerts depend on it, so treat renames as breaking.
- **Other fields** are snake_case and carry their unit in the name (`latency_ms`,
  `retry_in_ms`). Never end a non-secret field name in `key`: such names are redacted.
- **Levels:**
  - `DEBUG`: diagnostics.
  - `INFO`: lifecycle and notable business events.
  - `WARNING`: a transient failure that was handled, such as a retry.
  - `ERROR`: an operation failed and needs attention, such as a dead letter or an HTTP
    5xx.
  - `CRITICAL`: the process cannot continue.
- **Exceptions:** call `logger.exception("...")` inside `except`. Do not copy the
  exception text into the message.
- **Payloads:** log identifiers, not whole event payloads or request bodies. They may
  hold personal data or credentials.

### Correlation

- **Binding ids:** `log_context(...)` binds ids for a block, and every log line (and every
  `EventEnvelope` created) inside the block inherits them. It also works across `await`:

  ```python
  with log_context(host_id=host.id, threat_id=threat.id):
      logger.info("threat recognized", extra={"action": "immune_threat_recognized"})
  ```

- **`request_id`:**
  - `RequestContextMiddleware` adopts the client's `X-Request-ID` when it is 1–128
    characters of `[A-Za-z0-9._:-]`. Otherwise it generates one, which also blocks log
    injection through that header.
  - It is returned as `X-Request-ID`, also on generic 500 responses.
  - Endpoints can read it with `Depends(get_request_id)`.
- **`trace_id`:** one id follows a causal chain end to end:
  1. HTTP: continued from a valid W3C `traceparent` header, otherwise new. Returned as
     `X-Trace-ID`.
  2. Every `EventEnvelope` created during the request or event handling inherits the
     current trace, unless `trace_id` is passed explicitly.
  3. Kafka: the trace travels in the envelope and in the `adis-trace-id` header.
  4. The consumer binds `trace_id` and `event_id` from the envelope for the handler, so
     its logs and any events it publishes continue the trace. Undecodable records are
     still correlated through the `adis-trace-id` header.

  Only the trace id is propagated. There are no spans or OpenTelemetry export yet (see
  ARCHITECTURE.md OD-14).

### Never log secrets

Never pass passwords, tokens, authorization headers, cookies, private keys, API keys,
connection strings with credentials, or other raw secrets to a logger. As a safety net,
every line is redacted before it is written:

- **By field name, at any depth:** names containing `password`, `passwd`, `passphrase`,
  `secret`, `token`, `authorization`, `cookie`, `credential`, `sessionid`, `dsn` or
  `connectionstring`, names ending in `key`, and the names `pwd`, `auth`, `jwt`, `otp` and
  `pin` all become `[REDACTED]`.
- **By value, in messages, string fields and exception text:**
  - bearer and basic credentials after `Authorization`;
  - JWTs;
  - PEM private keys;
  - the password in `scheme://user:password@host` URLs;
  - `name=value` or `name: value` pairs with a sensitive name;
  - Supabase `sb_secret_…` keys.
- **Typed secrets:** `SecretStr`/`SecretBytes` are never rendered; raw `bytes` appear
  only as their length.
- **HTTP:** request headers, query strings and bodies are never logged by the middleware.
  Generic 500 responses never include exception details.

Redaction is best-effort pattern matching: keep secrets out of log calls in the first
place. `tests/unit/observability` pins these guarantees.

## Testing

| Suite | Location | External services | Run with |
|---|---|---|---|
| Unit | `tests/unit` | none | `python -m pytest tests/unit` |
| Integration | `tests/integration` | Disposable PostgreSQL via `TEST_DATABASE_URL` ([details](#integration-tests)), a disposable Kafka broker via `TEST_KAFKA_BOOTSTRAP_SERVERS` ([details](#kafka-integration-tests)) and Redis via `TEST_REDIS_URL` (e.g. `redis://:<REDIS_PASSWORD>@127.0.0.1:6379/15`; keys use a unique prefix and are deleted). The normalizer tests need Kafka and PostgreSQL | `python -m pytest tests/integration` |
| End-to-end | `tests/e2e` | Kafka, PostgreSQL and Redis containers, which it stops and restarts; it also runs a real agent | `TEST_E2E=1 python -m pytest tests/e2e`, or `make verify-phase1` for the Phase 1 report ([VERIFICATION.md](VERIFICATION.md)). `tests/e2e/test_phase2_resilience.py` stops PostgreSQL during the fusion worker's statistical history read, Kafka before a saved result is published, and Redis under the rate limiter (also needs `TEST_REDIS_URL`). `tests/e2e/test_phase3_pipeline.py` runs the real fusion and immune workers from stored feature vectors to rule and shadow-DQN decisions, and stops PostgreSQL during immune processing and Kafka at immune start-up. `tests/e2e/test_full_chain.py` runs all three layers together, in-process, with events entering only through HTTP (API, normalizer, feature generator, fusion with real Isolation Forest, Autoencoder and statistical detectors, immune engine), for an established host and a new host in statistical warm-up, and for a host-bound token (OD-34), and once more with the response engine behind it (one dry-run response per actionable decision, the trace id in every audit entry); it stops nothing. `tests/e2e/test_phase4_pipeline.py` runs the real immune engine and response worker against the simulated lab: duplicate delivery, approval, execution, rollback, PostgreSQL stopped between the lab mutation and the status update, the worker killed inside a lab call, and Kafka stopped. `tests/e2e/test_phase5_pipeline.py` adds immune memory: learning from verified lab outcomes, recognition from Redis, a Redis container outage and PostgreSQL stopped while learning. `tests/e2e/test_full_system.py` runs Phase 0 to Phase 5 in one pass from HTTP, through the real detectors, lab responses and learning, to the recognition of a later incident (needs `TEST_REDIS_URL`) |

- **Missing services skip locally, fail in CI.** A test whose service variable is unset
  is skipped. With `ADIS_REQUIRE_SERVICES=1` (set in CI) it fails instead, so the
  critical tests can never pass by being skipped.
- **CI** (`.github/workflows/ci.yml`): lint, types and unit tests; then the integration
  and end-to-end suites against the compose test services with
  `ADIS_REQUIRE_SERVICES=1`; then the database suite on Supabase Postgres, directly and
  through the transaction-pooler code path. The jobs that start services generate
  throwaway passwords in a step of their own: the mask command (`::add-mask::`) must go
  to stdout and the variables to the file `$GITHUB_ENV`. Written to that file, the mask
  is an invalid format, which failed both service jobs before a single test ran (found
  on 2026-09-30; fixed in the workflow, see the change log). The end-to-end step also
  needs `TEST_REDIS_URL`. The Supabase job runs `tests/integration/database` and
  `tests/integration/response_engine` (Phase 4's audit-log triggers and row-level
  security on the Supabase image), in both pooler modes.

- Pytest runs with `--strict-markers`, `--strict-config`, `--import-mode=importlib` and
  warnings treated as errors.
- Async tests need no decorator (`asyncio_mode = "auto"`).
- Configuration tests clear every supported variable and run in a temporary directory, so
  your shell environment and `.env` cannot affect them.

## Isolation Forest training and detector (Steps 2.3–2.4)

See [ISOLATION_FOREST.md](ISOLATION_FOREST.md) for the input contract, chronological
split plan, hyperparameters, training CLI, artifact format and evaluation limitations.
`python -m ml.training --help` describes training into the registry as a candidate.
`python -m apps.detector` loads the explicitly active version from private Storage.
See [MODEL_REGISTRY.md](MODEL_REGISTRY.md) for migrations, approval and rollback.

The default detector composes `AppSettings`, `KafkaSettings`, `ModelStorageSettings`,
`DetectorSettings`, `DatabaseSettings` and `SupabaseStorageSettings`. Registry training
and administration require the database, Supabase URL and backend service-role/secret
key, but no anon key or Kafka. Never pass backend credentials to a frontend.

| Variable | Default | Meaning |
|---|---|---|
| `DETECTOR_MODEL_VERSION` | unset | Optional pin that must match the registry's active version; required for explicit local-artifact mode. |
| `DETECTOR_MODEL_NAME` | `isolation_forest` | Exact named identity required within the active Isolation Forest family. |
| `DETECTOR_CONSUMER_GROUP` | `adis-detector` | Consumer group for `adis.features`. Use a new group to replay retained features with a new model. |
| `DETECTOR_BATCH_MAX_RECORDS` | `100` | Poll batch bound, 1–1000. |
| `DETECTOR_POLL_TIMEOUT_MS` | `1000` | Poll timeout, 10–60000 ms. |
| `DETECTOR_PUBLISH_TIMEOUT_SECONDS` | `30` | Bound per publish attempt, >0 and ≤300 seconds. Outages retry using `KAFKA_RETRY_*`. |
| `DETECTOR_SOURCE_COMMIT_TIMEOUT_SECONDS` | `300` | Standalone workers (statistics needs the stored vector): how long a published vector may stay invisible in the database before it is quarantined to `adis.deadletter` with a value-free reason, instead of blocking its partition. Database outages are retried separately, without this bound. |
| `DETECTOR_HEALTH_HOST` | `127.0.0.1` | Listener address; must be explicit in staging/production. |
| `DETECTOR_HEALTH_PORT` | `9104` | `/health`, `/ready`, `/metrics`; 0 disables the listener. |

`MODEL_STORAGE_BUCKET` selects the private registry artifact bucket (`adis-models`).
For Step 2.3 offline workflows use training's `--local-only` or detector's
`--local-artifact`; these use `MODEL_LOCAL_CACHE`. Default startup has no local fallback.
Restart the detector after promotion/rollback; it caches the verified startup model.

Storage tests use the real disposable service: `python scripts/storage_test.py`.
Set the compose `TEST_SUPABASE_DB_PASSWORD` first. Plain PostgreSQL integration uses
`python -m pytest tests/integration -m "not storage" -q`; CI runs Storage fidelity in
the Supabase job. The harness sets `TEST_SUPABASE_STORAGE_URL`,
`TEST_STORAGE_SERVICE_ROLE_KEY`, `TEST_STORAGE_ANON_KEY` and
`TEST_STORAGE_AUTHENTICATED_KEY` only for test subprocesses. It never uses hosted keys.

## Statistical detector (Step 2.5)

Run `python -m apps.detector --statistical` (`make statistical-detector`) alongside the
registry-backed Isolation Forest process. It requires Kafka and the migrated database,
not Storage keys or a trained model. `StatisticalServiceSettings` composes existing
application/Kafka/database/worker settings and `StatisticalSettings`. Shared
`DETECTOR_BATCH_MAX_RECORDS`, poll timeout, publish timeout and health host still apply.
Statistical group and health port override their IF counterparts only for this worker.
See [STATISTICAL_DETECTOR.md](STATISTICAL_DETECTOR.md) for baseline and failure semantics.

| Variable | Default | Meaning |
|---|---|---|
| `STATISTICAL_HISTORY_SECONDS` | `86400` | Event-time lookback, 600–604800 seconds; must fit minimum history at catalog maximum-window spacing. |
| `STATISTICAL_MIN_HISTORY` | `20` | Required historical samples, 2–2048; fewer produces explicit insufficient-history score 0. |
| `STATISTICAL_MAX_SAMPLES` | `288` | Final sample cap, 2–2048 and at least the minimum history. |
| `STATISTICAL_Z_THRESHOLD` | `3` | No score at/below this absolute deviation, 0–100. |
| `STATISTICAL_Z_SATURATION` | `10` | Deviation mapped to score 1; positive, ≤1000 and strictly above threshold. |
| `STATISTICAL_MIN_SCALE` | `1` | Positive absolute scale floor for counts/rates, ≤1e12, in each feature's native units. |
| `STATISTICAL_MIN_BYTE_SCALE` | `1024` | Positive absolute scale floor for byte totals, ≤1e12 bytes. |
| `STATISTICAL_RELATIVE_SCALE` | `0.05` | Additional scale floor as a fraction of the mean, 0–1. |
| `STATISTICAL_TOP_FEATURES` | `3` | Number of highest contributing feature names, 1–12. |
| `STATISTICAL_SEASON_WEEKS` | `4` | `entity-seasonal-v1` (feature set 5.0 windows, Step 2.21-b): earlier weeks compared at the same time of week, 1–12. |
| `STATISTICAL_SEASON_MARGIN_MINUTES` | `60` | Half-width of each week's reference slot around the same time of week. |
| `STATISTICAL_SEASON_MIN_HISTORY` | `30` | Complete reference windows needed; fewer is warm-up (an expected abstention). |
| `STATISTICAL_SEASON_MAX_SAMPLES` | `512` | Reference windows kept at most (each week keeps its newest share). |
| `STATISTICAL_SEASON_Z_THRESHOLD` | `3` | Robust z (median, 1.4826·MAD) where a rise starts to score. |
| `STATISTICAL_SEASON_Z_SATURATION` | `10` | Robust z at which a feature scores 1; above the threshold. |
| `STATISTICAL_SEASON_MIN_SCALE` | `3` | Floor of the scale of counts. |
| `STATISTICAL_SEASON_MIN_BYTE_SCALE` | `65536` | Floor of the scale of byte sums. |
| `STATISTICAL_SEASON_RELATIVE_SCALE` | `0.25` | Floor of the scale as a share of the median. |
| `STATISTICAL_SEASON_TOP_FEATURES` | `3` | Highest contributing feature names kept, 1–12. |
| `STATISTICAL_CONSUMER_GROUP` | `adis-statistical-detector` | Must differ from `DETECTOR_CONSUMER_GROUP` so both workers receive all features. |
| `STATISTICAL_HEALTH_PORT` | `9105` | `/health`, `/ready`, `/metrics`; 0 disables listener. |

All numeric policies reject non-finite values. Startup also rejects a history window
too short for the minimum number of spaced samples. No statistical Redis dependency
or migration is needed. Database outage retries without emitting a score or committing
offsets; warm-up is a distinct normal result with `insufficient_history=true`.

## Autoencoder detector (Step 2.6)

Install the CPU PyTorch build before installing the project for CPU-only development:
`python -m pip install "torch>=2.14,<2.15" --index-url https://download.pytorch.org/whl/cpu`.
CI and the shared service Docker image explicitly use this CPU build. For CUDA, install
the matching supported PyTorch build/device separately and configure it explicitly.

Train with `python -m ml.training.autoencoder_cli --help`. This requires a split-plan,
normal-data policy and new report/version; labels are optional only for explicitly
reviewed-normal host cohorts. Hyperparameters are centralized in `AEParameters` JSON;
the scaler and threshold are learned exclusively from the designated normal partitions.
There is no default assumption that arbitrary database telemetry is normal.
See [AUTOENCODER.md](AUTOENCODER.md) for all parameter defaults, artifact/lifecycle
semantics and commands. The existing registry administration CLI accepts
`--model-type autoencoder`; training only creates an inactive candidate.

Run `python -m apps.detector --autoencoder` (`make autoencoder-detector`) alongside the
other detectors. `AutoencoderServiceSettings` composes the existing application, Kafka,
worker, database and private Storage settings with the AE settings. It also reads the
statistical group identity to prevent competing consumers; it does not load statistical
baseline policies. `--autoencoder`, `--statistical` and `--local-artifact` are exclusive.
Shared `DETECTOR_*` batch/poll/publish-timeout/health-host controls still apply.

| Variable | Default | Meaning |
|---|---|---|
| `AUTOENCODER_MODEL_NAME` | `autoencoder` | Exact named identity in the active AE registry family. |
| `AUTOENCODER_MODEL_VERSION` | unset | Optional pin; must match the active version. |
| `AUTOENCODER_CONSUMER_GROUP` | `adis-autoencoder-detector` | Must differ from both IF and statistical groups. |
| `AUTOENCODER_HEALTH_PORT` | `9106` | Health/readiness/metrics listener; 0 disables it. |
| `AUTOENCODER_DEVICE` | `cpu` | Explicit `cpu`, `cuda` or `cuda:N`; unavailable devices fail without fallback. |
| `AUTOENCODER_INFERENCE_BATCH_SIZE` | `256` | Maximum tensor batch for model inference calls, 1–4096; current Kafka handler still scores one record at a time. |

## Anomaly Fusion Engine (Step 2.7)

Run `python -m apps.detector --fusion` / `make fusion-detector` after applying Alembic
migrations and explicitly activating the IF and AE models. This worker consumes
`adis.features`, calls the three existing runtimes, persists `adis.anomaly_results`,
and publishes final `detector.anomaly_fused` events on `adis.anomalies` (the only
event type there; version 2 carries the detection level, `FUSION_ALGORITHM`). Independent worker modes keep their event contracts and publish them
on `adis.detector.scores`. In the compose `app` profile the worker runs as `fusion`.

`FusionServiceSettings` composes existing application/Kafka/detector, database,
Supabase Storage, model storage, AE/statistical settings and `FusionSettings`.
The configured IF/AE names and optional pins select the registry models at startup.
The shared `DETECTOR_*` batch, poll, publish timeout and bind-host settings apply;
fusion overrides only its own group and health port. Readiness requires PostgreSQL.

| Variable | Default | Meaning |
|---|---|---|
| `FUSION_ALGORITHM` | `weighted-mean-v4` | `weighted-mean-v4` is `v3` plus danger escalation: final score `max(S, danger)` with `S = 0.4·IF + 0.4·AE + 0.2·Stat` unchanged, and a level at least the danger score's base level (event version 2, payload adds `anomaly_score` and `danger`). `weighted-mean-v3` adds a detection level under dynamic thresholds (`DETECTION_LEVEL_*`, event version 2); `weighted-mean-v2` is the same score without a level (event version 1, the fusion version of earlier deployments, so stored results and approved calibrations keep matching). `weighted-mean-v5` (opt-in) is `v4` plus novelty against a clean baseline: final score `max(S, danger, novelty)`, payload adds `novelty`. It needs `FUSION_NOVELTY_BASELINE_PATH` and `FUSION_NOVELTY_BASELINE_SHA256`, and a feature set carrying the one-minute flow features (`FEATURE_GENERATOR_FEATURE_SET=3.0`). |
| `FUSION_DANGER_RULES` | seven rules (see `.env.example`) | JSON list of danger rules for `v4`: `signal` (`PORT_SCAN`, `HOST_SWEEP`, `INBOUND_SCAN`, `BRUTE_FORCE`, `PASSWORD_SPRAY`, `EXFILTRATION`, `CONNECTION_FLOOD`), host `feature`, increasing `medium`/`high`/`critical` values mapped onto the level starts, and optional `max_mean_connection_bytes` (scans: many nearly empty connections). Rules on features the vector's feature set lacks are skipped; unknown features are refused. |
| `FUSION_NOVELTY_BASELINE_PATH` | _(unset)_ | `weighted-mean-v5` only: path to the clean novelty baseline JSON learned offline by `python -m ml.training.novelty_baseline learn`. Unset for `v2`/`v3`/`v4`. |
| `FUSION_NOVELTY_BASELINE_SHA256` | _(unset)_ | `weighted-mean-v5` only: the SHA-256 of the baseline the operator approved. The file must hash to exactly this, so replacing it never silently changes behavior. Unset for `v2`/`v3`/`v4`. |
| `FUSION_CRITICAL_GATE` | `staged` | `weighted-mean-v6`: before a network's critical gate passed for its active bundle, `staged` enforces with critical results published as critical and restricted for automated response; `required` decides as shadow. |
| `FUSION_SURGE_MAX_LEVEL` | `low` | `weighted-mean-v6`: the highest level ingest-surge evidence (incomplete vectors only) may reach alone (`low` or `medium`). |
| `FUSION_CORROBORATION_K` | `3` | `weighted-mean-v7`: a class alerting alone stands only if it reached medium in `K` of the entity's last `N` windows (this one included). |
| `FUSION_CORROBORATION_N` | `5` | `weighted-mean-v7`: the windows that corroboration counts. |
| `FUSION_RISK_HALF_LIFE_HOURS` | `6` | `weighted-mean-v7`: half life of an entity's accumulated risk. |
| `FUSION_RISK_CLASS_CAP` | `2` | `weighted-mean-v7`: the most one evidence class adds to an entity's risk in a day. |
| `FUSION_RISK_MEDIUM` | `3` | `weighted-mean-v7`: accumulated risk raising a decision to medium (calibration scale 0). |
| `FUSION_RISK_HIGH` | `6` | `weighted-mean-v7`: accumulated risk raising a decision to high (calibration scale 0). |
| `FUSION_RISK_SCALE_MAX` | `3` | `weighted-mean-v7`: at calibration scale 1 the risk thresholds are multiplied by this. |
| `FUSION_CORROBORATION_HISTORY` | `512` | `weighted-mean-v7`: earlier windows of the entity read per decision (within a day). |
| `FUSION_INPUT` | `events` | `events`: per-event vectors of `adis.features` (as before); `windows`: feature set 5.0 entity windows of `adis.features.windows` (`weighted-mean-v7` only, its own `FUSION_CONSUMER_GROUP`). Window decisions use the network's feature set 5.0 bundle (its role models, Step 2.21-a) outside `learning`, and are model-free without one. |
| `FUSION_WINDOW_DANGER_RULES` | 12 rules (JSON) | Danger rules over feature set 5.0 for `FUSION_INPUT=windows`; `and_feature`/`and_min` add a second condition, `evidence_only` rules count for corroboration and risk but never raise a level alone. |
| `FUSION_CONTEXT_REFRESH_SECONDS` | `30` | `weighted-mean-v7`: how often a network's detection context entries are re-read. |
| `FUSION_MODEL_REFRESH_SECONDS` | `30` | `weighted-mean-v6`: seconds between re-reads of a network's active bundle, mode and critical gate (a new bundle is loaded and swapped live). |
| `FUSION_NETWORK_CACHE_SIZE` | `64` | `weighted-mean-v6`: networks whose bundles stay loaded (least recently used first out). |
| `FUSION_INCIDENT_MERGE_GAP_SECONDS` | `900` | `weighted-mean-v6`: an alerting result this long after an incident's last one starts a new incident. |
| `FUSION_ACTIVITY_MERGE_GAP_SECONDS` | `600` | `weighted-mean-v6`: the same for one behavior class within an incident. |
| `FUSION_INCIDENT_MAX_DURATION_SECONDS` | `86400` | `weighted-mean-v6`: an incident or activity longer than this closes and continues in a new one linked to it. |
| `FUSION_IF_WEIGHT` | `0.4` | Nonnegative finite IF weight, at most 1. |
| `FUSION_AE_WEIGHT` | `0.4` | Nonnegative finite AE weight, at most 1. |
| `FUSION_STAT_WEIGHT` | `0.2` | Nonnegative finite statistical weight, at most 1. All three must sum to 1 within absolute tolerance 1e-9. |
| `FUSION_MODE` | `strict` | `strict` requires every detector to work, but accepts statistical warm-up (a host with too little history) as an expected abstention: IF and AE are fused with renormalized weights and the result is marked degraded with `STATISTICAL_WARMUP`. `degraded` additionally tolerates genuine detector failures, recorded as missing scores. |
| `FUSION_POLICY_REVISION` | `v1` | Operator revision included in the content-addressed fusion version; change it for deliberate rescoring under unchanged weights. |
| `FUSION_HIGH_SCORE` | `0.7` | Shared score threshold for bounded explanatory reason codes; not an attack probability or response trigger. |
| `FUSION_CONSUMER_GROUP` | `adis-fusion` | Must differ from IF, AE and statistical groups. |
| `FUSION_HEALTH_PORT` | `9107` | Health/readiness/metrics listener; 0 disables it. |
| `FUSION_MAX_TRANSIENT_ATTEMPTS` | `30` | Attempts per operation while PostgreSQL, the statistical history or Kafka is unavailable (exponential backoff with jitter from `KAFKA_RETRY_*`, each attempt bounded by `DETECTOR_PUBLISH_TIMEOUT_SECONDS`). When exhausted, the worker exits with the input uncommitted for its supervisor to restart; nothing is saved from a partial state. |
| `FUSION_SOURCE_COMMIT_TIMEOUT_SECONDS` | `300` | How long a feature vector may wait for its source event and vector rows to become visible before it is quarantined to `adis.deadletter` (reason `SourceNotCommittedError`) instead of blocking its partition. |

Dynamic detection levels (pentra.pdf §3 step 4; [FUSION.md](FUSION.md#detection-levels-and-dynamic-thresholds)).
Fusion and the immune engine both read them. They are part of the fusion version, so a
change starts a new scoring version whose hosts warm up again.

| Variable | Default | Meaning |
|---|---|---|
| `DETECTION_LEVEL_LOW` | `0.3` | Base start of the `low` level (log and monitor); below it a result is `none`. |
| `DETECTION_LEVEL_MEDIUM` | `0.5` | Base start of `medium` (rate limit); must exceed `low`. |
| `DETECTION_LEVEL_HIGH` | `0.7` | Base start of `high` (block); must exceed `medium`. Scores at or above it never enter a host's adaptation context. |
| `DETECTION_LEVEL_CRITICAL` | `0.9` | Base start of `critical` (isolate); must exceed `high` and stay below 1. |
| `DETECTION_LEVEL_ADAPTIVE` | `true` | Adapt the starts to the host's context; `false` keeps the base starts. |
| `DETECTION_LEVEL_HOST_HOUR_DAYS` | `7` | Days over which the same UTC hour forms the first context. |
| `DETECTION_LEVEL_HOST_HOURS` | `24` | Hours forming the second context (the host's recent history). |
| `DETECTION_LEVEL_MIN_HOST_HOUR_SAMPLES` | `30` | Samples the hour context needs to be used. |
| `DETECTION_LEVEL_MIN_HOST_SAMPLES` | `50` | Samples the host context needs; with fewer the base starts apply (warm-up). |
| `DETECTION_LEVEL_QUANTILE` | `0.95` | Quantile of the context's scores that measures the host's routine level (0.5 to <1). |
| `DETECTION_LEVEL_MARGIN` | `0.05` | Added to that quantile before comparing it with the low start. |
| `DETECTION_LEVEL_MAX_RAISE` | `0.15` | Largest upward shift of the low start (below `1 - low`); higher starts move proportionally less (critical by at most 0.021 with the defaults). |
| `DETECTION_LEVEL_MAX_LOWER` | `0.05` | Largest downward shift for a quiet host (below `low`). |
| `DETECTION_LEVEL_MAX_SAMPLES` | `2000` | Bound on earlier results read per vector (half for the host context, half spread over the hour context's days). |

Statistical warm-up is not a failure: later observations cannot supply causal history
to an older vector, so the warm-up result fuses IF and AE and records the abstention.
Missing score fields are null, never fabricated zeros. A statistical history outage is
retried before any result is saved; it never produces a degraded result.
Quarantines are counted by `adis_fusion_quarantined_total{reason}`, exhausted retry
budgets by `adis_fusion_retry_exhausted_total{dependency}`.
See [FUSION.md](FUSION.md) for durable publication, failure handling, migration/retention
implications, reasons, identity and recovery semantics.

AE startup uses the existing database, Supabase URL, private artifact bucket and backend
key. It loads one version, then inference makes no database/Storage requests. Restart
the worker after a registry deployment change. Scores remain independent; no Step 2.7.

## Baseline response policy

`packages/response` turns an assessed threat into an explainable recommendation
(`no_action`, `monitor`, `alert`, `rate_limit`, `block`, `isolate`, `deploy_honeypot`).
It only recommends: nothing is executed, the immune engine stores its output as the
authoritative decision without publishing it, and `DRY_RUN` is untouched. See [RESPONSE_POLICY.md](RESPONSE_POLICY.md) for the rules
and reason codes. `ResponsePolicySettings` holds every threshold; invalid or unordered
values fail at start-up.

| Variable | Default | Meaning |
|---|---|---|
| `RESPONSE_POLICY_ALGORITHM` | `baseline-rules-v2` | `baseline-rules-v2` starts from the anomaly's detection level, one action per level (`low` monitor, `medium` rate limit, `high` block, `critical` isolate; `DETECTION_LEVEL_*`); `baseline-rules-v1` starts from the `RESPONSE_POLICY_*_SCORE` thresholds below. Every other rule and gate is the same. |
| `RESPONSE_POLICY_REVISION` | `v1` | Operator revision in the content-addressed policy version. |
| `RESPONSE_POLICY_MONITOR_SCORE` | `0.3` | Anomaly score at which monitoring starts (inclusive), >0 and ≤1. |
| `RESPONSE_POLICY_ALERT_SCORE` | `0.5` | Score at which alerting starts; must exceed the monitor score. |
| `RESPONSE_POLICY_RATE_LIMIT_SCORE` | `0.7` | Score at which rate limiting starts; must exceed the alert score. |
| `RESPONSE_POLICY_BLOCK_SCORE` | `0.8` | Score at which blocking starts; must exceed the rate-limit score. |
| `RESPONSE_POLICY_ISOLATE_SCORE` | `0.9` | Score at which isolation starts; must exceed the block score. Escalation never reaches isolation. |
| `RESPONSE_POLICY_CONTAINMENT_MIN_CONFIDENCE` | `0.5` | Minimum confidence for rate limiting and anything stronger; below it the recommendation is capped at `alert`. |
| `RESPONSE_POLICY_BLOCK_MIN_CONFIDENCE` | `0.7` | Minimum confidence for `block` (otherwise `rate_limit`); not below the containment gate. |
| `RESPONSE_POLICY_ISOLATE_MIN_CONFIDENCE` | `0.85` | Minimum confidence for `isolate` (otherwise `block`); not below the block gate. |
| `RESPONSE_POLICY_REPEAT_ALERT_COUNT` | `3` | Recent alerts from which the recommendation is escalated one step. |
| `RESPONSE_POLICY_ISOLATE_MIN_RECENT_ALERTS` | `5` | Recent alerts that corroborate isolation of an unknown threat (a known threat corroborates on its own). |
| `RESPONSE_POLICY_ESCALATE_MIN_CRITICALITY` | `high` | Asset criticality (`low`, `medium`, `high`, `critical`) from which a monitored threat is escalated one step. |
| `RESPONSE_POLICY_ISOLATE_MAX_CRITICALITY` | `high` | Most critical asset that may be recommended for isolation; more critical assets get `block`. |
| `RESPONSE_POLICY_HONEYPOT_ENABLED` | `false` | Allow diverting unknown threats to `deploy_honeypot` instead of `rate_limit`/`block`. |
| `RESPONSE_POLICY_HONEYPOT_MAX_CRITICALITY` | `low` | Most critical asset for which deception may be recommended. |
| `RESPONSE_POLICY_HONEYPOT_MIN_CONFIDENCE` | `0.7` | Minimum confidence for recommending deception. |

## Offline RL environment

`ml/rl` is a library for offline experiments, not a service: it has no environment
variables, needs no infrastructure and never touches Kafka, the database or the
network. An experiment configures it with validated, JSON-serializable models
(`EnvironmentConfig`, `RewardConfig`, `SimulationConfig`), whose values are fields, never
constants in the logic. The reward's `version` fingerprint identifies an experiment's
reward. Historical episodes are read from labelled JSONL files
(`load_historical_jsonl`). Run its tests with
`.venv/Scripts/python.exe -m pytest tests/unit/rl`. See
[REINFORCEMENT_LEARNING.md](REINFORCEMENT_LEARNING.md).

## Offline DQN training

`python -m ml.training.dqn --model-version VERSION --report NEW.json` trains a DQN in the
offline environment and seals its recommendation-only artifact in the model registry
(status `training`). It becomes a candidate only through the acceptance gates of
`python -m ml.evaluation.policies`. Like the Autoencoder CLI, it needs the registry settings (database,
`SUPABASE_URL`, backend key, `MODEL_STORAGE_BUCKET`). Optional JSON files configure the
parameters (`--parameters`), environment and reward (`--environment`), and simulation
(`--simulation`); `--historical` trains on labelled JSONL instead. Checkpoints go to
`MODEL_LOCAL_CACHE/dqn/<name>/<version>` (`--checkpoint-dir`, `--checkpoint-every`), and
`--resume` continues a run still in training. It adds no environment variables. See
[DQN.md](DQN.md).

## Immune engine (Phase 3 runtime)

`python -m apps.immune_engine run` is the Phase 3 worker. It consumes final fused
anomalies from `adis.anomalies` (only `detector.anomaly_fused` v1 or v2; component scores and
malformed records are dead-lettered), opens or joins threats, and stores the rule
policy's authoritative recommendation and, optionally, a shadow DQN recommendation in
`adis.policy_decisions`. Nothing is executed. It needs the database, Kafka and the rule
policy (`RESPONSE_POLICY_*`); with `IMMUNE_DQN_ENABLED=true` it also needs the model
registry settings (`SUPABASE_URL`, `SUPABASE_SERVICE_ROLE_KEY`, `MODEL_STORAGE_BUCKET`)
and uses the registry's active `dqn` version. It serves `/health`, `/ready` and
`/metrics` on `IMMUNE_HEALTH_PORT`. See [IMMUNE_ENGINE.md](IMMUNE_ENGINE.md).

| Variable | Default | Meaning |
|---|---|---|
| `IMMUNE_CONSUMER_GROUP` | `adis-immune-engine` | Kafka consumer group on `adis.anomalies`. |
| `IMMUNE_HEALTH_HOST` | `127.0.0.1` | Health and metrics bind address. |
| `IMMUNE_HEALTH_PORT` | `9108` | Health, readiness and metrics listener; `0` disables it. |
| `IMMUNE_POLL_TIMEOUT_MS` | `1000` | Longest wait of one Kafka poll. |
| `IMMUNE_BATCH_MAX_RECORDS` | `100` | Records per batch; offsets are committed after the whole batch is stored or dead-lettered. |
| `IMMUNE_THREAT_MIN_SCORE` | `0.5` | Under `baseline-rules-v1`: final score from which an anomaly opens or joins a threat. Lower scores still get a recorded recommendation, without a threat. |
| `IMMUNE_THREAT_MIN_LEVEL` | `medium` | Under `baseline-rules-v2`: detection level (`low`, `medium`, `high`, `critical`) from which an anomaly opens or joins a threat; the threat's severity is the level. |
| `IMMUNE_THREAT_JOIN_WINDOW_SECONDS` | `3600` | An anomaly joins the host's most recently seen open or investigating threat whose seen interval overlaps its observation time ± this window; otherwise it opens a new threat. |
| `IMMUNE_THREAT_TYPE` | `anomaly` | `threat_type` of threats the worker opens. |
| `IMMUNE_RECENT_ALERT_WINDOW_SECONDS` | `3600` | Window, before an anomaly's observation time, in which the host's alert-or-stronger rule decisions count as `recent_alert_count`. |
| `IMMUNE_ASSET_CRITICALITY` | `{}` | JSON object of host id to `low`, `medium`, `high` or `critical`. |
| `IMMUNE_DEFAULT_ASSET_CRITICALITY` | `medium` | Criticality of hosts not listed above; each decision records which source applied. |
| `IMMUNE_DQN_ENABLED` | `false` | Also store shadow DQN recommendations (never authoritative, never executed). |
| `IMMUNE_DQN_MODEL_NAME` | `dqn` | Registry model name of the shadow DQN; the family's active version is used. |
| `IMMUNE_DQN_MODEL_VERSION` | (none) | Optional pin: startup falls back to rule-only if the active version differs. |
| `IMMUNE_DQN_HISTORY_WINDOW_SECONDS` | `3600` | Window of the DQN's own earlier decisions used for its previous response and resource pressure. |
| `IMMUNE_MAX_TRANSIENT_ATTEMPTS` | `30` | Attempts per database or dead-letter operation during an outage before the worker stops with the batch uncommitted. |
| `IMMUNE_OPERATION_TIMEOUT_SECONDS` | `30` | Timeout of each attempt. |
| `IMMUNE_CALIBRATION_ENVIRONMENT` | `lab` (explicit in staging and production) | `lab`, `staging` or `production`: only a calibration approved for this environment can make an active response executable ([EXECUTION_ELIGIBILITY.md](EXECUTION_ELIGIBILITY.md)). A lab calibration never authorizes production. |
| `IMMUNE_ACTION_TRUSTED_CLIENTS` | empty | Comma-separated multi-host clients whose events count as trusted evidence for actions. By default only clients bound to this one host (`API_INGEST_CLIENT_HOSTS` with a single host, typically the host's own agent) are trusted; events of any other client make an active response ineligible (`UNTRUSTED_SOURCE_IN_EVIDENCE`). |
| `IMMUNE_CALIBRATION_CACHE_SECONDS` | `30` | How long the worker reuses the approved calibration it looked up; an approval takes effect within this time, without a restart. |

## Immune memory (Phase 5)

Immune memory ([IMMUNE_MEMORY.md](IMMUNE_MEMORY.md)) runs inside the immune engine: the
worker looks up memory for every new rule decision and runs the learner every
`IMMUNE_MEMORY_LEARN_INTERVAL_SECONDS`. `python -m apps.immune_engine memory
{learn,rebuild,show}` runs one learning cycle, recomputes aggregates from their
evidence (a report; `--apply --actor ID --reason TEXT` writes it, for an admin in
`RESPONSE_OPERATORS`, audited under that operator), or shows a memory and its encounters.
Memory is advisory: it never executes, approves or authorizes a response.

| Variable | Default | Meaning |
|---|---|---|
| `IMMUNE_MEMORY_ENABLED` | `true` | Look up memory for decisions and run the learner. With `false`, decisions record `memory.status = disabled` and `known_threat` comes from the analyst's flag alone. |
| `IMMUNE_MEMORY_CACHE_ENABLED` | `false` | Put Redis (`REDIS_*`, required then) in front of Supabase for lookups. Redis is a cache: losing it loses nothing. |
| `IMMUNE_MEMORY_CACHE_TTL_SECONDS` | `300` | Lifetime of every cached value. Shorter is fresher with more database reads; longer is faster, with a longer stale window should an explicit refresh be lost. |
| `IMMUNE_MEMORY_CACHE_RETRY_SECONDS` | `30` | After a Redis failure, how long lookups and writes bypass the cache (Supabase only) instead of each waiting for Redis's timeouts (one failed attempt against a Redis that does not answer costs about 6 s with the default `REDIS_*` timeouts); `0` tries Redis every time. |
| `IMMUNE_MEMORY_LEARN_INTERVAL_SECONDS` | `60` | Period of the learner in the worker; `0` leaves learning to the `memory learn` command. |
| `IMMUNE_MEMORY_LEARN_BATCH_SIZE` | `100` | Threats evaluated per learning cycle. |
| `IMMUNE_MEMORY_SETTLE_SECONDS` | `300` | How long a threat must stay unchanged before it is learned or retracted, so a mistaken classification is corrected first. |
| `IMMUNE_MEMORY_KNOWN_MIN_VERIFIED` | `2` | Verified-threat encounters a fingerprint needs before it is recognized as a known threat. |
| `IMMUNE_MEMORY_MAX_FALSE_POSITIVE_RATIO` | `0.5` | False-positive share at or above which a fingerprint has a false-positive history and is never recognized. |
| `IMMUNE_MEMORY_RECOGNITION_MAX_AGE_DAYS` | `365` | Memory last seen longer ago than this is not recognized. |

The recognition thresholds are read at lookup time and recorded with each decision. The
fingerprint scheme (`behavior/v1`), the outcome rule (`action-outcome-v1`) and the
best-action rule (`best-action-v1`) are versioned code, not configuration: memory stores
their results, so two deployments must never derive different values from the same
evidence.

## Response engine (Phase 4)

`python -m apps.response_engine run` is the Phase 4 worker. It reads authoritative rule
decisions and their eligibility verdicts from PostgreSQL (no Kafka), runs each action's
fixed plan (defensive event, alert, operator notification, monitoring request) and lets a
high-impact action reach the simulated lab controller only through the central safety gate.
It needs the database only (`SUPABASE_DB_URL`, migrated to head) and serves `/health`,
`/ready` and `/metrics` on `RESPONSE_ENGINE_HEALTH_PORT` (compose service
`response-engine`, profile `app`; Prometheus job `adis-response-engine`). The operator commands
(`list`, `show`, `approve`, `reject`, `cancel`, `rollback`, `ack-alert`) use the same
settings. `DRY_RUN` (default `true`) is the global switch: while it is set nothing outside
ADIS's database can change. See [RESPONSE_ENGINE.md](RESPONSE_ENGINE.md).

| Variable | Default | Meaning |
|---|---|---|
| `RESPONSE_ENGINE_HEALTH_HOST` | `127.0.0.1` | Health and metrics bind address. |
| `RESPONSE_ENGINE_HEALTH_PORT` | `9109` | Health, readiness and metrics listener; `0` disables it. |
| `RESPONSE_ENGINE_POLL_INTERVAL_SECONDS` | `1` | Pause between cycles (intake, admission, expiry, execution, rollbacks, reconciliation). |
| `RESPONSE_ENGINE_BATCH_SIZE` | `50` | Responses handled per step and cycle. |
| `RESPONSE_ENGINE_MAX_TRANSIENT_ATTEMPTS` | `30` | Consecutive cycles failing on a database outage before the worker stops (its supervisor restarts it). |
| `RESPONSE_LAB_MODE` | `false` | This deployment is the isolated lab: only then can a high-impact action pass the gate. Refused in production; needs `RESPONSE_LAB_STATE_PATH`. |
| `RESPONSE_LAB_TARGETS` | empty | Comma-separated exact host ids of lab targets (the allowlist). Wildcards, patterns and subnets are refused. |
| `RESPONSE_LAB_STATE_PATH` | (none) | JSON file holding the simulated lab controller's state (written atomically). |
| `RESPONSE_ENABLED_ACTIONS` | `monitor,alert` | Actions that may run at all; `none` disables every action. High-impact actions are disabled unless listed. Disabling an action also stops responses already admitted or approved (the kill switch; they are cancelled `action_disabled`). |
| `RESPONSE_AUTOMATIC_ACTIONS` | `monitor,alert` | Enabled actions that run without a human; every other enabled action needs an approval. `block`, `isolate` and `deploy_honeypot` are refused here; an enabled `monitor` or `alert` must be listed (they never wait for a human). Removing an action also applies to responses approved automatically but not yet executed (cancelled `approval_required`). |
| `RESPONSE_OPERATORS` | `{}` | JSON object of operator id to `viewer`, `analyst` or `admin`. Analysts approve, reject, cancel and request rollbacks; only admins approve isolation and retry failed rollbacks. |
| `RESPONSE_APPROVAL_TTL_SECONDS` | `3600` | A pending approval expires after this long, and an approval must be acted on within it. |
| `RESPONSE_DECISION_MAX_AGE_SECONDS` | `900` | A high-impact recommendation whose observation is older than this when first processed is not executed (`stale_recommendation`). |
| `RESPONSE_EXECUTION_TIMEOUT_SECONDS` | `60` | A response left `executing` or `rolling_back` this long (crash, outage) is reconciled against the lab. Must be at least 4 × `RESPONSE_ADAPTER_TIMEOUT_SECONDS`. |
| `RESPONSE_MAX_ATTEMPTS` | `3` | Attempts to apply or remove a lab control (and to process a response on transient failures) before giving up. |
| `RESPONSE_ADAPTER_TIMEOUT_SECONDS` | `10` | Timeout of each lab controller call. |
| `RESPONSE_RATE_LIMIT_PER_MINUTE` | `60` | `rate_limit`: new inbound connections per minute allowed to the lab host. |
| `RESPONSE_BLOCK_DURATION_SECONDS` | `3600` | `block`: duration of the temporary inbound block. |
| `RESPONSE_MONITORING_DURATION_SECONDS` | `3600` | `increase_monitoring`: how long a host stays under enhanced observation. |
| `RESPONSE_HONEYPOT_TEMPLATE` | `ssh-decoy` | `deploy_honeypot`: the predefined decoy (`ssh-decoy` or `http-decoy`). |
| `RESPONSE_AUDIT_RETENTION_DAYS` | `365` | Intended retention of the audit trail; no deletion job exists yet (OD-15). |

## Operator console (Phase 6, partial)

The console has two processes. `python -m apps.operator_api` runs the authenticated
operator API on port 8001 by default. It uses the existing PostgreSQL database and
Phase 4 operator policy; it does not replace the ingestion API or execute responses.
The Phase 4 worker must be running separately for approved actions to progress.
From `frontend/`, run `npm ci` and `npm run dev` for the Next.js console. Copy
`frontend/.env.example` to `frontend/.env.local` and set its three `NEXT_PUBLIC_*`
values to the Supabase Auth URL, its **publishable/anon** key, and the operator API
URL. Never place a service-role key or a database URL in `frontend/.env.local`.

Supabase Auth must issue asymmetric access JWTs (RS256, ES256 or EdDSA). Set
`JWT_ISSUER` to the Auth issuer (usually the Supabase URL plus `/auth/v1`) and
`JWT_AUDIENCE` to the access-token audience. The API fetches that issuer's JWKS and
checks signature, issuer, audience, issue time and expiry. Legacy HS256 projects
need an asymmetric signing key before this API can authenticate them. Provision the
JWT subject UUID in the existing `RESPONSE_OPERATORS` map with `viewer`, `analyst`
or `admin`. The browser token's role claim does not grant ADIS permissions.

| Variable | Default | Meaning |
|---|---|---|
| `OPERATOR_API_HOST` | `127.0.0.1` | Operator API bind address. |
| `OPERATOR_API_PORT` | `8001` | Operator API port. |
| `OPERATOR_CORS_ORIGINS` | local Next.js origins | Exact comma-separated browser origins. Staging and production require HTTPS origins. |
| `OPERATOR_JWKS_CACHE_SECONDS` | `300` | Issuer signing-key cache lifetime. |
| `OPERATOR_SENSOR_SERVER_URL` | `http://127.0.0.1:8000` | Ingestion API origin written into generated sensor `.env` files. |

The control worker (`python -m apps.control_worker`, [CONTROL_PLANE.md](CONTROL_PLANE.md))
reads the database settings plus:

| Variable | Default | Meaning |
|---|---|---|
| `CONTROL_WORKER_ID` | `control-<hostname>` | Identity in `control_workers` and on claimed jobs. |
| `CONTROL_PROJECT_ROOT` | `.` | The checkout, mounted into the runtime image for training. |
| `CONTROL_COMPOSE_FILE` | `docker-compose.yml` | Compose file of the pipeline services. |
| `CONTROL_WORK_DIR` | `.verification/control` | Job files, baselines, sensor directories and logs. |
| `CONTROL_RUNTIME_SERVICE` | `fusion` | Compose service whose image runs training and registry commands. |
| `CONTROL_SENSOR_SERVER_URL` | `http://127.0.0.1:8000` | Ingestion API the managed sensors send to. |
| `CONTROL_SENSOR_TOKEN` | _(empty: `AGENT_TOKEN`)_ | Ingest token of managed sensors; never stored in the database. |
| `CONTROL_POLL_SECONDS` | `2` | Job polling interval. |
| `CONTROL_HEARTBEAT_SECONDS` | `15` | Host report interval. |
| `CONTROL_TRAINING_TIMEOUT_SECONDS` | `7200` | Limit of a training job. |
| `CONTROL_COMMAND_TIMEOUT_SECONDS` | `600` | Limit of other commands. |

Retention of the detection tables (`retention_run`, `packages/database/retention.py`,
[DATA_MODEL.md](DATA_MODEL.md#retention)) is run by the control worker:

| Variable | Default | Meaning |
|---|---|---|
| `RETENTION_ENABLED` | `false` | Queue a `retention_run` every `RETENTION_INTERVAL_SECONDS`. |
| `RETENTION_DRY_RUN` | `true` | The scheduled pass only counts what it would delete. |
| `RETENTION_RAW_EVENTS_DAYS` | `30` | Age of deletable `security_events` (by `received_at`; at least 7). |
| `RETENTION_VECTORS_DAYS` | `90` | Age of deletable `feature_vectors` (at least 7). |
| `RETENTION_RESULTS_DAYS` | `365` | Age of deletable published `anomaly_results` (at least 7). |
| `RETENTION_BATCH_ROWS` | `10000` | Rows per delete transaction. |
| `RETENTION_MAX_SECONDS` | `1800` | A pass stops after this long and resumes at the next. |
| `RETENTION_INTERVAL_SECONDS` | `86400` | Interval between scheduled passes. |

Daily entity profiles (`build_profiles`, `packages/database/profiles.py`,
[FEATURES.md](FEATURES.md#feature-set-50-entity-windows)) are scheduled by the control worker:

| Variable | Default | Meaning |
|---|---|---|
| `PROFILES_SCHEDULE_ENABLED` | `true` | Queue `build_profiles` of the closed day for every entity-scoped network. |
| `PROFILES_SCHEDULE_INTERVAL_SECONDS` | `600` | How often the worker checks for days to build. |
| `SENSOR_HEALTH_ENABLED` | `true` | Control worker: open and close `SILENT` sensor gaps of entity-scoped networks (Step 2.21-f). |
| `SENSOR_SILENT_SECONDS` | `300` | A network whose newest event is older than this is silent. |
| `SENSOR_HEALTH_INTERVAL_SECONDS` | `60` | How often the worker checks. |

The browser sends the access token in each REST `Authorization` header and as the
first WebSocket message. The WebSocket URL is derived from `NEXT_PUBLIC_OPERATOR_API_URL`.
The API allows only configured origins for its WebSocket. Read APIs are paginated;
live events are capped at 100 per poll, and the browser retains at most 500.
For a release build run `npm run typecheck`, `npm run lint`, `npm run test` and
`npm run build` in `frontend/`. See [Phase 6 audit](PHASE_6_AUDIT.md) for other
acceptance limits.
For a disposable viewer login without a hosted Auth project, see the
[local dashboard demo](LOCAL_DASHBOARD_DEMO.md).

Read endpoints under `/api/v1/operator` (all paginated reads take `page` and `size`, at
most 100):

| Endpoint | Returns |
|---|---|
| `GET /overview?range_hours=1\|24\|168\|720` | One-statement aggregate of the window: events (by event time) and their hourly trend; threats by severity and open threats; response outcomes; detections (fusion results by processing time) with counts per detection level (`unleveled` = stored before dynamic levels), degraded count, mean detector and final scores, hourly count/mean/max, the five hosts with most detections; and the newest event and detection of all time |
| `GET /anomalies` | Fused detection results, newest first. Filters: `level` (`none`, `low`, `medium`, `high`, `critical`, `unleveled`), exact `host`, `degraded` |
| `GET /memory/aggregates` | Phase 5 immune memory per behavior fingerprint: encounter counts, verified samples and successes per containment action, best action, revision. Free-form metadata is omitted |
| `GET /memory` | Threats flagged `known_threat` |
| `GET /models` | Registry versions with bounded numeric measurements only (labelled metrics and, for unlabelled detectors, sample count, score mean and p95, threshold and flagged share) |

Every read and network endpoint acts in the workspace named by the `X-ADIS-Workspace`
header (default: the caller's personal workspace) and returns only its data.

Control plane ([CONTROL_PLANE.md](CONTROL_PLANE.md)); mutations need `control:manage`
(admin) and a reason, and only record a request for the control worker:

| Endpoint | Purpose |
|---|---|
| `GET /control/overview` | Control workers, their host reports (interfaces, services, sensors, safe switches), job counts |
| `GET /control/jobs`, `GET /control/jobs/{id}` | Jobs with status, result and output tail |
| `POST /control/jobs` · `POST /control/jobs/{id}/cancel` | Request or cancel a job |
| `GET /networks`, `GET /networks/{id}` | Monitored networks, with their sensor agent and event counts |
| `POST /networks` · `POST /networks/{id}/archive|activate` | Register (with authorization) or change status |
| `GET /networks/{id}/agent-env` | The agent `.env` for a sensor on another host (its agent id first, no token) |
| `POST /networks/this-device` | Register the network this ADIS host is on (from the worker's report) and queue its sensor |
| `GET /workspaces` · `POST /workspaces` | The caller's workspaces (personal created on first use); create a team workspace (platform admins) |
| `GET /workspaces/{id}/members` · `POST /workspaces/{id}/members` | Members of a workspace; add an operator (that workspace's admins) |
| `GET /training/data-range` · `POST /training/readiness` | Stored vectors; readiness of a training or baseline request |
| `GET /models/{id}/events` | A model version's lifecycle journal |

The console is available in English and Arabic (right to left), switched in the top bar or
in Settings; `frontend/lib/i18n.test.ts` fails when a visible string lacks an Arabic
translation.

The overview is a single SQL statement on purpose: Supabase's session pooler caps
clients for the whole pipeline (15 on the current project), so the console must not
fan out over several connections per page.

## Phase 7 evaluation

The plan, the frozen protocol and every report are in `docs/PHASE_7_*.md`. Public
dataset copies are read from `ADIS_PUBLIC_DATASETS_DIR` (NSL-KDD at its root,
CICIDS-2017 MachineLearningCVE files under `cicids2017/`); they are never committed.

| Step | Command | Output |
|---|---|---|
| 7.1 datasets | `python -m ml.datasets.benchmarks prepare --out ml/experiments/phase7/datasets [--check]` | manifests, quality audits, split manifests (`--check` regenerates and compares byte for byte) |
| 7.2 detection | `python -m ml.evaluation.detection validate --dataset D`, then `... test --dataset D` (once), `... recompute --dataset D --of test` | `ml/experiments/phase7/detection/D/{validation,freeze,test}.json`, the ledger `ml/experiments/phase7/locked_test_ledger.jsonl`; artifacts and score arrays in `ml/experiments/phase7/cache/` (git-ignored) |
| 7.3 simulation | `TEST_E2E=1 PHASE7_SIMULATION_REPORT=... python -m pytest tests/e2e/test_phase7_simulation.py` | per-scenario observations |
| 7.4 reliability | `TEST_E2E=1 PHASE7_RELIABILITY_DIR=... python -m pytest tests/e2e/test_phase7_reliability.py` (`PHASE7_LOAD_PROFILES`, `PHASE7_SOAK_SECONDS`) | load, fault and soak measurements; stops and restarts the test containers |
| 7.5 secrets | `python scripts/phase7_secret_scan.py --history --out FILE` | paths and finding kinds, never values |
| 7.6 final loop | `TEST_E2E=1 PHASE7_FINAL_REPORT=... python -m pytest tests/e2e/test_phase7_final.py` | MTTD, MTTR and the loop's evidence |
| ADIS-P7-001 holdout | `python -m ml.evaluation.detection.holdout freeze`, then `... holdout test` (once) | `ml/experiments/phase7/detection/adis_lab_holdout_v1/{freeze,test}.json`: `cp-fpr-v1` and `cp-fpr-v2` from VAL, measured on a fresh lab run |
| audit | `python scripts/phase7_audit_checks.py --out FILE` | ledger, thresholds, recomputation, partitions, overlaps, safety defaults, holdout |
| remediation (ADIS-P7-002) | `python -m ml.datasets.benchmarks prepare --out ml/experiments/phase7r/datasets --dataset adis_lab_v2`, then `python -m ml.evaluation.detection.remediation validate-lab` / `test-lab` / `validate-native` / `test-external` (each test once) | `ml/experiments/phase7r/detection/*`, ledger `ml/experiments/phase7r/locked_test_ledger.jsonl`; CSE-CIC-IDS2018 under `$ADIS_PUBLIC_DATASETS_DIR/cse-cic-ids2018` |
| simulation set v2 | `TEST_E2E=1 PHASE7R_SIMULATION_DIR=... python -m pytest tests/e2e/test_phase7r_simulation.py` | three runs of the pre-registered scenarios with the frozen v2 candidate |

### Browser journeys (Playwright)

`cd frontend && npm run test:e2e` drives the operator console in Chromium against the
real stack that `tests/browser/stack.py` starts: the loopback Auth fixture (port 46321,
a viewer and an analyst with random passwords), the operator API (8011), the response
engine in lab mode for one host with the simulated lab controller, and a production
build of a copy of `frontend/` (3100), so a running `next dev` is never disturbed. It
needs `TEST_DATABASE_URL` (the disposable database, migrated and emptied; the stack
runs from `.verification/browser-e2e`, which holds no `.env`, so no other database can
be reached) and, once, `npx playwright install chromium`. Results and traces go to
`.verification/browser-e2e`.

`dataset` is one of `adis_lab_v1`, `nsl_kdd`, `cicids2017`. A locked test is read once
per freeze: a second `test` run is refused (exit 3); `--force` reads anyway and records
the candidate as invalidated. The 7.3, 7.4 and 7.6 tests need the 7.2 lab freeze and its
cached artifacts. They use the same service variables as the rest of `tests/e2e`
(`TEST_DATABASE_URL`, `TEST_KAFKA_BOOTSTRAP_SERVERS`, `TEST_REDIS_URL`), and they empty
the disposable test database, so do not run them while another suite or the local
dashboard demo uses it.

## Policy evaluation and acceptance gates

`python -m ml.evaluation.policies --model-version VERSION --output-dir DIR` compares a
sealed DQN with the configured rule policy (`RESPONSE_POLICY_*`) on identical simulated
(`--episodes`, default 200, `--seed`) or historical (`--historical`) scenarios. It
writes `<model>-<version>-evaluation.json` and `.md` (never overwritten) and applies the
acceptance gates (`--gates` JSON, strict defaults). Passing makes the version a
candidate; failing marks it failed. `--report-only` changes nothing. Exit codes: 0
eligible, 1 not eligible, 2 error. Nothing is activated. It needs the registry settings
and adds no environment variables. See [POLICY_EVALUATION.md](POLICY_EVALUATION.md).

## Training-contamination experiment (development only)

`python -m ml.evaluation.contamination <cidds|ctu13|ton_iot> --out DIR` measures what
attacks inside the training data cost the window detectors, and what each label-free
cleaning recovers (`ml/evaluation/contamination/experiment.py`). It runs on **visible**
datasets only, never on an independent one: CIDDS-001, CTU-13, and TON_IoT after its one
annex-H run.

- **Data:** the level-3e window pass and its periods. TRAIN's benign windows are the
  clean base, CAL validates, TEST measures.
- **Contamination:** TRAIN's malicious windows are added to shares `--rates` (default
  0, 1, 5, 20 and 50 %).
- **Cleaning** (`--methods`): `none`, `rules` (the level-raising window rules),
  `entity_cap` (at most 2 % of the set per address), `self_clean` (fit, drop the 2 %
  most anomalous, refit, twice), and `all`.
- **Models** (`--families`): the system's Isolation Forest and Autoencoder trainers.
- **Measures on TEST:** ROC AUC overall and per family, recall at a 1 % false positive
  rate, the training set's residual malicious share, and the benign windows the
  cleaning removed.
- `--windows-cache FILE` (one network) keeps the windows of a first run in a pickle so
  later experiments skip the pass; load only a file this command wrote.

A window is labelled malicious for the hour after a malicious flow of its address (annex
H-d), so part of the "malicious" windows carry no attack in their short windows. The
residual rate is therefore an upper bound of the attack still visible to the models.

## Threat clustering

`python -m apps.immune_engine cluster [--since ISO] [--until ISO] [--report FILE]` runs
DBSCAN over the final anomalies detected in one window (default: the last
`CLUSTER_WINDOW_HOURS`). It stores an immutable run with its clusters, memberships,
explanations and quality measures, points threats at their dominant cluster, and prints
a JSON summary without member identities. It needs the database only (`SUPABASE_DB_URL`,
migrated to head). Times must carry a UTC offset. Exit codes: 0 success, 1 failed run
(for example more than `CLUSTER_MAX_ITEMS` anomalies), 2 invalid configuration or
arguments. Clustering never publishes to Kafka or triggers a response. See
[CLUSTERING.md](CLUSTERING.md).

| Variable | Default | Meaning |
|---|---|---|
| `CLUSTER_EPS` | `1.0` | DBSCAN neighbourhood radius in the `cluster-features-v1` space, whose axes are `log10(1 + feature)`: about one order of magnitude overall. Inclusive. |
| `CLUSTER_MIN_SAMPLES` | `3` | Anomalies (including the point itself) within `CLUSTER_EPS` that make a core point; also the smallest cluster. |
| `CLUSTER_MIN_ANOMALY_SCORE` | `0.7` | Only final results scoring at least this are clustered (the latest result per feature vector). |
| `CLUSTER_WINDOW_HOURS` | `24` | Default window length (detection time) when `--since` is omitted. |
| `CLUSTER_MAX_ITEMS` | `20000` | Refuse a run with more qualifying anomalies (nothing is sampled or truncated). |
| `CLUSTER_STABILITY_ROUNDS` | `10` | Bootstrap refits for clusterwise stability; 0 disables it. |
| `CLUSTER_STABILITY_FRACTION` | `0.8` | Share of the anomalies in each bootstrap subsample. |
| `CLUSTER_MIN_STABILITY` | `0.6` | Clusters with a lower mean Jaccard stability are explained as `UNSTABLE`. |
| `CLUSTER_SILHOUETTE_SAMPLE_SIZE` | `5000` | Silhouette is computed on at most this many clustered anomalies (seeded sample). |
| `CLUSTER_EXPLANATION_FEATURES` | `3` | Distinguishing features listed per cluster. |
| `CLUSTER_SEED` | `42` | Seed of the bootstrap and silhouette sampling (runs are deterministic). |
| `CLUSTER_ASSIGN_THREATS` | `true` | Point threats at the run's cluster holding most of their events (`threats.cluster_id` only). |

## Code standards

- Ruff (lint and format, line length 100) and mypy `--strict` with the pydantic plugin must
  pass. Public interfaces need Google-style docstrings.
- `packages/*` must never import from `apps/*`. Services talk to each other through Kafka or
  the API, never by importing one another.
- Runtime dependencies are added to `pyproject.toml` in the phase that first imports them.
  Development tools go in the `dev` dependency group.
