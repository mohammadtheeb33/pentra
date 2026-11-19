# Deploying ADIS on a campus server (Step 2.18)

The pilot of [UNIVERSITY_PILOT.md](UNIVERSITY_PILOT.md): one server inside the university
receives NetFlow/IPFIX from one router. It stores everything locally and changes nothing on
the network (`DRY_RUN=true`).

**Status:** the files below exist. The full installation **has not been rehearsed** on a
clean server yet: Docker was unavailable when they were written. Run the rehearsal (§7)
before the pilot starts, and record its result in `IMPLEMENTATION_STATUS.md`.

## 1. What runs on the server

| Part | From | Notes |
|---|---|---|
| PostgreSQL, Auth, Storage, gateway | Supabase self-hosted stack ([official guide](https://supabase.com/docs/guides/self-hosting/docker)), pinned to one release tag | The source of truth. Its project name sets the network ADIS joins (`supabase_default`) |
| Kafka, Redis, Prometheus, Grafana | `docker-compose.yml` | Ports bound to 127.0.0.1 |
| api, normalizer, feature generator, fusion, immune engine, response engine | `docker-compose.yml` + `infrastructure/docker/campus/docker-compose.campus.yml` | Image `adis-python:campus` |
| Operator API, control worker | `python -m apps.operator_api`, `python -m apps.control_worker` on the host | The worker starts the NetFlow sensor (the agent with GoFlow2) and runs training in the campus image |
| Console | `frontend/` (`npm ci && npm run build && npm run start`) | Behind the reverse proxy |
| Reverse proxy | The university's choice (nginx, Caddy) | TLS with the university's certificate; serves the console, `/api` of the operator API and `/auth/v1` of the Supabase gateway |

## 2. Server preparation

1. Linux LTS with Docker Engine and the Compose plugin, NTP synchronised, a static address.
2. Firewall (UNIVERSITY_PILOT.md §4):
   - UDP for NetFlow from the router's address only;
   - HTTPS from the management network only;
   - nothing else.
3. A service account owning the checkout. Secrets files are readable by that account only.

## 3. The Supabase stack

1. Follow the official self-hosting guide at one release tag, and note the tag in
   `IMPLEMENTATION_STATUS.md`.
2. Generate new secrets: the database password, and the JWT keys (asymmetric: the operator
   API reads `{JWT_ISSUER}/.well-known/jwks.json`).
3. Disable public sign-up. Accounts are created by an administrator.
4. Expose nothing but the gateway, and that only to the reverse proxy.

## 4. The pinned image

```bash
docker compose -f docker-compose.yml -f infrastructure/docker/campus/docker-compose.campus.yml --profile app build
```

```bash
docker run --rm adis-python:campus pip freeze > infrastructure/docker/campus/constraints.txt
```

```bash
docker compose -f docker-compose.yml -f infrastructure/docker/campus/docker-compose.campus.yml --profile app build
```

The first build applies the pinned machine-learning libraries. The freeze then pins every
dependency, and the second build uses that complete lock. Commit the lock. Train and run
from this image only: fusion refuses artifacts built with other library versions.

## 5. Configuration and schema

1. `cp infrastructure/docker/campus/campus.env.example infrastructure/docker/campus/campus.env`.
   Fill every `CHANGE_ME`, then `chmod 600` the file. The file is ignored by git.
2. The host processes (operator API, control worker, migrations) read the repository's
   `.env`. Give it the same database, Auth and Kafka values, with host addresses instead of
   container names.
3. Migrate:

   ```bash
   python -m alembic upgrade head
   ```

4. Create the Kafka topics:

   ```bash
   make kafka-topics
   ```

5. Start the stack:

   ```bash
   docker compose -f docker-compose.yml -f infrastructure/docker/campus/docker-compose.campus.yml --profile app up -d
   ```

## 6. The network and the sensor

1. In the console, create the workspace and the network:
   - `source_kind` NetFlow;
   - the exporter as `NAME=ADDRESS`;
   - the listen address on the server's collection interface;
   - the CIDRs of the pilot;
   - the written approval (UNIVERSITY_PILOT.md §2).
2. Start the sensor from the console. Check that events arrive in the Networks page.
3. After 24 hours, size the deployment:

   ```bash
   python scripts/campus_sizing.py --network-id <id> --disk-bytes <bytes>
   ```

   If the decision is not `ok`, shorten `RETENTION_RAW_EVENTS_DAYS` or grow the disk
   before continuing.
4. Retention runs daily as a dry run (`RETENTION_DRY_RUN=true`). Review the counts in the
   job's result, then set `RETENTION_DRY_RUN=false` and restart the control worker.

## 7. Rehearsal (before the pilot), on a clean machine

1. Steps 2–6 from this guide alone. Note every step that needed knowledge not written here,
   and fix this guide.
2. Replay a NetFlow capture to the collection port and check:
   - events stored, vectors and results written, console views filled;
   - a deliberately misconfigured exporter address is refused and counted.
3. Run the integration suite against the campus database:

   ```bash
   ADIS_REQUIRE_SERVICES=1 python -m pytest tests/integration
   ```

4. Backup and restore (§8) into a second database; the integration suite passes there too.
5. Prove that nothing is sent off campus:
   - no outbound connection from the server during a day of operation, except NTP and
     package updates;
   - no non-campus address in `campus.env`.

## 8. Backups

- **Daily:**
  - `pg_dump --format=custom` of the database;
  - a copy of the model artifacts (Storage volume and `ml/models`), on a second disk;
  - keep 14 days.
- **Monthly:** restore the latest dump into a scratch database and run the integration
  suite against it. Record the result.

## 9. Monitoring

Grafana (through the proxy or an SSH tunnel) shows:

- disk use and the size of the detection tables;
- Kafka lag;
- the age of the newest flow.

Alert at 70 % disk use and when no flow has arrived for five minutes.

Gauges `adis_feature_generator_window_entities` and
`adis_feature_generator_window_held_records` show the window state against
`FEATURE_GENERATOR_WINDOW_MAX_ENTITIES` and `FEATURE_GENERATOR_WINDOW_MAX_RECORDS`.

## 10. Load and failure drills (Step 2.22)

**Target.** The rate to sustain is five times the pilot's measured peak (the 24-hour
measurement of §6, `scripts/campus_sizing.py`). Until that peak is known, the defaults
below are sized for about 2,000 flows per second.

**Offline costs** (`python -m ml.experiments.sensor_cost`, one development machine, no
database; `ml/experiments/sensor_cost_20261117/report.json`):

| What | Measured | What it means for the pilot |
|---|---|---|
| Window state, per flow view | 36–48 µs CPU, about 530 bytes held | One generator process handles about 20,000 views per second; an hour of views at 1,000 flows/s holds about 2 GB |
| Scan burst, one address at 5,000 flows/s for a minute | 9.6 µs per record; the state stops at its 100,000-record limit | Its windows become incomplete (danger evidence only); memory stays bounded |
| Window decision without the database | 1.8 ms model-free, 3.4 ms with IF and AE (p99 6 ms) | The database round trips dominate (about 40 ms per per-event decision in Step 2.14) |

A flow between two internal addresses is two views. Size
`FEATURE_GENERATOR_WINDOW_MAX_RECORDS` to an hour of views at the target rate.

**Scaling.** Window vectors are keyed by their address, so several window fusion workers
in one consumer group keep every address's windows in order. The generator receives one
sensor's flows on one partition (the normalized topic is keyed by the exporter), so one
process serves one sensor. Splitting one sensor across generators needs a re-keying stage
by internal address, with internal-to-internal flows sent to both. That stage is designed
here and not built; it is a condition of expansion beyond the pilot.

**The load matrix** (`tests/e2e/test_phase2_sensor_load.py`, opt-in, on the campus bundle or
the disposable test stack):

```bash
TEST_E2E=1 ADIS_SENSOR_RATES=200,1000,5000 ADIS_SENSOR_REPORT=sensor_load.json python -m pytest tests/e2e/test_phase2_sensor_load.py
```

Acceptance at five times the peak: no window lost, backlog not growing, mean decision under
50 ms and p99 at most 150 ms, memory stable for 24 hours; after the scan burst the backlog
drains in a stated time. Run it once for 24 hours (`ADIS_SENSOR_SECONDS=86400`) as the
soak.

**First live run** (2026-11-18, the development machine, the disposable test stack, one
generator and one window fusion worker, 200 addresses, 120 s per rate). It is also the
first run of the whole window chain on real services; no window was lost.

| Rate | Windows decided (per second) | Decision mean / p99 | Backlog at end of input | Drained in | Tick to final, p50 |
|---|---|---|---|---|---|
| 200 flows/s | 2,226 (18.5/s) | 42 ms / 76 ms | 0 | 30 s | 10.5 s |
| 1,000 flows/s | 6,800 (57/s) | 48 ms / 93 ms | 180 | 33 s | 37 s |
| 5,000 flows/s | 36,000 (300/s) | 62 ms / 136 ms | 9,104 | 530 s | 4.7 min |
| Scan burst, one address at 5,000 flows/s | 137 | 94 ms / 188 ms | 0 | 30 s | 3.5 min |

- **The bound is windows per second, not flows.** One worker decides about 20 windows per
  second. A window is one active address per minute, so 500 addresses give at most
  8.3 windows per second, and five times that needs about three workers. Windows are
  keyed by address, so workers scale out in one consumer group (§10, Scaling).
- At 57 windows per second the backlog drained within a minute; at 300 it grew, and the
  mean decision passed the 50 ms target. The scan burst stopped at the state limit
  (100,000 records per address) and its backlog drained.
- **Not measured yet:** process memory (not read on Windows), the 24-hour soak and the
  failure drills on the campus bundle, and the rate at the pilot's measured peak.

**Failure drills.** Each drill is run once on the rehearsal machine, and its outcome is
recorded:

| Drill | How | Expected |
|---|---|---|
| PostgreSQL outage | stop the database for 60 s during the load | workers retry; every window decided once after it returns (per-event path: `tests/e2e/test_phase2_resilience.py`) |
| Kafka outage | stop the broker for 60 s | no window lost or duplicated after it returns |
| Redis restart | restart Redis | rate limits fall back to local; nothing else changes |
| Exporter silent | stop the exporter for 6 minutes | a `SILENT` sensor gap opens within 5 minutes and closes when flows return |
| Exporter restart | restart the exporter | its sequence restarts; no record is lost or doubled |
| Duplicate export | send the same export twice | the second is the same event (its id derives from exporter, sequence and flow) |
| Exporter clock ahead | set the exporter clock 10 minutes ahead | event times are clamped to receipt (`exporter_clock_ahead_seconds` recorded) |
| Disk at 70 % | fill a scratch file | the Grafana alert fires; retention keeps running |
| Server restart mid-tick | restart the server between ticks | no tick skipped (commits wait for open ticks); recomputed windows equal the stored ones |
