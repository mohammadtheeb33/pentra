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
