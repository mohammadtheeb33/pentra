# ADIS audit follow-up report

Date: 2026-09-30. Scope: Phases 1–3 (ingestion, detection, immune engine) working
together, and five follow-ups the owner asked for after a cross-layer review: fix CI, add
a full-chain end-to-end test, decide how `host_id` is bound before Phase 4, measure
performance and data growth on the hosted Supabase project, and bring the audit documents
up to date.

Nothing was committed or pushed. All suites ran on owned, disposable local services
(Kafka 3.9.1, PostgreSQL 17, Redis 7.4 in Docker on Windows 11, Python 3.12). The hosted
Supabase project was used only for the measurement in §5. All data is synthetic, and
nothing here measures detection accuracy.

## 1. Summary

- **The three layers work together.** One new test sends events over HTTP and follows them
  through the real API, normalizer, feature generator, fusion worker (Isolation Forest,
  Autoencoder and statistical detectors) and immune engine. Every stage holds exactly one
  row per event, the request's trace id survives all stages, the immune engine opens one
  threat and records one recommendation per anomaly, and nothing is executed or published
  to `adis.responses` or `adis.threats`.
- **Five things were wrong or missing and are now fixed** (§4): CI's service jobs had
  never run a test, a second latent CI fault, no test covered the layers together, an
  agent-bound token could write any host's telemetry, and the audit documents had no
  current status.
- **One thing is not fixed and needs a decision before any real deployment:** on the hosted
  Supabase project the pipeline processed about 0.16 events per second from the
  development machine (§5), and data grows by roughly 13–20 KB per event with no retention
  job (§5.3).
- **One thing is not verified:** the repaired CI workflow. It has to run on GitHub, which
  needs a push.

## 2. Verification

| Check | Result |
|---|---|
| `ruff check`, `ruff format --check` | clean (505 files) |
| `mypy` (strict) | clean (464 source files) |
| Unit tests | **3764 passed**, 2 skipped (POSIX-only permission checks). Before: 3730. The 34 new tests cover host binding (`tests/unit/config/test_ingest_client_hosts.py`, `tests/unit/api/test_host_binding.py`) |
| Integration tests, as CI runs them (`ADIS_REQUIRE_SERVICES=1 pytest tests/integration -m "not storage"`) | **223 passed**, 3 skipped (Supabase-role tests, not applicable to plain PostgreSQL), 10 deselected (Storage harness, run separately) |
| End-to-end tests, as CI runs them (`TEST_E2E=1`, with `TEST_REDIS_URL`) | **10 passed** (7 existing, including the real agent and the PostgreSQL, Kafka and Redis outages, plus the 3 new full-chain scenarios) |
| Mutation check of the host binding | With the host check disabled, 3 of 7 unit tests and the end-to-end test fail; restored afterwards |
| `docker compose config`, `pip check`, `alembic heads` | valid; no broken requirements; one head (`9c4e2b7a1d35`) |
| Secrets in tracked files | none (the only match is a synthetic string in a redaction test) |

The workflow step that failed on GitHub was also run locally in its fixed form: the mask
goes to stdout, and the variables go to the `$GITHUB_ENV` file as two well-formed lines.

## 3. The full chain

`tests/e2e/test_full_chain.py` (opt-in with `TEST_E2E=1`, nothing is stopped or
restarted). Models are trained on a synthetic history of one host; events enter only
through `POST /api/v1/events/batch`.

| Scenario | Result |
|---|---|
| Established host, 8 failed logins from 8 addresses, the whole batch sent twice with the same event ids | 8 security events, 8 vectors, 8 anomaly results, 8 decisions; no duplicates; all three detectors contribute (`degraded=false`); recommendation confidence 1.0 |
| New host (no history) | The same counts; `degraded=true`, `missing_detectors=["statistical"]`, reason `STATISTICAL_WARMUP`; confidence 0.8, so `isolate` (needs 0.85) cannot be recommended until the baseline exists |
| Token bound to one host, batch for that host and for another | 4 accepted, 4 rejected with `host_mismatch`; the other host gains no event, vector, anomaly, decision or threat |
| Both | Trace id of the HTTP request on every anomaly and decision; one threat (one `opened`, the rest `joined`); every decision `recommendation_only` and authoritative; no record on `adis.threats` or `adis.responses` |

Locally the whole path took about 1 second for 8 events with the feature generator's
lateness set to 0.

## 4. Findings and resolutions

| # | Finding | Resolution | Evidence |
|---|---|---|---|
| 1 | **CI was red.** On GitHub (run of commit `8adba9f`, 2026-09-29) `checks` passed, but `integration` and `supabase-fidelity` failed in "Generate throwaway secrets": `::add-mask::<value>` was written into the `$GITHUB_ENV` file, where it is an invalid format. No integration or end-to-end test has ever run in CI. (The throwaway values were also printed in the failure log; they were never used.) | The mask command goes to stdout and the variables to the file, in both jobs (`.github/workflows/ci.yml`) | The fixed step run locally. **A green run on GitHub is still to be seen.** |
| 2 | **A second, latent CI fault** that the first would have hidden: the end-to-end step did not export `TEST_REDIS_URL`, and the Redis restart test requires it (`ADIS_REQUIRE_SERVICES=1` turns that into a failure). | The step now exports it | The suites above ran with the same variables CI sets |
| 3 | **No test covered the three layers together.** Each end-to-end test started from a stand-in for the previous stage. | `tests/e2e/test_full_chain.py` (§3) | §3 |
| 4 | **`host_id` was not bound to the token** (demonstrated: 202 for another host's telemetry). Everything downstream is keyed by `host_id`, so a stolen token could drive threats and, from Phase 4, responses against any host. | `API_INGEST_CLIENT_HOSTS` (decision OD-34, [ARCHITECTURE.md](ARCHITECTURE.md#11-open-decisions-and-known-architectural-debt)). Listed clients may only name their hosts (`422 host_mismatch`); start-up fails on unknown clients, malformed entries, and, in staging and production, on an unlisted `agent-<uuid>` client | 34 unit tests, the end-to-end test, the mutation check |
| 5 | **Hosted Supabase was unverified for Phases 2 and 3**, and the pipeline's cost there was unknown. | Migrations applied and the pipeline measured (§5) | §5 |
| 6 | **The documented retention statement would fail.** A single-table `DELETE` on `security_events` violates the `RESTRICT` foreign keys once Phase 2 and 3 rows exist. | The working deletion order is documented and was checked in a rolled-back transaction ([DATA_MODEL.md](DATA_MODEL.md#retention), OD-15) | §5.3 |
| 7 | **The audit documents had no current status**, and `IMPLEMENTATION_STATUS.md` still said there was no commit, no remote and that CI had not run. | Dated status updates at the top of [PHASE_0_1_AUDIT.md](PHASE_0_1_AUDIT.md), [PHASE_2_AUDIT.md](PHASE_2_AUDIT.md) and [PHASE_3_AUDIT.md](PHASE_3_AUDIT.md); `IMPLEMENTATION_STATUS.md` corrected | — |

On item 7: the audits are evidence of what was found and of the state at the time, so
their findings and verdicts were **not rewritten**. Each now opens with a status update
that says what changed since and links here.

Also clarified in [API.md](API.md): retries are only idempotent for events that carry
their own `event_id` (a missing id is generated per request).

## 5. Hosted Supabase measurement

### 5.1 Method

- **Project state before:** PostgreSQL 17.6, Phase 1 schema only (`alembic` at
  `5b8e2c4f1a93`), `agents` and `security_events` empty, 11 MB. No data was at risk.
- **Workload:** the same test on a local disposable PostgreSQL and on the hosted project
  (session pooler, port 5432, `sslmode=require`): train the models, then send one batch of
  events for a new host through the API and wait until every event has a recommendation.
  Kafka was local in both runs. The test counts SQL statements per table.
- **Round trip:** `select 1` from the development machine to the hosted project, median
  **206–214 ms** (min about 180 ms, occasional outliers above 1 s).

### 5.2 Results

| | Local PostgreSQL | Hosted Supabase |
|---|---:|---:|
| Events | 60 | 40 |
| Models trained and registered | 2.4 s | 41.3 s |
| All events stored | 1.2 s | 8.1 s |
| All feature vectors | 1.2 s | 14.3 s |
| All anomalies and recommendations | 4.3 s | **256.9 s** |
| Recommendations per second | **13.9** | **0.16** |
| SQL statements per event, pipeline only | about 24 | about 24 |

- The anomaly and decision counts rise together in both runs, so the immune engine keeps
  up and **fusion is the slowest stage**.
- The same statement count at about 90 times lower throughput is consistent with a limit
  set by database round trips, not by computation. It is an inference from one run, not an
  isolated measurement. Each stage handles one record at a time and needs a few dozen
  round trips per event (statements plus transaction begin and commit).
- Caveats: one run each, small synthetic models, 40 events. The test's own progress
  polling also queries the database, which inflates the hosted statement count (28.2 per
  event as counted) by about 4; the 24 above excludes it.
- Effect: at the default API rate limit (6000 events per minute per client) ingestion
  accepts far more than detection can process here. The backlog waits in Kafka (7-day
  retention) and detection latency grows without bound under sustained load. There are no
  alert rules yet (Phase 6).

### 5.3 Data growth and retention

Per event, across `security_events`, `feature_vectors`, `anomaly_results`,
`policy_decisions`, `threat_anomalies` and `threat_events` (from `pg_total_relation_size`,
so indexes and page overhead are included): **about 13 KB** on a 400-event sample and up to
about 20 KB on a 40-event sample. That is roughly 1.1–1.7 GB per day at one event per second;
a 500 MB database would fill within hours at modest rates.

Retention has to delete in one order, because every stage references the previous one with
`RESTRICT`: policy decisions, cluster runs, threats, **published** anomaly results (pending
ones are the delivery outbox), feature vectors, then security events. On the real schema
this ran without a foreign-key violation inside a rolled-back transaction (240 events,
240 vectors, 60 anomalies, 60 decisions and one threat: 0.05 s on local PostgreSQL). It was
**not** timed on the hosted project. No retention job exists yet (OD-15).

### 5.4 What was left on the hosted project

The measurement changed the hosted project, and the clean-up was not done (see below).

- **Schema:** migrated from `5b8e2c4f1a93` to head `9c4e2b7a1d35`, which adds the Phase 2 and
  3 tables. To undo it: `python -m alembic downgrade 5b8e2c4f1a93`.
- **Data, all synthetic:** 220 security events and 220 feature vectors (180 of a training
  history for host `training-host`, 40 from the measurement), 40 anomaly results, 40
  decisions, 40 threat links, 1 threat, and 2 model versions (`isolation_forest`
  `forest-v1` and `autoencoder` `ae-v1`), both **active**. Their artifacts were held in
  memory during the test and were never uploaded to Storage, so a fusion worker started
  against this project would try to load models that do not exist.
- **Clean-up not done:** emptying the tables was refused by the permission system, so it
  was left to the owner. To empty the data and keep the schema:

  ```sql
  TRUNCATE adis.policy_decisions, adis.threat_anomalies, adis.cluster_noise,
           adis.threat_events, adis.threats, adis.cluster_members, adis.clusters,
           adis.cluster_runs, adis.anomaly_results, adis.model_version_events,
           adis.model_versions, adis.feature_vectors, adis.security_events, adis.agents;
  ```

- At the start of the run the test fixture also truncated the ADIS tables, which were empty.
- The Supabase platform migration `supabase/migrations/20260927010000_private_model_artifacts.sql`
  (the private `adis-models` bucket) was **not** applied.

## 6. Remaining risks and debt

1. **CI is unverified** until a push runs the repaired workflow.
2. **Throughput on a remote database.** Run the workers in the database's region (round
   trips of a few milliseconds instead of about 200), and reduce per-event round trips
   (batch per poll, fewer statements) before relying on the pipeline at any rate. Measure
   again from the intended deployment location.
3. **Retention** must be designed and built before real data arrives (§5.3).
4. **First models.** A fresh deployment cannot produce anomalies until Isolation Forest and
   the Autoencoder are trained and activated. The default split needs every weekday and hour
   in the training data (about a week), and the Autoencoder needs an operator-reviewed
   "normal" cohort. Strict fusion refuses to start without them.
5. **Unlisted clients** (connectors) may still name any host; treat their tokens as trusted.
   The host list is static configuration. A server-side host inventory belongs with OD-26.
   Phase 4 should not execute a disruptive action on one client's telemetry alone.
6. **No accuracy evidence.** Fusion weights, the threat threshold and the rule-policy
   thresholds are uncalibrated; there is no labelled data.
7. **Immune engine robustness.** A non-transient error that is neither a missing/mismatching
   stored anomaly nor a database outage stops the worker with the record uncommitted, and a
   restart meets the same record (fusion has a catch-all quarantine; the immune pipeline does
   not). No such trigger was found; no alert would page anyone yet.
8. **Threat lifecycle.** A threat is joined for as long as anomalies of the host keep
   arriving within the join window, and never closes by itself (OD-29).

## 7. Changes

| Area | Files |
|---|---|
| CI | `.github/workflows/ci.yml` |
| Host binding | `packages/config/sections.py`, `packages/config/__init__.py`, `apps/api/auth.py`, `apps/api/app.py`, `apps/api/errors.py`, `apps/api/routes/events.py`, `.env.example` |
| Tests | `tests/e2e/test_full_chain.py`, `tests/unit/api/test_host_binding.py`, `tests/unit/config/test_ingest_client_hosts.py` |
| Documentation | `docs/API.md`, `docs/AGENT.md`, `docs/ARCHITECTURE.md` (OD-15, OD-16, OD-34), `docs/DATA_MODEL.md`, `docs/DEVELOPMENT.md`, `docs/IMPLEMENTATION_STATUS.md`, `docs/PHASE_0_1_AUDIT.md`, `docs/PHASE_2_AUDIT.md`, `docs/PHASE_3_AUDIT.md`, this report |

API behavior change: `422 host_mismatch` is a new error code, returned only to clients
listed in `API_INGEST_CLIENT_HOSTS`. Clients not listed behave as before, except that
staging and production now refuse to start with an unlisted `agent-<uuid>` client.
