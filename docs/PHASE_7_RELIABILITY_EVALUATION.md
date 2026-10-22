# Phase 7, Step 7.4: load, reliability, failure injection and recovery

Date: 2026-10-05. Plan: [PHASE_7_EVALUATION_PLAN.md](PHASE_7_EVALUATION_PLAN.md) §8.
Test: `tests/e2e/test_phase7_reliability.py` (reports in
`ml/experiments/phase7/reliability/`). Status: see §7.

## 1. Set-up

- The whole pipeline in one Python process (`running_chain`): API, normalizer, feature
  generator, fusion with the frozen Phase 7.2 lab models, immune engine with memory and
  its Redis cache, response engine in its default dry-run configuration; disposable
  PostgreSQL 17, Kafka 3.9.1 and Redis 7.4 in Docker on the development machine
  (12 logical CPUs, 16 GB RAM; Docker limited to 8 GB).
- Traffic: lab-profile telemetry (the ADIS-LAB-v1 simulator) with a few injected attacks,
  three hours of history per host, posted through the API in batches of 50. The deployed
  threat cut-off is the frozen OP-B fusion threshold. Only `monitor` and `alert` are
  enabled; `DRY_RUN=true`: load never takes a high-impact path.
- Host clock minus database clock: under 0.01 s (measured), so cross-clock latencies are
  meaningful.
- **Measurements describe one process on one machine.** A deployment runs one process
  per service (and can scale fusion by partition), so throughput here is a lower bound,
  not a capacity claim.

## 2. Load profiles

Each profile posts lab-profile traffic over 30 minutes of event time (40 for LARGE) for
its hosts, as fast as the API accepts it, then waits until every event has a final
anomaly and the decisions and responses settle.

| Profile | Events | Hosts | API accept rate | Pipeline throughput | Time to drain | Loss | Duplicates | High-impact started | Final lag |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---|
| SMALL | 1,196 | 5 | 643 events/s | 13.2 events/s | 90 s | 0 | 0 | 0 | 0 on every group |
| MEDIUM | 5,105 | 20 | 678 events/s | 11.4 events/s | 446 s | 0 | 0 | 0 | 0 on every group |
| LARGE | 21,247 | 50 | 358 events/s | 7.1 events/s | 2,972 s | 0 | 0 | 0 | 0 on every group |

Stage latency in seconds (p50 / p95 / p99):

| Stage | SMALL | MEDIUM | LARGE |
|---|---|---|---|
| received → stored | 0.64 / 1.08 / 1.37 | 1.46 / 2.70 / 3.07 | 9.26 / 27.8 / 30.6 |
| stored → feature vector | 1.01 / 1.09 / 1.09 | 1.48 / 2.63 / 2.95 | 6.05 / 9.91 / 11.6 |
| feature vector → final anomaly | 44.2 / 82.2 / 85.7 | 215.4 / 414.9 / 431.4 | 1,450 / 2,732 / 2,853 |
| final anomaly → rule decision | 0.46 / 0.89 / 1.05 | 0.50 / 1.02 / 1.09 | 0.75 / 1.28 / 1.71 |
| rule decision → response finished | 0.98 / 1.86 / 2.22 | 1.02 / 1.88 / 2.26 | 1.46 / 2.79 / 3.51 |
| **received → final anomaly** | **46.0 / 84.0 / 87.5** | **218.4 / 417.5 / 434.5** | **1,468 / 2,762 / 2,884** |

Maximum consumer lag (records): SMALL fusion 1,152, normalizer 418; MEDIUM fusion 5,045,
normalizer 1,131; LARGE fusion 21,187, normalizer 6,469. Process memory during LARGE:
375 to 558 MB, 390 MB at the end. The API, feature generator, immune engine and response
engine keep up; at LARGE the normalizer also falls behind (receipt to storage p50 9 s)
and **fusion is the bottleneck** (throughput falls from 13.2 to 7.1 events/s as hosts grow
from 5 to 50, because each vector's statistical baseline is read per host): per vector it reads the host's statistical
history from PostgreSQL, scores three detectors and persists the result with its
outbox. Under an offered rate far above its ~11–13 events/s, the backlog grows and
latency becomes queueing time. Every group drained to lag 0.

## 3. Failure injection under traffic

3,207 events for 20 hosts are posted at about 25 events/s while faults are injected in
sequence; then the test waits for every event to be scored.

| Time (s) | Fault |
|---|---|
| 10.3 → 49.2 | Kafka container stopped for 15 s, then healthy again |
| 59.2 → 81.9 | PostgreSQL container stopped for 15 s, then healthy |
| 91.9 → 114.5 | Redis container stopped for 15 s, then healthy |
| from 119 | each worker killed (task cancelled, no clean shutdown) and restarted after 3 s: normalizer, feature generator, fusion worker, immune engine, response engine |

| Outcome | Value |
|---|---:|
| Events accepted | 3,207 |
| Stored / feature vectors / final anomalies | 3,207 / 3,207 / 3,207 |
| Logical loss | **0** |
| Duplicates at any stage (events, vectors, results, rule decisions, responses) | **0** |
| High-impact responses started | **0** |
| Drain after the last fault | 293 s |

During the Kafka outage the API answered 503 and the client retried; stored events
paused at 225 and resumed when the broker returned. During the PostgreSQL outage the
workers retried and nothing was acknowledged early: no false success. During the Redis
outage the rate limiter fell back to its process-local budget and memory lookups to
PostgreSQL, so only latency changed. Two isolated runs attributed resource warnings:
PostgreSQL alone (0 loss, 0 duplicates, **0 leaked connections**) and worker kills alone
(0 loss, 0 duplicates, 2 asyncpg connections abandoned by the killed tasks, finalized by
the garbage collector: ADIS-P7-010).

The recorded run is the last of three full runs. The first two had the same outcome (0
loss, 0 duplicates, 0 high-impact starts) but failed on the test framework's
`ResourceWarning`s from the killed workers (now finalized inside the test under an
explicit filter) and, in one run, on Docker commands while the machine was suspended for
several hours.

## 4. Crash windows

| Window | Where it can happen | Evidence | Result |
|---|---|---|---|
| Database save before publish | fusion saves the final result, then publishes it | `tests/integration/detector/test_fusion_resilience.py::test_a_crash_after_saving_before_publishing_delivers_the_saved_result_once`; normalizer batch store-and-publish, `test_replaying_everything_creates_no_duplicates`; Phase 1 verification (database outage) | one logical result delivered |
| Publish before the published marker | fusion published, then died before recording it | `test_a_crash_after_publishing_before_recording_it_republishes_one_identity` | republished with the same identity; consumers deduplicate |
| Execution before persistence | the lab changed, the database failed before recording it | `tests/integration/response_engine/test_rollback.py` crash point 2; `tests/e2e/test_phase4_pipeline.py::test_a_database_outage_after_the_lab_mutation_never_applies_twice` and `::test_a_worker_killed_mid_execution_never_applies_twice` | never applied twice |
| Verification before resolution | the lab call returned, verification never ran | crash point 3 (`test_crash_after_the_update_before_verification_verifies_on_recovery`); crash points 4 and 5 for rollback | verified on recovery |
| Encounter before aggregate | memory learning | closed by construction: `append_encounter` writes the encounter and the aggregate in one transaction under a row lock; `tests/e2e/test_phase5_pipeline.py::test_a_postgres_outage_while_learning_loses_and_doubles_nothing`, `test_a_resolution_delivered_ten_times_counts_once`, and the recompute invariant of `test_full_system.py` | nothing lost or doubled |
| Aggregate before cache invalidation | memory committed, Redis not refreshed | `tests/integration/immune_memory/test_cache.py::test_a_crash_between_commit_and_refresh_never_serves_the_old_revision` (crash point H) | the old revision is never served |

These tests ran in the Phase 7.6 regression (see the final evaluation).

## 5. Bounded soak

600 s of steady traffic at 4 events/s for 10 hosts (2,300 events), sampled every 30 s.

| Measure | Result |
|---|---|
| Logical loss, duplicates | 0, 0 |
| Process memory (working set) | 440 MB at start, 392 MB at the end (first-half mean 440, second-half mean 392): no growth |
| asyncio tasks | 51 to 87 (66 in 18 of 20 samples): no leak |
| PostgreSQL connections of the test database | 4 to 6: no leak |
| Kafka lag | fusion steady at about 20 records (its commit batch), others 0 to 1 |
| Drain after traffic stopped | under 0.1 s |

WebSocket reconnection under a long session was not part of the soak (no browser
fixture); the reconnect and resume logic is covered by unit tests only.

## 6. Findings

| Audit ID | Severity | Finding |
|---|---|---|
| ADIS-P7-008 | MEDIUM | Fusion bounds the pipeline at 13.2 events/s with 5 hosts and 7.1 events/s with 50 hosts in one process; under sustained offered load latency is queueing (LARGE: receipt to final anomaly p50 24 minutes). Real-time operation at volume is not demonstrated (and the hosted database adds round trips: 0.16 events/s measured on 2026-09-30) |
| ADIS-P7-010 | LOW | Killing a worker in the middle of a query abandons its asyncpg connection until garbage collection; outages leak nothing |

No silent loss, no duplicate at any stage, no double execution, no double learning and no
permanent stall were observed in any load, fault or soak run.

## 7. Result

```text
STEP 7.4 STATUS: PASS (correctness under load and faults); throughput limits recorded as a finding
Load: PASS (SMALL 1,196, MEDIUM 5,105, LARGE 21,247 events; 0 loss, 0 duplicates, lag drained to 0)
Kafka Recovery: PASS
DB Recovery: PASS (no false success; no leaked connection from the outage)
Redis Recovery: PASS (latency only)
Crash Recovery: PASS (every worker killed and restarted under traffic; six crash windows covered)
Silent Loss: NONE FOUND
Double Execution: NONE FOUND
Ready for Step 7.5: YES
```
