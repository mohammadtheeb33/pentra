# Phase 2 Step 2.5 verification — Statistical Anomaly Detector

Date: 2026-09-27. Repository: existing ADIS after completed Steps 2.3 and 2.4.

## Result

Step 2.5 is implemented and locally verified. The new detector consumes canonical
FeatureVector records and produces independent, explainable `statistical_anomaly_score`
values in 0..1. Isolation Forest and Model Registry remain operational. No Step 2.6,
Autoencoder, fusion, combined threat score or response action was implemented.

**FeatureVector → Historical Baseline → Statistical Deviation → statistical_score 0..1**

Architecture: pure host/schema-specific mean/stddev scoring over 12 existing windowed
numeric features, with absolute/relative scale floors, deterministic deadband/saturation
mapping, maximum feature score and bounded explanations. Cyclic calendar values are
excluded. Default history is 24 hours, at most 288 non-overlapping samples, minimum 20.
Insufficient history explicitly abstains with score 0 and `insufficient_history=true`.

State: existing Supabase PostgreSQL feature history remains authoritative. Source-event
projections recover canonical knowledge time. A read-only repeatable-read snapshot
checks the committed current vector and samples history strictly earlier in knowledge
time and at least one maximum feature window earlier in event time. No new migration,
table, trained artifact, registry or Redis state is added. Database unavailability waits
and retries without inventing a score or committing Kafka offsets.

Integration: `python -m apps.detector --statistical` uses the shared service lifecycle
through a small async runtime interface, its own consumer group and port 9105. It
publishes `detector.statistical_scored` v1 on existing `adis.anomalies`. Existing IF
score fields, default registry loading and explicit local artifact mode are preserved.
The two detectors do not combine their scores.

## Executed checks

Commands used the existing Windows Python 3.12.0 `.venv`. No new Python dependencies
were required. Service suites ran with `ADIS_REQUIRE_SERVICES=1`; missing infrastructure
was not silently skipped. Synthetic fixtures validate implementation behavior, not
operational detection accuracy.

| Check | Passed | Failed | Skipped / deselected | Result |
|---|---:|---:|---|---|
| Before-edit full unit baseline | 2,172 | 0 | 2 POSIX-only checks | PASS, 43.97 s |
| Final `python -m pytest tests/unit -q --tb=short` | 2,257 | 0 | 2 POSIX-only checks | PASS, 56.84 s |
| Full PostgreSQL/Kafka/Redis integration, `-m "not storage"` | 104 | 0 | 3 Supabase-only role tests; 7 Storage tests deselected | PASS, 90.58 s |
| Database suite on Supabase PostgreSQL, `DB_TRANSACTION_POOLER=true` | 83 | 0 | 0 | PASS, 49.18 s |
| `python scripts/storage_test.py tests/integration/storage -q --tb=short` | 7 | 0 | 0 | PASS, 20.64 s |
| Phase 1 end-to-end outage/recovery suite, `TEST_E2E=1` | 1 | 0 | 0 | PASS, 82.68 s |

The three role checks skipped on plain PostgreSQL pass on Supabase. The two unit skips
are unchanged Windows limitations for POSIX filesystem permissions. Suite rows overlap:
there are **114 distinct passing integration tests** (104 ordinary, 3 Supabase role,
7 Storage), and **2,372 distinct passing tests overall** (2,257 unit + 114 integration
+ 1 end-to-end). No failing tests were disabled or converted to skips.

Focused checks also passed: 51 new statistical unit tests, six new real database cases,
the simultaneous IF/statistical Kafka test and 106 existing Isolation Forest unit tests.
Full unit coverage additionally exercises central settings validation/documentation for
the new section. All existing registry suites are included in the full runs above.

| Project check | Result |
|---|---|
| `python -m ruff check .` | PASS |
| `python -m ruff format --check .` | PASS — 315 files |
| `python -m mypy` | PASS — 291 source files under strict configuration |
| `python -m pip check` | PASS — no broken requirements |
| `docker compose config --quiet` | PASS |
| `python -m apps.detector --help` | PASS — independent statistical/local-artifact choices |
| Migration upgrade, downgrade/upgrade, schema drift and role checks | PASS in existing database/unit suites; no new migration |

Initial lint/type diagnostics in new tests were corrected before the full runs. The
first Kafka assertion used an incorrect feature name (`failed_login_count_5m`); the
actual canonical `failed_logins_5m` assertion now passes. Production extraction and
both output scores already worked on that first run. No assertion was weakened to
hide a production failure.

## What the tests establish

- Stable constant behavior scores zero with explicit mean/stddev and finite floor.
  Failed-login/port spikes score strongly. Gradual changes affect the rolling mean and
  variance while larger jumps still score; the population statistics match reference
  calculations. Threshold, linear mapping and saturation boundaries are tested.
- Zero, one and 19 historical samples explicitly abstain; 20 enables scoring. Bursts
  of overlapping event vectors cannot inflate the sample count. Sample caps and actual
  five-minute timestamp spacing are enforced, including exact boundaries.
- Other hosts/schemas, future event times, equal/future knowledge times, current-window
  overlap and out-of-lookback observations do not affect the score. Randomized input
  ordering and duplicate history give identical results.
- Missing values, numeric strings, booleans, NaN, infinities, negative historical values
  and float64 overflow fail explicitly. Large finite values and tiny positive floors
  remain finite and bounded. Corrupt history is not turned into a normal score.
- SQL sampling matches the pure selector on dense history and returns a bounded number
  of candidates. PostgreSQL and Supabase both enforce the causal history query.
- A published but uncommitted current vector is unavailable until commit. A concurrent
  backfill cannot enter an already opened repeatable-read snapshot. Subsequent reads
  can include it and receive a different baseline fingerprint.
- Source-event provenance conflicts, orphaned history and disagreement between persisted
  and published current vectors fail closed. Database errors expose sanitized messages.
- Database unavailability retries without DLQ/output/offset commit. Readiness becomes
  unavailable and recovers on successful inference. Both cancellation and normal
  shutdown clean up safely. Replay with fixed history retains result identity.
- Bounded explanations and structured logs provide score/history/insufficiency/latency
  without raw telemetry; metrics use bounded labels and an independent prefix.
- Real canonical extraction produces an 80-failed-login spike. Two simultaneous workers
  on separate real Kafka groups receive that same persisted feature vector and emit
  separate statistical and IF envelopes with host routing and preserved trace IDs.
  Statistical score is 1 with sufficient history; IF matches its loaded model exactly.
- Existing IF training/inference/local artifacts, registry lifecycle/activation/rollback,
  private Storage, feature generation, ingestion, Kafka, Redis and outage/recovery
  regressions remain passing.

## Environment and scope

Used disposable PostgreSQL 17 (:55432), Supabase PostgreSQL
`supabase/postgres:17.6.1.177` (:55433), Kafka 3.9.1 (:9092), Redis 7.4 (:6379/database 15)
and official `supabase/storage-api:v1.74.0` behind the loopback test gateway (:55434).
The Storage harness generated local test credentials and removed its temporary Storage
containers/artifacts afterward. Hosted credentials were not used or printed.

The Supabase run exercises the application's transaction-pooler-safe configuration
(NullPool/prepared-statement path) against real Supabase PostgreSQL. It does not start
an actual Supavisor proxy. No hosted deployment, hosted migration, model activation,
commit or push was performed. Remote CI has not run; the existing repository still has
no first commit. GNU make is unavailable, so equivalent direct commands were executed.

## Files added

16 files:

- `apps/detector/interfaces.py`
- `apps/detector/statistical.py`
- `docs/PHASE2_5_VERIFICATION_REPORT.md`
- `docs/STATISTICAL_DETECTOR.md`
- `packages/database/repositories/statistical_history.py`
- `packages/statistical/__init__.py`
- `packages/statistical/baseline.py`
- `packages/statistical/errors.py`
- `packages/statistical/history.py`
- `packages/statistical/result.py`
- `tests/integration/database/test_statistical_history.py`
- `tests/integration/detector/test_statistical.py`
- `tests/unit/statistical/__init__.py`
- `tests/unit/statistical/samples.py`
- `tests/unit/statistical/test_baseline.py`
- `tests/unit/statistical/test_runtime.py`

## Files modified

15 files:

- `.env.example`
- `Makefile`
- `README.md`
- `apps/detector/__main__.py`
- `apps/detector/metrics.py`
- `apps/detector/pipeline.py`
- `apps/detector/runtime.py`
- `apps/detector/service.py`
- `apps/detector/settings.py`
- `docs/ARCHITECTURE.md`
- `docs/DEVELOPMENT.md`
- `docs/IMPLEMENTATION_STATUS.md`
- `docs/ISOLATION_FOREST.md`
- `packages/config/__init__.py`
- `packages/config/sections.py`

No files were deleted. Inventory compares hashes with the pre-Step-2.5 snapshot because
there is no Git baseline commit. Ignored local verification scripts, credentials, logs
and fitted test artifacts are excluded.

## Technical debt and limits

Thresholds/floors need representative calibration. Mean/stddev is sensitive to outliers,
baseline contamination and gradual drift; seasonality, feature correlation, cohorts and
missing-telemetry confidence are not modeled. Sparse hosts may continue to abstain.
Per-vector database ranking is bounded in returned samples, not scanned rows; production
load needs profiling before introducing incremental/disposable cached state.

Source events must be retained with features to reconstruct `known_at`. A permanently
missing current vector retries until operator recovery. Eligible later backfills or
retention changes can revise replay baselines: fingerprints distinguish those results,
but immutable baseline snapshots are not stored. Kafka remains transport, not durable
score storage. Operational dashboards and combined/future detectors are outside this step.

Full semantics and recovery: [STATISTICAL_DETECTOR.md](STATISTICAL_DETECTOR.md).
