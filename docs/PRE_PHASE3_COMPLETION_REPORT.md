# ADIS Pre-Phase-3 Completion Report

Date: 2026-09-27. Scope: repository foundation (Phase 0), Phase 1 (ingestion) and
Phase 2 (detection), after the [Phase 2 audit](PHASE_2_AUDIT.md) (kept unchanged as
historical evidence). Phase 3 was not started.

Everything below was run in this session on owned local infrastructure: Docker
containers `adis-kafka-1` (Kafka 3.9.1, KRaft), `adis-postgres-test-1` (PostgreSQL 17),
`adis-supabase-db-test-1` (`supabase/postgres:17.6.1.177`), `adis-redis-1` (Redis 7.4)
and the disposable Supabase Storage harness (`scripts/storage_test.py`), on Windows 11
with Python 3.12. No hosted service was used. All data is synthetic; nothing here
measures detection accuracy.

## 1. Executive Summary

The audit's one CRITICAL and two HIGH findings are fixed and verified against real
services, each with a regression test that was shown to fail when the fix is removed:

- **ADIS-P2-001 (CRITICAL)** — a brand-new host is now fused under the *default*
  configuration: statistical warm-up is an expected abstention (IF 0.5 / AE 0.5 /
  statistics 0, `degraded=true`, `STATISTICAL_WARMUP`); strict mode still refuses genuine
  failures. Real Kafka/PostgreSQL test: vector created, IF+AE scored, row saved, final
  event published, offset committed, worker alive, next host fully scored.
- **ADIS-P2-002 (HIGH)** — a database outage during the statistical history read is a
  transient failure retried *before* anything is saved (bounded attempts, exponential
  backoff with jitter, per-attempt timeout, logs, metrics). A real end-to-end test stops
  PostgreSQL inside the history transaction and gets exactly one complete (non-degraded)
  result, one Kafka identity and a committed offset.
- **ADIS-P2-003 (HIGH)** — a quiet partition is finalized only when the consumer has
  caught up with Kafka (position = fetched high watermark). The deterministic backlog
  test counts `failed_logins_1m = 2`, and replaying a starved stream reproduces
  identical vector ids, values, windows and schema version.

All ten other findings were classified; seven more were fixed (P2-004, -006, -008,
-009, -010, -011, -012), P2-013 is prepared as far as possible without labels, and
P2-005 / P2-007 remain documented non-blocking debt. The verification also found and
fixed two further defects (the standalone statistical worker's unbounded orphan wait and
crash-loop, and a registry comparison that would have orphaned previously registered
artifacts). Final results: **2,650 distinct tests passed, 0 failed, 2 skipped
(POSIX-only, explained)**; Phase 1 and Phase 2 end-to-end tests pass; static checks pass.

**Decision: Foundation, Phase 1 and Phase 2 complete; ready for Phase 3 — YES**, with
the external/unverified items of section 20 explicitly outside that claim.

## 2. Previous Blocking Findings

| Finding | Original Severity | Fix | Verification | Final Status |
|---|---|---|---|---|
| ADIS-P2-001 new host stalls under default strict config | CRITICAL | Fusion algorithm `weighted-mean-v2` (default): `insufficient_history` is an `EXPECTED_ABSTENTION`; warm-up results carry `DEGRADED_MODEL_SET` + `STATISTICAL_WARMUP`; strict still refuses missing/corrupt artifacts, schema mismatch, invalid scores, runtime and integrity failures; `weighted-mean-v1` evidence keeps v1 semantics (`packages/fusion/{policy,contracts,engine}.py`, `apps/detector/fusion.py`) | `tests/unit/fusion/test_failure_policy.py`; real-service `tests/integration/detector/test_fusion_resilience.py::test_a_new_host_is_fused_under_the_default_configuration` (fails with the fix reverted: `DetectorUnavailableError`) | **FIXED** |
| ADIS-P2-002 DB outage during history read yields degraded results / crash | HIGH | `BaselineUnavailableError` propagates from fusion (never degraded); `FusionPipeline._retry_operation` retries database/Kafka operations before saving, `FUSION_MAX_TRANSIENT_ATTEMPTS` (30), backoff with jitter, per-attempt timeout; exhaustion → `TransientRetryExhaustedError`, input uncommitted | `tests/unit/fusion/test_failure_policy.py`, `test_runtime.py::test_baseline_outage_is_transient_and_never_a_degraded_result`; real outage `tests/e2e/test_phase2_resilience.py::test_a_database_outage_during_the_history_read_is_retried_to_one_complete_result` (fails with the retry classification removed) | **FIXED** |
| ADIS-P2-003 backlog under-counts (early quiet release) | HIGH | `KafkaBatchConsumer.is_caught_up` (position vs fetched high watermark, refreshed every poll); feature generator releases a quiet partition only when caught up | `tests/unit/feature_generator/test_pipeline.py::test_a_partition_with_unread_backlog_is_never_released_as_quiet` (fails with the gate removed: A scored early), `::test_a_backlog_replay_recomputes_identical_vectors`, `tests/unit/kafka/test_batch_consumer.py::test_idle_consumers_know_which_partitions_are_caught_up`, real broker `tests/integration/kafka/test_caught_up.py` | **FIXED** |

Other audit findings:

| Finding | Severity | Classification | Outcome |
|---|---|---|---|
| ADIS-P2-004 unscorable input blocks a partition | MEDIUM | SHOULD FIX NOW | **FIXED.** Fusion: never-committed sources quarantined after `FUSION_SOURCE_COMMIT_TIMEOUT_SECONDS` (300 s); input/history integrity failures quarantined; standalone workers: orphan vectors quarantined after `DETECTOR_SOURCE_COMMIT_TIMEOUT_SECONDS`, history-integrity failures quarantined instead of crash-looping. Original bytes to `adis.deadletter`, value-free reason headers, `*_quarantined_total{reason}`, error logs. Real DLQ test: `test_inputs_that_can_never_be_scored_are_quarantined_and_the_partition_continues`. |
| ADIS-P2-005 IF score scale uncalibrated | MEDIUM | REQUIRES REAL LABELLED DATA | Open, non-blocking. Re-measured (section 16/§ model sanity): normal IF scores still sit around its 0.5 threshold. Standalone IF events are now diagnostic-only (P2-012); calibration/weights need labelled evaluation. |
| ADIS-P2-006 calendar coverage not required | MEDIUM | SHOULD FIX NOW | **FIXED.** `SplitPlan.require_calendar_coverage` (default true): the fitted rows must cover all 7 weekdays and 24 hours; explicit opt-out and covered counts recorded in `TrainingProvenance`. Probe: the opted-out 20-hour AE flagged 287/287 normal test rows vs 2/287 with a full week. |
| ADIS-P2-007 fusion throughput | MEDIUM | ACCEPTABLE TECHNICAL DEBT | Open, non-blocking; measured in section 16 (≈22–25 vectors/s per worker, lag drains to 0). Scaling path documented. |
| ADIS-P2-008 no supervised detector/fusion runtime, no scrape targets | MEDIUM | SHOULD FIX NOW (hosted part EXTERNAL) | **FIXED** locally: compose `fusion` service (restart policy, health check, no published port), Prometheus `adis-fusion` target, Grafana feature-generator and fusion rows; verified at runtime (section 15). Hosted Phase 2 deployment: UNVERIFIED. |
| ADIS-P2-009 overstated status docs | MEDIUM | SHOULD FIX NOW | **FIXED.** Erratum at the top of `PHASE2_7_VERIFICATION_REPORT.md`; `IMPLEMENTATION_STATUS.md` updated after this verification; component docs corrected. |
| ADIS-P2-010 statistical policy values not persisted | LOW | SHOULD FIX NOW | **FIXED.** `StatisticalPolicy` values stored with every result; validated against the fingerprint; fingerprints (and result ids) unchanged. |
| ADIS-P2-011 AE selection and calibration share rows | LOW | SHOULD FIX NOW | **FIXED.** Chronological split of normal validation, `calibration_fraction` (default 0.5); counts and calibration fingerprint recorded; legacy artifacts still load. |
| ADIS-P2-012 component and final events share `adis.anomalies` | LOW | SHOULD FIX NOW | **FIXED.** New `adis.detector.scores` for component events; `adis.anomalies` carries only `detector.anomaly_fused`. |
| ADIS-P2-013 no session-aware purging | LOW | REQUIRES REAL LABELLED DATA | **PARTIAL (prepared).** `split_vectors(..., groups=...)` purges evaluation rows of sessions seen earlier; tested; no groups exist without labels. |

## 3. Foundation Verification

| Check | Evidence | Result |
|---|---|---|
| Repository/package structure, editable install, `pip check` | `pip check`: no broken requirements; import tests in `tests/unit/test_workspace.py` | PASS |
| Environment configuration | `tests/unit/config` (incl. every supported variable listed in `.env.example`; the new `DETECTOR_SOURCE_COMMIT_TIMEOUT_SECONDS` was caught by this guard and added) | PASS |
| Supabase(-compatible) connectivity | Integration suite on the Supabase image (126 passed) and through the transaction-pooler code path (95 passed); Storage harness (8 passed) | PASS (hosted: see §14) |
| Redis connectivity | `tests/integration/redis` in the integration runs; real restart in `test_a_redis_restart_falls_back_to_local_limits_and_recovers` | PASS |
| Kafka connectivity | Kafka integration suite; outages in both e2e suites | PASS |
| Structured logging with request/trace/event ids | `tests/unit/observability`; Phase 1 correlation probe (§4) | PASS |
| Health/readiness, startup/shutdown lifecycle | Service unit tests; container smoke (§15): health checks, restart on failed start, clean stop | PASS |
| Secret handling | `.env`/`.verification/` git-ignored; secret scan of all 72 changed/new files found nothing; redaction tests | PASS |

## 4. Phase 1 Verification

`tests/e2e/test_phase1_pipeline.py` (real API, normalizer and agent processes; Kafka and
PostgreSQL containers stopped/restarted) **PASSED** in the final run. Its 42 checks cover
single events of every category (system, authentication, network), 100-event batches,
invalid and malformed input (422 naming the field, partial batches, poison records
dead-lettered, never stored), duplicates (one row, published once), a real agent
(registration, buffering and retry while the API is down, crash), a database outage (no
event lost, normalizer retried instead of dead-lettering, survived) and a Kafka outage
(clients told to retry with 503, never a false success; every event accepted after
recovery), plus global exactly-one-row-per-event checks.

**Correlation probe (one event).** Sent through the real API and normalizer with
`X-Request-ID: probe-3768473456c726d7` and `traceparent` trace
`ca790200ae6f76d98b44e0b888a2839e`:

| Hop | request_id | trace_id | event_id |
|---|---|---|---|
| API response headers / `api_event_accepted` log | ✓ | ✓ | ✓ |
| `adis.auth.events` p0@3081 (envelope + `adis-request-id` header) | ✓ | ✓ | ✓ |
| `normalizer_event_stored` log | — (not propagated) | ✓ | ✓ |
| `adis.security.events` p0@25892 | — | ✓ | ✓ |
| `adis.security_events` row | — | — (no column) | ✓ |

The normalizer does not copy the request id from the raw record header into its own
log lines; the request id remains recoverable from the raw record and API logs (minor
non-blocking debt, §20).

## 5. Phase 2 Verification

Full pipeline with real services (security event → feature generator → FeatureVector →
IF + AE + statistics → fusion → `anomaly_results` → `adis.anomalies`):
`tests/integration/detector/test_fusion.py` (mature host) and
`test_fusion_resilience.py` (new host) run both real workers; the performance run (§16)
drove 1,200 events from the real API through real normalizer and feature-generator
processes into the fusion worker.

| Scenario | Evidence | Result |
|---|---|---|
| A. Mature host → IF + AE + STAT, full result | `test_complete_phase2_security_event_to_durable_fused_kafka_result`; §16 part 1 (200/200 non-degraded) | PASS |
| B. Brand-new host, default config | `test_a_new_host_is_fused_under_the_default_configuration` | PASS |
| C. Statistical DB outage during history read | e2e `test_a_database_outage_during_the_history_read_is_retried_to_one_complete_result` | PASS |
| D. Kafka outage during publication | e2e `test_a_kafka_outage_during_final_publication_delivers_one_logical_result` (row durable and unpublished when the broker stopped; one logical result) | PASS |
| E. Crash after DB save, before publish | `test_a_crash_after_saving_before_publishing_delivers_the_saved_result_once` (pending outbox row published once, not rescored) | PASS |
| F. Crash after publish, before marker | `test_a_crash_after_publishing_before_recording_it_republishes_one_identity` (2 byte-identical messages, 1 row) | PASS |
| G. Duplicate FeatureVector | `test_complete_phase2…` replay (duplicate counted, 1 row); `test_runtime.py::test_durable_order_trace_and_completed_duplicate_skip` | PASS |
| H. Backlogged partition | §7 | PASS |
| I. Invalid detector output (NaN, ±inf, <0, >1, bool, string, None) | `tests/unit/fusion/test_engine.py::test_invalid_upstream_score_is_rejected` (all detectors), `::test_fusion_input_bypasses_do_not_hide_invalid_values`; strict refuses, never saved | PASS |
| J. Missing model artifact | `tests/unit/fusion/test_service.py::test_missing_ae_artifact_obeys_explicit_startup_policy`, registry `test_invalid_artifact_blocks_activation_and_runtime_without_fallback`, `test_bad_storage_never_loads_an_ae`; container smoke: strict worker exits with `StorageError` and is restarted | PASS |
| K. Feature schema mismatch | `tests/unit/autoencoder/test_artifacts.py::test_missing_input_and_schema_mismatch`, `::test_incompatible_scaler_architecture_and_calibration`, `tests/unit/detection/test_artifacts.py::test_feature_order_and_schema_in_artifact_are_enforced`, `test_service.py::test_corruption_schema_and_version_pin_cannot_be_degraded` | PASS |
| L. Poison / unresolvable vector | `test_inputs_that_can_never_be_scored_are_quarantined_and_the_partition_continues` (real DLQ); standalone `tests/unit/statistical/test_runtime.py` quarantine tests | PASS |

## 6. New Host Verification

`test_a_new_host_is_fused_under_the_default_configuration` removes every `FUSION_*`
policy variable and model pin and asserts the loaded settings are `strict` /
`weighted-mean-v2`. For `fresh-host` (zero history): the feature vector is created by the
real feature generator; `if_score` and `ae_score` equal the registry models' scores;
`stat_score` is null with `missing_reason = insufficient_history`; `degraded = true`,
`missing_detectors = ["statistical"]`, reasons include `STATISTICAL_WARMUP`; effective
weights are exactly IF 0.5 / AE 0.5 / statistics 0.0 and the final score is their mean;
the `anomaly_results` row equals the published payload; the fusion group's committed
offset moves past the input; `adis_fusion_statistical_warmup_total = 1`. The worker then
fully scores a mature host's event (non-degraded, `stat_score` present) and commits it.
With `refused_in_strict` forced back to the old behaviour the test fails.

## 7. Backlog Verification

- **Deterministic test.** Partition 0 holds A (received later, event 11 s ago) and B
  (received earlier, 12 s ago; reaches the worker after A). While partition 0 is marked
  as lagging, another partition's traffic arrives and the quiet timeout passes twice: A
  is not finalized and the commit position stays at A. B arrives, the backlog clears, and
  A's stored `failed_logins_1m` is **2**; both vectors equal the offline reference, and no
  late events are counted. Without the caught-up gate A is released early (the audit's
  stored-1-vs-reference-2 defect).
- **Replay.** A 60-event two-host stream fed 7 records per poll under backlog is run
  twice through fresh generators: identical vector ids, feature values, `window_start`,
  `window_end` and `feature_schema_version`, all equal to the reference.
- **Real broker.** One record per poll: the partition reports not-caught-up for every
  record but the last, and caught-up after it.
- Throughout the 1,200-event run (§16) the feature generator dead-lettered nothing and
  every vector was produced.

## 8. Database Outage Verification

The e2e test trains and activates both models, publishes a mature host's feature to
`adis.features` and wraps the history query so that **PostgreSQL is stopped inside the
history transaction**; the container restarts after 5 s. The running fusion worker
retries (`adis_fusion_detector_failures_total{detector="statistical",reason="history_retry"} ≥ 1`,
database retries ≥ 1), then produces exactly one result with `degraded = false`,
`missing_detectors = []` and IF/AE/statistical scores equal to independent
recomputation; exactly one `anomaly_results` row, exactly one final Kafka message, the
group offset committed past the input, `adis_fusion_degraded_total = 0`, worker alive.
When the retry classification is removed the worker dies with `BaselineUnavailableError`.
Exhaustion behaviour (stop uncommitted, nothing saved, `adis_fusion_retry_exhausted_total`)
is covered by `test_exhausted_transient_budget_stops_without_saving_or_committing`.

## 9. Kafka Failure Verification

- Phase 1: Kafka stopped under ingestion — no false success, no loss (e2e).
- Phase 2: broker stopped between the durable save and publication — the row is durable
  and unpublished at that moment; after recovery exactly one logical (byte-identical)
  result is delivered and marked published (e2e). Crash variants E/F: §5.
- Consumer: offsets committed only after the handler (and any DLQ acknowledgement);
  lag drained to 0 on every group after the load run.

## 10. Replay / Idempotency Verification

Deterministic feature-vector ids (UUIDv5 of schema version + event id) and fusion result
ids (UUIDv5 of vector id + fusion version); replayed features are recognised as
duplicates without re-inference; crash recovery republishes the saved envelope
unchanged; the backlog replay reproduces identical vectors; the traceability probe
recomputed every score of a stored row bit-identically (§ below and FUSION.md). Kafka
delivery is at-least-once with stable identities; PostgreSQL holds one row per logical
result (database unique constraint).

**Traceability (one final E2E event).** Mature host `training-host`, trace
`77777777777777777777777777777777`:

| Object | Identifier |
|---|---|
| Security event | `event_id c48e9573-f438-4900-a3b0-05bf2b6cac2f`; `adis.security.events` p1@30816 |
| FeatureVector | `id 93c3dbdd-b584-5e9b-a476-b18bb18f08dc`, schema 1.0, window (02:56, 03:01]; `adis.features` p1@1992 |
| IF output | `forest-v1`, registry id `01a0e150-692d-764c-86c8-01cffe3a9959`, score 0.5457549179856456 |
| AE output | `ae-v1`, registry id `01a0e150-6a42-728c-990a-751ba7853bee`, score 0.6804999351024424 |
| Statistical output | `host-zscore-v1`, policy `671e9936…`, baseline `c17d6e8a…`, score 0.0 |
| Fusion result / row | `id 7235196b-fadf-5f4e-a5e6-9f0729320a07`, `fusion_version v1:09e04244…94e0`, final 0.4905019412352353 |
| Final Kafka event | `adis.anomalies` p1@1538, `event_id` = row id |

event_id, feature_vector_id, host_id and trace_id agree across all tables and topics.
From the row alone an investigator recovers the source event, the vector (rebuilt from
`feature_vectors` + `security_events`, input SHA-256 matches), both registry entries
(artifact path, checksum `d9778607…`/`37444b5c…`, preprocessing `iforest-1.0` /
`autoencoder-1.0`), the statistical policy values, the fusion policy and effective
weights; recomputation matched every score, registry id and fingerprint.

## 11. Data Leakage Re-Audit

Re-checked after every change of this session; **no leakage found**.

| Concern | Evidence |
|---|---|
| Future events in FeatureVector windows | `ObservationPoint` (`received_at ≤ known_at`, event time ≤ as_of); `test_future_and_unknown_events_never_change_a_vector`, observation tests; streamed = reference on 15 random streams; the backlog fix only waits longer — it never admits events received after the observation |
| Future history in the statistical detector | `select_history` (`known_at < current.known_at`, 5-minute spacing, current window excluded); `test_host_schema_future_and_unknown_data_cannot_change_baseline`, `test_no_self_training…`; probe: history excludes future/current = True |
| Preprocessing fitted on validation/test | IF/AE scalers fit on (normal) training rows only; `test_scaler_statistics_are_training_only_and_serializable`, `test_training_is_reproducible_and_held_out_data_cannot_change_fit` |
| Test labels in thresholds | IF threshold from the fitted estimator; AE threshold from the calibration subset of normal *validation* (disjoint from checkpoint selection since P2-011); test never used; `test_labeled_metrics_are_evaluation_only` |
| Labels entering features | Labels only via the evaluation API / normal-cohort selection; never matrix columns |
| Duplicate samples across splits | Duplicate ids rejected; purged embargo ≥ 5 min; `test_splits_have_no_shared_history_and_purge_late_receipts` |
| Calendar coverage | Now enforced by default (P2-006) |
| Session leakage | Optional group purge implemented (P2-013); no labelled sessions exist to apply it |

## 12. Model Artifact Security

Storage harness (real storage-api v1.74.0 + Supabase Postgres, 8 passed):
private bucket, objects inaccessible to anonymous and authenticated clients, restrictive
storage policies for both client roles, create-only uploads, end-to-end candidate →
activation → runtime. Unit/integration coverage: path validation and injection
(`test_invalid_version_cannot_become_a_storage_path`, `test_transport_errors_and_path_injection_do_not_leak_credentials`),
bounded sizes (`MAX_OBJECT_BYTES`, AE weight/manifest bounds), whole-bundle checksums
and tamper detection (`test_wrong_version_dependency_and_checksum_are_rejected`,
`test_invalid_state_dict_fails_even_with_recomputed_checksum`), skops loading with a fixed
type allowlist, `torch.load(..., weights_only=True)`, service-role key only in backend
settings. Registry records are now compared as parsed contracts
(`packages/model_registry/records.py`), so a backward-compatible field addition cannot
orphan registered artifacts, while any differing value still fails. **PASS.**

## 13. Database / Migration Verification

On a freshly created database (Supabase image): `upgrade head` → 7 tables in `adis`;
`downgrade base` → only the emptied `alembic_version`; `upgrade head` again → identical
schema signature (86 columns, 42 constraints, 26 indexes, RLS on 7 tables, 5 triggers,
3 functions, 49 grants); `alembic check` → no drift; the database was dropped afterwards.
The integration suites also run their migration/drift test ("No new upgrade operations
detected") on both engines. No migration was added in this session. **PASS.**

## 14. Supabase Compatibility

Supabase Postgres image `17.6.1.177`: full integration suite 126 passed / 0 skipped
(including the Supabase role, RLS and grant tests that skip on plain PostgreSQL, model
registry constraints, feature and anomaly tables); database suite through the
transaction-pooler code path (`DB_TRANSACTION_POOLER=true`) 95 passed; Storage harness 8
passed. **Hosted Supabase: UNVERIFIED for Phase 2** — it was not used in this session;
the owner's hosted project was verified for Phase 1 only (2026-09-26, migration head
`5b8e2c4f1a93`) and does not have the Phase 2 migrations or bucket checks.

## 15. Observability

- New metrics: `adis_fusion_statistical_warmup_total`, `adis_fusion_quarantined_total{reason}`,
  `adis_fusion_retry_exhausted_total{dependency}`, `adis_{statistical,detector,autoencoder}_quarantined_total{reason}`;
  `history_retry` failure reason; structured logs `fusion_detector_warmup`,
  `fusion_input_quarantined`, `fusion_retry_exhausted`, `detector_input_quarantined`.
- Compose `app` profile: `fusion` service (restart `unless-stopped`, read-only, no
  capabilities, health check on 9107, no published port). Prometheus target
  `adis-fusion`; Grafana rows for the feature generator and fusion.
  `tests/unit/observability/test_monitoring_config.py` checks every dashboard query
  against the exported metric names and every worker's scrape target.
- **Runtime smoke (image rebuilt, local test services only):** `feature-generator`
  healthy and consuming; `fusion` in the default strict mode refused to start (registry
  artifacts unreachable → `StorageError`) and Docker restarted it; with an explicit
  `FUSION_MODE=degraded` it became healthy; Prometheus reported
  `adis-feature-generator` and `adis-fusion` **up** (25 and 55 series); Grafana provisioned
  dashboard version 2 with 21 panels. Containers were removed afterwards.

## 16. Performance Sanity

Synthetic data, single machine (Docker Desktop), default settings unless stated;
regression detection only, not a benchmark.

| Measurement | p50 | p95 |
|---|---|---|
| API batch request (100 events) | 23.9 ms | 31.8 ms |
| API receipt → normalized and stored | 691 ms | 1,039 ms |
| Stored → feature vector stored (includes the 5 s allowed-lateness hold) | 6.13 s | 6.80 s |
| Feature generation per event (rolling state, in process) | 0.042 ms | 0.637 ms |
| IF inference per call (in worker) | 1.5 ms | 2.0 ms |
| AE inference per call (in worker) | 0.9 ms | 1.4 ms |
| Statistical history load, host with 1,440 vectors/day (288 candidates) | 30.4 ms | 34.3 ms |
| Statistical detector per call, mature host (history + scoring) | 41.8 ms | 49.8 ms |
| Fusion engine (policy prebuilt) | 0.142 ms | 0.201 ms |
| Fused result saved → published | 11.6 ms | 14.7 ms |
| Feature vector → fused result saved, 1,200-event burst | 24.3 s | 45.9 s |
| End to end, API receipt → final result published, burst | 31.1 s | 52.6 s |

1,200 Phase 1 events (5 hosts, submitted in 0.3 s) produced 1,200 stored events,
vectors and final results in 55.3 s (21.7 events/s; all degraded by statistical warm-up,
as expected for new hosts). 200 mature-host vectors: 0 degraded. **Kafka lag after both
runs: normalizer 0, feature generator 0, fusion 0**; no dead letters. The burst latency
is queueing behind one fusion worker (≈40 ms of per-record durable round trips): this is
ADIS-P2-007, acceptable for now (no production throughput target exists); the three
default partitions allow three workers, and batching the baseline query per poll is the
recorded optimisation.

**Model sanity (not accuracy).** With a full week of training (9 days of 5-minute
synthetic vectors): IF scores vary (normal test 0.486–0.596; injected extremes
0.540–0.622), no NaN/inf; AE training loss fell 1.0145 → 0.4985 over 40 epochs, normal
test scores p50 0.278 (2/287 above 0.5), injected extremes 0.735–0.943; statistics: stable
baseline 0.0, obvious spike 1.0, zero variance finite; fusion responds monotonically
(normal-like components → 0.260, high components → 0.880; bounded-mean unit tests). The
same data with an explicitly opted-out 20-hour window put 287/287 normal rows above 0.5,
which is why the calendar gate is now the default.

## 17. Full Test Results

Environment for service suites (values read from the git-ignored `.env`, never printed):
`TEST_KAFKA_BOOTSTRAP_SERVERS=127.0.0.1:9092`, `TEST_REDIS_URL`, `ADIS_REQUIRE_SERVICES=1`,
and `TEST_DATABASE_URL` for PostgreSQL 17 (`postgresql://adis_test:…@127.0.0.1:55432/adis_test`)
or the Supabase image (`postgresql://postgres:…@127.0.0.1:55433/postgres` with
`TEST_DATABASE_IS_SUPABASE=1`).

| Suite | Command | Passed | Failed | Skipped |
|---|---|---:|---:|---:|
| Unit | `python -m pytest tests/unit -q -p no:cacheprovider` | 2512 | 0 | 2 |
| Integration, PostgreSQL 17 | `python -m pytest tests/integration -q -p no:cacheprovider --ignore=tests/integration/storage` | 123 | 0 | 3 |
| Integration, Supabase image | same, with the Supabase `TEST_DATABASE_URL` and `TEST_DATABASE_IS_SUPABASE=1` | 126 | 0 | 0 |
| Database suite, transaction-pooler path | `DB_TRANSACTION_POOLER=true python -m pytest tests/integration/database -q -p no:cacheprovider` (Supabase image) | 95 | 0 | 0 |
| Storage harness | `python scripts/storage_test.py tests/integration/storage -q -p no:cacheprovider` | 8 | 0 | 0 |
| End to end (Phase 1 + Phase 2) | `TEST_E2E=1 python -m pytest tests/e2e -v -p no:cacheprovider` | 4 | 0 | 0 |

Distinct tests: **2,650 passed, 0 failed, 2 skipped** (unit 2,512 + integration 126 +
storage 8 + e2e 4). Skips: the 2 unit skips are POSIX file-permission checks that
cannot run on this Windows host (they run on Linux CI); the 3 PostgreSQL 17 skips are
Supabase-role tests, which ran and passed on the Supabase image. No xfail.

Probes run in addition (scratch, not part of the repository): clean-database migration
round trip (§13), model sanity (§16), pipeline performance (§16), traceability and
reproduction (§10), Phase 1 correlation (§4), container smoke (§15), and three mutation
checks (P2-001, P2-002, P2-003 fixes reverted → their tests fail).

## 18. Static Checks

| Check | Command | Result |
|---|---|---|
| Lint | `python -m ruff check .` | PASS (all checks passed) |
| Format | `python -m ruff format --check .` | PASS (376 files formatted) |
| Types | `python -m mypy` (strict, pydantic plugin) | PASS (345 source files) |
| Dependencies | `python -m pip check` | PASS |
| Compose | `docker compose config --quiet`, `docker compose --profile app config --quiet` | PASS |
| Frontend | `frontend/` is empty (Phase 5) | n/a |

No configuration was weakened.

## 19. Security Review

| Item | Finding |
|---|---|
| Hardcoded secrets | None in the 72 changed/new files; `.env`, `.verification/` ignored |
| Service-role exposure to a frontend | No frontend yet; the key exists only in backend settings as `SecretStr` |
| Unsafe artifact loading / pickle / joblib | None: skops allowlist, `torch.load(weights_only=True)`, JSON manifests, checksums verified first |
| Path traversal | Artifact paths validated; tests for injection |
| SQL injection | Bound parameters throughout; the only f-string SQL interpolates constant identifiers (migrations, spool table) |
| Unsafe deserialization | Strict pydantic envelopes/contracts; DLQ messages carry field names only, never input values |
| Oversized events / features | API size and batch limits; feature bounds from the catalog; bounded explanations |
| Unsafe logs | Redaction layer; quarantine logs carry ids only |
| Unbounded retries | Fusion transient retries now bounded (P2-002); orphan waits bounded in fusion and standalone workers (P2-004). Standalone-worker and feature-generator *outage* retries remain unbounded by design (they hold input uncommitted; no loss, no poison block) |
| Unbounded queue growth | Consumer `max_records`; feature-generator pending events bounded by stream progress and quiet release; idle hosts forgotten |
| Unbounded model artifacts | Object and weight size limits |
| Docker privileges | App services non-root, read-only root file system, `cap_drop: ALL`, workers publish no ports |
| CORS | No CORS middleware (no cross-origin access) |
| Sensitive endpoints | Health/metrics listeners bind 127.0.0.1 by default; containers expose them only on the compose network |

No new pre-Phase-3 security problem found.

## 20. Remaining Technical Debt

**Blocking:** none.

**Non-blocking:**

- ADIS-P2-007 fusion throughput ≈22–25 vectors/s per worker (per-record durable round
  trips, per-event history query). Batch baseline queries per poll / scale out when a
  throughput target exists.
- Standalone-worker and feature-generator outage retries are unbounded (by design; input
  stays uncommitted).
- The normalizer does not add the request id (available in the raw record header) to its
  own log lines.
- `make app-up` starts `api`, `normalizer`, `feature-generator` only; `fusion` is started
  explicitly once models are approved (documented), because strict mode refuses to run
  without them.
- Legacy AE artifacts (pre-P2-011) report the default `calibration_fraction` in their
  parameters although they calibrated on all rows; `training.calibration_count` absent
  identifies them (documented).
- Records written to `adis.anomalies` by component workers before the topic split stay
  until retention; consumers must keep checking `event_type`.

**External / unverified (not claimed):**

- Real detection precision/recall, IF calibration and fusion weights (ADIS-P2-005) —
  need labelled data.
- Session/incident-aware splitting in practice (ADIS-P2-013) — needs incident labels.
- Hosted Supabase deployment of Phase 2 (migrations, private bucket) — not used here.
- Production throughput targets — not specified.
- CI on GitHub — the workflow is defined; no run was performed from this session.
- GPU execution of the AE — no GPU available.

## 21. Final Acceptance Checklist

**Foundation / Phase 0**
- [x] configuration valid
- [x] no exposed secrets
- [x] Supabase working (Supabase-compatible image and Storage harness; hosted Phase 2 unverified)
- [x] Redis working
- [x] Kafka working
- [x] observability working
- [x] lifecycle clean

**Phase 1**
- [x] API accepts valid security telemetry
- [x] invalid telemetry safely handled
- [x] Kafka transport works
- [x] normalization works
- [x] persistence works
- [x] duplicates safe
- [x] outages recover
- [x] traceability works
- [x] no silent data loss
- [x] Phase 1 E2E passes

**Phase 2**
- [x] FeatureVector correct
- [x] backlog behavior correct
- [x] future-data leakage absent
- [x] IF works
- [x] Model Registry works
- [x] Statistical Detector works
- [x] statistical warm-up works
- [x] AE works
- [x] Fusion works
- [x] new host works under DEFAULT config
- [x] transient DB outage retries correctly
- [x] final results persist
- [x] final results publish
- [x] replay/idempotency safe
- [x] artifacts secure
- [x] model versions traceable
- [x] fusion version traceable
- [x] Phase 2 E2E passes

**Blocking rule:** no CRITICAL correctness issue, no HIGH data-loss issue, no permanent
partition stall, no known incorrect FeatureVector generation, default configuration
processes normal input, no silent detector failure, Phase 1 and Phase 2 E2E pass, no
artifact integrity failure.

## 22. Final Phase Decision

- Foundation complete? **YES**
- Phase 1 complete? **YES**
- Phase 2 complete? **YES**
- Ready for Phase 3? **YES**

This is a software-completeness decision on local, owned infrastructure. It does not
certify detection quality, hosted deployment or production capacity (section 20).
Phase 3 has not been started.
