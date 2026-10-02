# ADIS Phase 2 Audit

> **Status update (2026-09-30).** Every finding below was addressed in the
> [pre-Phase-3 completion report](PRE_PHASE3_COMPLETION_REPORT.md): ADIS-P2-001 (critical)
> and -002, -003 (high) are fixed with real-service regression tests, and so are -004,
> -006, -008, -009, -010, -011 and -012. -013 is prepared as far as possible without
> labels; -005 (needs labelled data) and -007 (throughput) stay documented debt.
> The project was re-verified end to end on 2026-09-30, after Phase 3 and this follow-up
> ([AUDIT_FOLLOW_UP_REPORT.md](AUDIT_FOLLOW_UP_REPORT.md)): a new end-to-end test sends
> events over HTTP through ingestion, all three detectors with fusion, and the immune
> engine; a new host is fused under the default configuration and flagged
> `STATISTICAL_WARMUP`, as ADIS-P2-001 requires. ADIS-P2-007 is now measured, not just
> documented: the fusion stage is the slowest stage. On the hosted Supabase project, from
> the development machine, 40 events took 257 s (about 0.16 events per second) against
> 14 events per second on a local database, with the same number of SQL statements per
> event. That is consistent with a limit set by database round trips (about 214 ms each),
> not by computation.
>
> The verdict below (**PARTIAL, not ready for Phase 3**) is the verdict at audit time. It is
> kept as written because this report is evidence of the state before the fixes.

Date: 2026-09-27. Scope: Steps 2.1–2.7 (feature model, feature pipeline, Isolation Forest,
model registry, statistical detector, Autoencoder, fusion). Audit mode: read, run, probe;
**no production code or test was modified.** The only repository file added is this
report. Probes ran from a scratch directory against disposable local services.

Disclosure: the auditor (Claude) implemented Steps 2.1 and 2.2 in an earlier session;
Steps 2.3–2.7 were implemented later by another agent. Findings in 2.1/2.2 are reported
with the same standard, including one the auditor had identified but not fixed
(ADIS-P2-003).

Environment: Windows 11, Python 3.12.0, `.venv`; Docker services `apache/kafka:3.9.1`,
`postgres:17-alpine`, `supabase/postgres:17.6.1.177`, `redis:7.4-alpine`, and the
project's disposable Storage harness (`supabase/storage-api:v1.74.0`).

## 1. Executive Summary

**Overall Phase 2 Status: PARTIAL**

**Ready for Phase 3: NO**

Most of Phase 2 is well engineered and verified: one canonical feature contract, causal
feature windows, strict artifact handling (skops allowlist, tensor-only `state_dict`),
a single authoritative registry with database-enforced lifecycle and active-version
uniqueness, causal statistical baselines, a leakage-free Autoencoder pipeline, a correct
and fully versioned fusion formula, and a durable outbox (`anomaly_results` →
`adis.anomalies` → offset commit) that survived real PostgreSQL and Kafka outages with
exactly one row and one distinct Kafka result per vector. All repository suites pass
(2,706 test executions, 0 failures), and Phase 1 regression passes.

It is not ready because of one critical and two high defects, all reproduced at runtime:

1. **CRITICAL — the shipped default configuration cannot process new hosts.** With the
   default `FUSION_MODE=strict`, the first feature vector of any host with fewer than 20
   spaced historical samples (≈100 minutes of activity) makes the fusion worker exit with
   `DetectorUnavailableError`, the offset stays uncommitted, and every restart fails on
   the same record. Every host of a fresh deployment is such a host, and the stall
   blocks the whole partition (ADIS-P2-001).
2. **HIGH — a transient database outage can crash the strict fusion worker** instead of
   being retried; in degraded mode the same blip is persisted forever as a degraded
   result (ADIS-P2-002).
3. **HIGH — the feature generator releases events early when their partition is starved
   during a backlog**, permanently storing under-counted vectors (ADIS-P2-003).

## 2. Final Phase 2 Objective

*"How anomalous is this behavior?"* — **Answered only partially.**

- For a host with sufficient history (or with `FUSION_MODE=degraded`), the system does
  answer it: one security event yields one canonical feature vector, three bounded
  detector scores, a versioned weighted fusion score in [0, 1], persisted evidence and a
  Kafka result, with full lineage. Verified by the repository test and audit probes.
- Under the shipped defaults, it gives **no answer at all** for hosts in warm-up and halts
  the pipeline behind them (ADIS-P2-001).
- Detection quality is **UNVERIFIED**: there is no labeled data. Synthetic sanity checks
  show the Autoencoder and statistical detector separate gross anomalies well, while the
  Isolation Forest score has a narrow range whose normal baseline sits near its own
  threshold (ADIS-P2-005). The score is correctly not presented as a probability.
- Phase 2 correctly does not decide responses; no Phase 3/4 behavior is present.

## 3. Step Status

| Step | Component | Status | Evidence | Issues |
|------|-----------|--------|----------|--------|
| 2.1 | Feature Model | **PASS** | `packages/features/{catalog,vector,record,observation}.py`; pinned contract test; 399 feature tests; leakage property tests | none blocking |
| 2.2 | Feature Pipeline | **PARTIAL** | `apps/feature_generator/pipeline.py`; unit + real Kafka/PostgreSQL + Supabase tests pass; replay determinism test | ADIS-P2-003 (HIGH) |
| 2.3 | Isolation Forest | **PASS** | `packages/detection/*`, `ml/training/isolation_forest.py`, `ml/evaluation/isolation_forest.py`; direction/normalization verified | ADIS-P2-005, -006 (MEDIUM, modeling) |
| 2.4 | Model Registry | **PASS** | `packages/model_registry/*`, migration `c29a471f0d62`, platform SQL; race and DB-alone uniqueness tests; private Storage suite 8/8 | hosted deployment UNVERIFIED |
| 2.5 | Statistical Detector | **PASS** | `packages/statistical/*`, `apps/detector/statistical.py`; causal SQL + pure checks; zero variance/warm-up probes | ADIS-P2-010 (LOW); pipeline impact in ADIS-P2-001 |
| 2.6 | Autoencoder | **PASS** | `packages/autoencoder/*`, `ml/training/autoencoder.py`; normal-only fit, restored best checkpoint, restricted loading | ADIS-P2-011 (LOW) |
| 2.7 | Fusion Engine | **PARTIAL** | `packages/fusion/*`, `apps/detector/fusion*.py`, migration `d8f7a6b5c4e3`; formula/renormalization verified; outbox survived real outages | ADIS-P2-001 (CRITICAL), -002 (HIGH), -004, -007 |

## 4. Feature Engineering Findings

**Canonical model.** Feature set 1.0: 14 features (`failed_logins_1m`, `failed_logins_5m`,
`successful_logins_5m`, `unique_source_ips_5m`, `unique_destination_ports_5m`,
`connection_count_1m`, `connection_count_5m`, `bytes_sent_5m`, `bytes_received_5m`,
`process_spawn_count_5m`, `unique_processes_5m`, `event_rate`, `hour_of_day`,
`day_of_week`) with spec type, description, window and default behavior
(`packages/features/catalog.py`). `FeatureVector` holds typed, required, bounded fields;
`EventFeatureVector` is the persisted/streamed record.

| Check | Result |
|---|---|
| Unique vector identity | PASS — UUIDv5 of `(feature_schema_version, event_id)` (`record.py`), pinned by test |
| Source event identity / host identity | PASS — `event_id`, `host_id` required; history reads verify them against `security_events` |
| Window start/end | PASS — `window_end = min(timestamp, received_at)`, `window_start = window_end − 5 min`, validated |
| Feature schema version | PASS — `feature_schema_version` literal `"1.0"`; unsupported versions refused (`from_envelope`) |
| Deterministic structure/order | PASS — catalog order; `MATRIX_FEATURE_NAMES` derived from it; artifacts pin both |
| Numeric types | PASS — strict ints (no bool/float/string), finite float rate; `_strict_features` refuses coercion |
| Missing values | PASS — no imputation; empty window → spec default 0; missing attribute skipped; no host → no vector |
| Timestamp semantics | PASS — event time clamped to receipt; `known_at = received_at` |
| Serialization / persistence | PASS — JSON round trip; jsonb exact for big ints and floats (integration test) |

**Contract review.** All three detectors consume the same `EventFeatureVector`: the fusion
runtime validates once (`validate_record`) and passes the identical object to each
detector (`apps/detector/fusion.py:57-66`). IF and AE share `FeaturePreprocessor`
(the AE adds log1p/standardization on top); the statistical detector reads the same
catalog specs. No second feature representation and no detector bypass were found.
Old artifacts carry feature names, order and schema version and are refused on mismatch
(`PreprocessingMetadata.validate_compatibility`, `ScalerMetadata.validate_compatibility`).

## 5. Data Leakage Findings

| # | Leakage form | Result | Evidence |
|---|---|---|---|
| 1 | Future telemetry in feature windows | **None found** | `window_events` (event time ≤ `as_of`, receipt ≤ `known_at`); property tests on random histories; rolling-state parity tests; mutation checks |
| 2 | Test rows used in training | **None found** | `split_vectors`: chronological cutoffs, `known_at` purge, ≥5-min embargo; IF fits `splits.training` only; AE fits selected normal training only |
| 3 | Validation rows fitting preprocessing | **None found** | IF has no fitted preprocessing; AE `AEPreprocessor.fit(selected.training)` only (`ml/training/autoencoder.py`) |
| 4 | Test labels calibrating thresholds | **None found** | IF threshold from training `offset_`; AE threshold = quantile of normal-*validation* errors; test rows only evaluated |
| 5 | Labels as model features | **None found** | Labels are a separate `vector_id → 0/1` map; features are the fixed 14 catalog fields |
| 6 | Duplicate samples across splits | **None found by id** | Split refuses duplicate ids. Identical feature *values* can recur across time (e.g. idle vectors); inherent to telemetry, not leakage |
| 7 | Same attack/session across splits | **UNVERIFIED (no labels)** | Split is time-based, no host/session purge; a long attack can straddle cutoffs (ADIS-P2-013) |
| 8 | Statistics precomputed on the whole dataset | **None found** | AE scaler on training only; statistical baselines per observation, strictly earlier knowledge time |

Statistical detector: baseline uses same host and schema, `window_end ≤ current − 5 min`
and `received_at < current.known_at`, enforced in SQL
(`packages/database/repositories/statistical_history.py`) and again in pure code
(`packages/statistical/baseline.py`). The audit probe confirmed a future point and the
current point are never selected.

**Conclusion: no critical data leakage found.** Item 7 is unverifiable without labels.

## 6. Isolation Forest Findings

- **Separation of concerns:** training (`ml/training`), evaluation (`ml/evaluation`),
  preprocessing/inference/artifacts (`packages/detection`) are separate; the runtime only
  scores. PASS.
- **Training input:** canonical vectors from `adis.feature_vectors` through a read-only
  REPEATABLE READ snapshot with provenance checks (`ml/datasets/features.py`); labels
  never accepted by `train`; deterministic order; `training_sha256` fingerprint. PASS.
- **Split:** explicit chronological cutoffs with purge and embargo. No random split.
  PASS (host/session caveat: ADIS-P2-013).
- **Score:** `anomaly_score = clip(−score_samples, 0, 1)` (`packages/detection/normalization.py:28`).
  sklearn's `score_samples` is the negated isolation measure, so negation restores the
  original score in (0, 1]; higher = more anomalous. Non-finite raw scores raise. PASS.
- **Measured behavior (synthetic, audit probe):** normal test scores 0.473–0.593
  (p50 0.521, std 0.022) against threshold 0.500; brute force p50 0.566, scan 0.582,
  exfiltration p50 0.545 — ranges overlap the normal range. The model is not broken
  (scores vary, direction correct) but its dynamic range is narrow, and normal behavior
  sits near its own threshold (ADIS-P2-005). Part of this is the probe's weekday shift
  between training and test (ADIS-P2-006).
- **Artifact:** zip bundle with JSON manifest (model version, feature order, schema,
  preprocessing, normalization, parameters, threshold, split provenance, runtime
  versions) plus skops estimator; estimator checksum; only `sklearn.tree._tree.Tree`
  allowed as an untrusted type; size bounds; structural re-check (type, fitted, input
  width, tree count, parameters, finite probe). No absolute paths (registry paths are a
  strict regex; local store resolves inside its root). Corrupt/missing artifacts fail
  startup. PASS.

## 7. Model Registry Findings

- **One generic registry** for all families (`ModelRegistry` + per-family validators);
  IF and AE both use it. PASS.
- **Fields:** `model_name`, `model_type`, `version`, `artifact_path`, `artifact_bucket`,
  `artifact_checksum` (SHA-256), `feature_schema_version`, `preprocessing_version`,
  `training_dataset`, `metrics`, `hyperparameters`, `metadata`, `status`, `is_active`,
  timestamps. PASS.
- **Lifecycle:** training → candidate → active → retired (and failed; retired → active
  rollback). Training never activates (`train_registered` ends at `mark_candidate`).
  Invalid transitions are rejected in the service **and** by the database trigger
  `adis.guard_model_version`; sealed metadata and identities are immutable; the journal
  `model_version_events` is append-only (trigger). PASS.
- **Active-version safety:** protected at three levels — application (family-scoped
  `pg_advisory_xact_lock`), transaction (retire + activate in one transaction) and
  database (partial unique index `uq_model_versions_active_family` on `model_type WHERE
  is_active`, and CHECK `is_active = (status = 'active')`). The concurrent-activation test
  (4 names × 3 rounds via `asyncio.gather`) and a raw-SQL second activation (rejected by
  the index) pass on PostgreSQL 17 and the Supabase image. Two active rows cannot exist.
  PASS. Note: uniqueness is per `model_type`, so two model *names* of one type cannot be
  active simultaneously (a deliberate "family" definition).
- **Loading:** `resolve_active_artifact` re-reads the active row after download and fails
  if it changed; checksum verified with `hmac.compare_digest`; family validator
  re-validates schema, preprocessing version and metadata equality. PASS.

## 8. Statistical Detector Findings

- **Algorithm (`host-zscore-v1`):** for 12 windowed numeric features, population mean
  and stddev over up to 288 samples (one per 5-minute bucket, spaced ≥5 min, last 24 h);
  scale = max(stddev, absolute floor 1 or 1024 for bytes, 5 % of mean); |z| capped at
  saturation 10; score = (z − 3)/(10 − 3) clipped to [0, 1]; final = max feature score;
  top-3 contributors and bounded per-feature deviations as explanation.
- **Baseline scope:** same `host_id` and feature schema; no cross-host baseline. PASS.
- **No future leakage:** verified (Section 5). The current observation never contributes
  to its own baseline. PASS.
- **Insufficient history:** fewer than 20 samples → `insufficient_history=true`, score 0,
  reason `insufficient_history` — explicit abstention, not a normality claim. PASS at the
  detector level. (How fusion reacts is ADIS-P2-001.)
- **Zero variance:** positive scale floors; probe: constant history → score 0 for the
  same value, 1.0 for a deviation, all z finite. PASS.
- **Score:** bounded [0, 1], deterministic; probe: stable 0.000, spike 1.000. PASS.
- **Reproducibility:** results carry a policy fingerprint (hash) and baseline fingerprint,
  but not the policy values (ADIS-P2-010).
- **Cost:** history query p50 33 ms / p95 40 ms for a host with 1,440 vectors/day; the
  per-event SQL window function is acknowledged scaling debt (ADIS-P2-007).

## 9. Autoencoder Findings

- **Normal data:** training requires an explicit `NormalDataPolicy` — external labels
  (0 = normal) or an operator-reviewed host cohort with a reason; nothing is inferred;
  mixed data is never used blindly. PASS.
- **Preprocessing:** log1p on the 12 windowed features, then mean/stddev fitted on the
  selected normal training rows only, with a scale floor; persisted and reused unchanged
  at inference (`AEPreprocessor`). PASS.
- **Feature order:** input width derived from `MATRIX_FEATURE_NAMES`; shape mismatch
  raises (`DenseAutoencoder.forward`); metadata pins names/order. PASS.
- **Architecture:** 16 → 32 → 16 → 4 → 16 → 32 → 16, ReLU hidden, linear output, MSE in
  standardized space; derived from the schema; parameter budget validated. PASS.
- **Training loop:** `train()`/`eval()`, `zero_grad`, finite loss/gradient/parameter
  checks, seeded init and DataLoader generator, explicit device, `no_grad` validation.
  PASS. Probe: training loss 0.896 → 0.520; early stopping restored epoch 6 of 14.
- **Early stopping:** on normal-validation loss (never test); best `state_dict` saved
  atomically and restored. PASS.
- **Reconstruction error:** per-sample mean over features (`dim=1`), float64. PASS.
- **Calibration:** threshold = 0.99 quantile of normal-validation errors; score
  e/(e + threshold) (0.5 at threshold); stored in artifact metadata; no test labels.
  PASS, with a small bias: model selection and calibration share the same validation
  set (ADIS-P2-011).
- **Registry integration:** same registry, `model_type=autoencoder`, candidate only,
  metadata/hyperparameters/preprocessing version checked by `AutoencoderValidator`. PASS.
- **Artifact safety:** zip with manifest + `weights.pt`; `torch.load(weights_only=True)`;
  exact key set, float32, shape and finiteness checks; size bounds; checksums. No generic
  pickle. PASS.
- **Sanity (synthetic):** normal test p50 0.475 (2/395 above 0.5); brute force 0.847,
  scan 0.866, exfiltration 0.800.

## 10. Fusion Engine Findings

- **Configuration:** defaults 0.4 IF / 0.4 AE / 0.2 statistical; `FUSION_MODE=strict`
  default (`packages/config/sections.py:667`, `.env.example:264`); high-score reason
  threshold 0.7; policy revision `v1`.
- **Weight validation:** each weight finite, 0..1, non-boolean; sum = 1 within absolute
  1e-9 (settings and `FusionPolicy`). Probe: (0.5,0.5,0.5), (−0.1,…), (0.4,0.4,0.2000001)
  and NaN all rejected at startup. PASS.
- **Formula (probe, actual code):** (0.8,0.6,0.4) → 0.64; (0,0,0) → 0; (1,1,1) → 1;
  (1,0,0) → 0.4; (0,1,0) → 0.4; (0,0,1) → 0.2; monotonic in each input. PASS.
- **Invalid scores:** −0.1, 1.0000001, NaN, ±inf, missing slot → `InvalidDetectorResultError`;
  never clipped or zero-filled; a tampered saved final score is rejected on reload. PASS.
- **Degraded mode (opt-in):** missing detectors get `score=null`, explicit reason,
  `degraded=true`, `missing_detectors`, renormalized `effective_weights` and
  `DEGRADED_MODEL_SET`. Probe: AE missing → IF 2/3, stat 1/3, final 0.6667 for
  (0.8, –, 0.4). Mathematically correct. PASS.
- **Strict mode:** any missing detector — including statistical warm-up — raises
  `DetectorUnavailableError`, which stops the worker (ADIS-P2-001, ADIS-P2-002).
- **Versioning:** `fusion_version = revision + SHA-256(policy)`; any weight/mode/threshold
  change produces a new version (probe). Persisted per result. PASS.
- **Model traceability:** IF/AE: name, version, registry version UUID; statistical:
  algorithm version, policy fingerprint, baseline fingerprint; plus per-component result
  id and full result snapshot. PASS.
- **Reason codes:** bounded `Literal` set (5), deterministic, zero-weight signals excluded.
  PASS.
- **Confidence:** deliberately omitted; column constrained `confidence IS NULL`; scores
  are not described as attack probabilities. PASS.

## 11. Database Findings

`adis.feature_vectors` (`8d71974ea3aa`): PK = deterministic id; `UNIQUE (event_id,
feature_schema_version)`; CHECKs on window order and object `features`; index
`(host_id, window_end)`; BRIN `created_at`; RLS. No FK to `security_events` by design
(publish-before-commit); provenance is verified on read.

`adis.model_versions` / `model_version_events` (`c29a471f0d62`): see Section 7.

`adis.anomaly_results` (`d8f7a6b5c4e3`): fields `id`,
`feature_vector_id`, `event_id`, `host_id`, `feature_schema_version`, `fusion_version`,
`if_score`, `ae_score`, `stat_score`, `final_score`, `confidence` (always NULL),
`degraded`, `missing_detectors`, `reason_codes`, `effective_weights`, `model_versions`,
`payload` (complete evidence), `trace_id`, `producer`, `created_at`, `published_at`.

- FKs `feature_vector_id → feature_vectors.id` and `event_id → security_events.event_id`,
  both `ON DELETE RESTRICT`.
- `UNIQUE (feature_vector_id, fusion_version)` plus deterministic PK (UUIDv5 of both);
  insert uses `ON CONFLICT DO NOTHING` without a target, so either key arbitrates races.
- Score CHECKs `BETWEEN 0 AND 1` (NaN fails them in PostgreSQL); JSON-type CHECKs;
  delivery-order CHECK; trigger makes evidence immutable and `published_at` write-once.
- Indexes: host/time, BRIN on `created_at`, partial pending index.

**Duplicate processing:** the same vector processed twice (replay, concurrency) cannot
create conflicting rows — first committed writer wins (`test_concurrent_first_writer_wins…`
passes; outage probe: 100 rows for 100 vectors). Identity is `feature_vector_id +
fusion_version`, enforced at database level. PASS.

## 12. Kafka / Streaming Findings

Actual topics: `adis.security.events` → feature generator → `adis.features` (+
`adis.feature_vectors`) → fusion worker → `adis.anomaly_results` + `adis.anomalies`
(`detector.anomaly_fused`). Standalone IF/statistical/AE workers also publish component
events to `adis.anomalies` (ADIS-P2-012).

**Fusion order** (`apps/detector/fusion_pipeline.py`): (0) republish pending rows;
(1) `find` existing result (verifies source event and vector committed); (2) infer;
(3) `save` (commit); (4) publish saved envelope; (5) `mark_published` (commit);
(6) handler returns → offsets committed for the batch.

| Case | Actual behavior |
|---|---|
| 1. DB write succeeds, crash before offset commit | Redelivery → `find` returns the saved row; if unpublished it is published, else counted as duplicate. No recomputation, no second row. |
| 2. DB write succeeds, publish fails | Transient errors retried with backoff; on shutdown/crash the row stays pending and is republished by the next handler call (including idle polls). Offset not committed. |
| 3. Publish succeeds, `mark_published` fails | Retried; if the process dies, the row is republished later → duplicate Kafka message with the **same event id** (dedupable). Database remains authoritative. |

Semantics: **at-least-once publication with idempotent identities** (effectively-once
for consumers deduplicating by `event_id`); exactly-once rows. No silent loss path was
found. Real outage probe (PostgreSQL stopped 10 s, then Kafka stopped 10 s mid-stream,
100 vectors): 100 rows, 100 distinct fused results in 100 messages, 0 lost — in the run
where the outage did not hit the statistical history read (see ADIS-P2-002 for the run
where it did).

Feature pipeline: event-time windows with a receipt cutoff; watermark by stream receipt
time plus a wall-clock quiet-partition flush; offsets committed only up to the first
pending event; duplicates absorbed; history reloaded from PostgreSQL. Redis is not used,
so Redis loss cannot corrupt features. Defect: ADIS-P2-003.

## 13. Model Artifact / Storage Findings

- Private bucket `adis-models` (platform migration creates `public=false`, fails closed
  otherwise); restrictive policies deny `anon`/`authenticated` on objects and bucket.
  Verified by the Storage suite (anonymous, anon and authenticated all denied). PASS.
- Deterministic path `<type>/<name>/<version>/artifact.bin`, regex-validated; no URLs or
  traversal. PASS.
- Create-only upload (`x-upsert: false`); duplicate path → `ArtifactExistsError`; retry
  accepted only with identical bytes. Verified. PASS.
- Every read re-checks bucket privacy; bounded response sizes; no redirects; HTTPS
  required except loopback. PASS.
- Service-role key only in backend settings (`SecretStr`); no frontend exists. PASS.
- Hosted Supabase bucket/migrations: **UNVERIFIED** (no hosted key used).

## 14. Security Findings

| Topic | Assessment |
|---|---|
| Unsafe deserialization | None: skops with a fixed one-type allowlist; `torch.load(weights_only=True)` plus key/shape/dtype/finiteness checks; no pickle/joblib |
| Artifact tampering | Registry SHA-256 (independent of bundle), inner component checksums, compatibility re-validation at load |
| Public artifacts / service-role leakage | None found (Section 13) |
| Path traversal / arbitrary file loading | None: regex paths; local store confined to its root, symlinks refused |
| Untrusted model selection | Only the registry's active row (optionally pinned) is loaded; activation is an explicit backend operation |
| Unbounded memory / tensors | Artifact, manifest, expanded and response sizes bounded; inference batched; history ≤ 2 × 288 rows; pending recovery ≤ 100 rows |
| Giant feature vectors | Fixed 14-field schema; strict ints; float32 range checked |
| NaN/inf propagation | Rejected at every stage (features, raw scores, errors, fusion, DB CHECKs) |
| SQL injection | SQLAlchemy expressions and bound parameters only |
| Log leakage | Raw vectors not logged; errors value-free; IDs in logs, never metric labels |
| Availability (trust boundary: Kafka producers) | A vector whose source rows are absent stalls fusion indefinitely; integrity errors crash-loop (ADIS-P2-004) |

## 15. Observability Findings

- Metrics (per-worker registries, bounded labels only): `adis_anomalies_total{outcome}`,
  `adis_detection_latency_seconds`, `adis_model_inference_seconds{detector}`,
  `adis_fusion_degraded_total`, `adis_fusion_detector_failures_total{detector,reason}`,
  retry counters, per-detector inference/score/history histograms, feature-generator
  metrics. No event/host IDs as labels. PASS.
- Structured logs carry `feature_vector_id`, `host_id`, `event_id`, `trace_id`,
  `fusion_version`, model versions, `final_anomaly_score`, `degraded`, inference latency
  (component logs). PASS.
- Gaps: no compose services or Prometheus scrape targets for detector/fusion workers;
  no Grafana panels (ADIS-P2-008).

## 16. End-to-End Verification

**A. Repository test (`tests/integration/detector/test_fusion.py`) — PASS**, real Kafka
and PostgreSQL, real feature generator and fusion worker, registry-activated IF/AE,
SQL-backed statistics, host with pre-seeded history (`training-host`). Verified:

| Item | Verified |
|---|---|
| Security event → feature vector | event stored, published on `adis.security.events`, vector produced on `adis.features` |
| IF / AE / Stat scores | equal to independently recomputed component scores |
| Final score | = 0.4·IF + 0.4·AE + 0.2·Stat |
| Model versions | IF/AE registry version UUIDs = activated entries; statistical algorithm version |
| Fusion version / weights | = policy version; effective weights = configured weights |
| Lineage | `event_id`, `feature_vector_id`, `host_id`, Kafka key, `trace_id` (`c…c`) preserved end to end |
| Persistence | row payload = Kafka payload; FKs to vector and event; `published_at` set |
| Duplicate | republished vector → `duplicate` outcome, still 1 row |

**B. Audit probe — new host, shipped default (`FUSION_MODE=strict`) — FAIL.** Same real
services; host with no history. The feature vector was stored and published; the fusion
worker then exited with `DetectorUnavailableError('fusion has insufficient available
detector weight')`; 0 `anomaly_results` rows; the fusion group's committed offsets
unchanged; a restarted worker on the same group exited again with the same error.

**C. Audit probe — same new host, `FUSION_MODE=degraded` — PASS.** Result: IF 0.697,
AE 0.844, stat `null` (`insufficient_history`), final 0.7705, `degraded=true`,
`missing_detectors=["statistical"]`, effective weights IF 0.5 / AE 0.5 / stat 0,
reasons `HIGH_AE_RECONSTRUCTION_ERROR`, `DEGRADED_MODEL_SET`. (High scores reflect models
trained on another synthetic host.)

**D. Audit probe — real outages.** See Section 12 and ADIS-P2-002.

Behaviors (Section O list): 1 normal behavior — PASS (synthetic; Sections 6, 8, 9);
2 sudden abnormal — PASS for AE/statistical, weak for IF; 3 new host — **FAIL (default)**,
PASS (degraded); 4 duplicate vector — PASS; 5 missing AE — PASS (degraded, unit tests);
6 invalid detector score — PASS (rejected); 7 database temporary failure — **FAIL
(strict, timing-dependent)** / PASS (store operations); 8 Kafka temporary failure — PASS;
9 restart — PASS (replays saved envelope, no re-inference); 10 artifact missing — PASS
(strict fails startup, degraded starts without it); 11 incompatible schema — PASS
(refused before activation and at load).

## 17. Evaluation Results

No labeled evaluation data exists in the repository or test infrastructure, and none was
invented. **Precision, recall, F1, FPR and ROC-AUC: UNVERIFIED.**

Metric implementation review: positive class = 1 = anomaly; IF predicts
`score > threshold`, AE predicts `raw_error > threshold` (equivalent to score > 0.5);
sklearn `precision_score`/`recall_score`/`f1_score` with default `pos_label=1`;
FPR = FP / negatives (null without negatives); ROC-AUC on scores (IF) or raw errors (AE),
null unless both classes exist. Orientation correct. No comparison with proposal-paper
numbers is made or implied.

## 18. Performance Sanity Results

Windows laptop, CPU, single process; synthetic data. p50 / p95.

| Stage | Result |
|---|---|
| Feature generation, rolling state per event (1,000 events) | 0.039 ms / 0.524 ms |
| IF inference, single vector (1,000) | 7.5 ms / 8.7 ms (per-call sklearn overhead) |
| AE inference, single vector (1,000) | 0.62 ms / 0.96 ms |
| Statistical scoring, pure, 400-point history (1,000) | 1.6 ms / 2.1 ms |
| Statistical history load, real PostgreSQL, host with 1,440 vectors/day (100) | 33 ms / 40 ms |
| Fusion engine arithmetic/validation (1,000) | 0.135 ms / 0.21 ms |
| Fusion worker, real Kafka + PostgreSQL, 200 vectors | mean 82 ms per vector (196 ≤ 100 ms, 200 ≤ 250 ms); ≈11.7 vectors/s including startup |
| Mean component inference inside the worker | IF 7.5 ms, AE 1.1 ms, statistical 45.3 ms |

Model loading: exactly **2** artifact reads for the whole worker run (one per model, at
startup); no per-event reloads. Throughput is bounded by sequential processing and the
per-event history query (ADIS-P2-007).

## 19. Test Results

All commands run from the repository root with `.venv`. Service URLs came from the local
disposable containers; `ADIS_REQUIRE_SERVICES=1` (missing services fail, not skip).

| Command | Passed | Failed | Skipped |
|---|---:|---:|---:|
| `python -m ruff check .` | PASS | — | — |
| `python -m ruff format --check .` (365 files) | PASS | — | — |
| `python -m mypy` (strict, 336 files) | PASS | — | — |
| `python -m pip check` / `docker compose config --quiet` | PASS | — | — |
| `python -m pytest tests/unit` | 2,472 | 0 | 2 |
| `python -m pytest tests/integration --ignore=tests/integration/storage` (PostgreSQL 17, Kafka, Redis) | 118 | 0 | 3 |
| `python -m pytest tests/integration/{database,detector,feature_generator,normalizer}` (Supabase Postgres, `TEST_DATABASE_IS_SUPABASE=1`) | 107 | 0 | 0 |
| `python scripts/storage_test.py tests/integration/storage` (real private Storage) | 8 | 0 | 0 |
| `TEST_E2E=1 python -m pytest tests/e2e` (Phase 1, real outages) | 1 | 0 | 0 |
| **Total repository test executions** | **2,706** | **0** | **5** |

Skips investigated: 2 unit tests are POSIX-only permission checks (not applicable on
Windows); 3 are Supabase-role tests on plain PostgreSQL — they ran and passed on the
Supabase image. No critical integration test was left unverified.

Audit probes (scratch, not added to the repository): fusion math, strict/degraded new
host, model sanity + latency, database-backed latency, real outage run (twice), backlog
early-release reproduction, deterministic outage-path reproduction.

## 20. Regression Results

Phase 1 end-to-end verification (`tests/e2e`, API → Kafka → normalizer → PostgreSQL with
single, batch, invalid, duplicate, agent, database outage and Kafka outage scenarios):
**PASS**. Normalizer, Kafka, database and API suites pass on PostgreSQL 17 and the
Supabase image. Phase 2 did not break Phase 0/1.

## 21. Reproducibility Assessment

Given an `anomaly_results.id`, an investigator can recover: the `FeatureVector`
(`feature_vector_id` FK, plus `input_sha256` over its full content), feature schema
version, IF and AE exact versions and registry version UUIDs (→ `model_versions` with
artifact checksum, preprocessing version, hyperparameters, dataset split plan, metrics),
the full fusion policy (weights, mode, threshold, revision) and `fusion_version`,
effective weights, per-component result snapshots and reasons, `trace_id`.

Incomplete: the **statistical configuration** is recorded only as a SHA-256 fingerprint;
thresholds and scale floors must be supplied externally and matched by hash
(ADIS-P2-010). Replaying statistics later also requires the same retained history
(documented). **Reproducibility: mostly complete (PARTIAL for statistics).**

Model reproducibility: dataset identity (split plan, `training_sha256`, normal-validation
hash, labels hash when used), hyperparameters, seeds, feature schema, preprocessing
version, runtime versions, training timestamps, metrics and artifact checksum are all
recorded; `(model_type, model_name, version)` is unique. PASS. The IF `training_dataset`
registry column holds only source and split plan; the fingerprint lives in the artifact
metadata (also stored in the registry row).

## 22. Missing Requirements

- A fusion availability policy that processes warm-up hosts under the default
  configuration (ADIS-P2-001).
- Retrying (not crashing on) transient baseline-database failures in strict fusion
  (ADIS-P2-002).
- Lag-aware quiet-partition release in the feature generator (ADIS-P2-003).
- A bounded failure path (quarantine/DLQ) for valid-schema but unscorable vectors
  (ADIS-P2-004).
- Labeled evaluation data and measured detection quality (UNVERIFIED).
- Runtime wiring for detector/fusion workers (compose, Prometheus) and hosted Supabase
  deployment of Phase 2 migrations and bucket (UNVERIFIED).

## 23. Technical Debt

- Sequential per-record, per-detector fusion processing; per-event SQL window query.
- Mixed component and final event types on one topic.
- IF score calibration relative to AE/statistical scales; calendar-feature coverage.
- Retention jobs for `feature_vectors` and `anomaly_results` absent; `RESTRICT` FKs will
  shape their design (documented in FUSION.md).
- No Grafana panels or alert rules for Phase 2 metrics.

## 24. Findings by Severity

### CRITICAL

**ADIS-P2-001**
Severity: CRITICAL
Component: Fusion worker availability policy (Step 2.7)

Problem: Under the shipped default `FUSION_MODE=strict`, a statistical
`insufficient_history` result is treated as a missing detector
(`packages/fusion/contracts.py:104`), `fuse` raises `DetectorUnavailableError`
(`packages/fusion/engine.py:39`), and nothing catches it: the worker exits with the
offset uncommitted. The redelivered record fails the same way after every restart.
Every host has insufficient history for its first ≈100 minutes (20 samples spaced
5 minutes), so a fresh deployment produces no results, and the stall blocks every other
host on the same partition. FUSION.md documents "refuses a final result and stops the
worker" (`docs/FUSION.md:68`) without acknowledging the permanent stall.

Impact: The authoritative Phase 2 pipeline cannot answer "how anomalous is this
behavior?" for new hosts under default settings, and halts all later vectors of the
partition.

Evidence: `packages/config/sections.py:667`, `.env.example:264`; audit probe B (Section 16):
worker exit, 0 rows, offsets unchanged, restart fails again; probe C (degraded) succeeds.
No repository test covers a new host in strict mode (`test_fusion.py` uses pre-seeded
history).

Recommendation: Decide the warm-up policy explicitly (owner decision). Options: treat
statistical warm-up as a recorded abstention even in strict mode (renormalize, mark
`degraded` or a distinct `warmup` flag), or make degraded the default. Strict mode must
never block a partition on normal input. Add a real-service test for a new host under
the default configuration.

### HIGH

**ADIS-P2-002**
Severity: HIGH
Component: Fusion runtime error handling (Step 2.7)

Problem: `detect_async` runs outside the pipeline's retry wrapper
(`apps/detector/fusion_pipeline.py:86`). If PostgreSQL is unavailable during the
statistical history read, `BaselineUnavailableError` becomes `history_unavailable`
(`apps/detector/fusion.py:75-76`), strict fusion raises `DetectorUnavailableError`, and
the worker exits instead of retrying. In degraded mode the same transient blip is
persisted permanently as a degraded result (first write wins), although the history
exists.

Impact: A short database outage can crash the fusion worker (no supervisor restarts it
in the current compose file) or permanently degrade evidence for the affected vectors.

Evidence: Real outage probe, first run: worker stopped during a 10 s PostgreSQL outage;
second run: survived (outage hit only store operations). Deterministic reproduction with
an unreachable database: strict → `DetectorUnavailableError`; degraded → result with
`missing=('statistical',)`. The standalone statistical worker, by contrast, retries this
error (`apps/detector/pipeline.py:106`).

Recommendation: Classify baseline unavailability as a transient outage in the fusion
pipeline and retry it (as the standalone worker does) before any result is saved;
reserve degradation for genuine detector failures.

**ADIS-P2-003**
Severity: HIGH
Component: Feature generator watermark (Step 2.2)

Problem: A partition's pending events are released when no record from that partition
arrived for `allowed_lateness` seconds of wall time (`apps/feature_generator/pipeline.py:387`),
even if the partition still has a backlog that other partitions crowd out of each poll.
Events reordered within the lateness then arrive after the vectors that needed them
were scored.

Impact: During backlogs (for example after outages) stored vectors permanently
under-count activity; replays then produce conflicts rather than corrections. Feature
generation is not deterministic under backlog.

Evidence: Reproduction with the repository's unit harness: 'second' scored while p0 was
starved; late event counted; stored `failed_logins_1m` = 1, reference = 2. Previously
identified by the auditor (last session) and left unfixed.

Recommendation: Release by the quiet rule only when the consumer has caught up on the
partition (lag 0), or drive release purely by stream progress; add a backlog test.

### MEDIUM

**ADIS-P2-004**
Severity: MEDIUM
Component: Fusion and standalone statistical input handling
Problem: A feature message whose source event or vector is absent (retention, forged or
foreign message) is retried forever (`FeatureNotCommittedError` is transient,
`apps/detector/fusion_pipeline.py:148`; `packages/fusion/storage.py:118,124`); provenance
or integrity errors stop the worker with the offset uncommitted and crash-loop. There is
no quarantine/DLQ for valid-schema but unscorable vectors.
Impact: One bad record halts a partition indefinitely.
Evidence: Code paths above; `packages/statistical/history.py:53`.
Recommendation: Bound the wait for uncommitted sources, then quarantine with a reason;
dead-letter integrity failures with value-free headers.

**ADIS-P2-005**
Severity: MEDIUM
Component: Isolation Forest score scale (Steps 2.3/2.7)
Problem: The IF score is an uncalibrated isolation measure with a narrow range; on
synthetic data normal test scores were 0.473–0.593 (median above the model's own 0.5
threshold) and gross single-feature anomalies overlapped the normal range. Fusion
linearly combines it with differently scaled AE (normal ≈0.47) and statistical (normal 0)
scores; a typical normal fused score is ≈0.26.
Impact: The `is_anomaly` flag of standalone IF events is noisy; IF contributes a near
constant to fusion; fused scores are not comparable across detectors' scales.
Evidence: Audit sanity probe (Section 6); `packages/detection/normalization.py:28`.
Recommendation: Evaluate on labeled data; consider per-detector calibration (e.g.
validation-quantile mapping) before weighting; revisit IF preprocessing (log scaling).

**ADIS-P2-006**
Severity: MEDIUM
Component: Calendar features in model inputs (Steps 2.3/2.6)
Problem: `day_of_week`/`hour_of_day` (sin/cos) are model inputs, but split plans do not
require training data covering every weekday and hour. The probe's test day was a
weekday unseen in training; the AE validation loss was ~5× training loss and IF normals
rose above threshold.
Impact: Systematic false positives on unseen calendar values after short training
windows.
Evidence: Audit sanity probe; `ml/training/split.py`.
Recommendation: Require ≥ 7 days of training coverage (or validate calendar coverage)
before a model can become a candidate.

**ADIS-P2-007**
Severity: MEDIUM
Component: Fusion throughput (Step 2.7)
Problem: Records are processed sequentially and the three detectors are awaited
sequentially (`apps/detector/fusion_pipeline.py:60`, `apps/detector/fusion.py:60`); the
per-event SQL baseline query dominates (≈33–45 ms).
Impact: ≈12 vectors/s per worker with a moderate host history; busy fleets need many
partitions/replicas.
Evidence: Section 18.
Recommendation: Run detectors concurrently, batch baseline queries per poll, cache
per-host baselines keyed by the causal cutoff.

**ADIS-P2-008**
Severity: MEDIUM
Component: Runtime wiring and deployment
Problem: `docker-compose.yml` has no detector/fusion services (only Makefile targets);
Prometheus has no detector/fusion scrape targets; hosted Supabase deployment of Phase 2
migrations and the private bucket is unverified.
Impact: Workers have no supervision/restart policy in the reference runtime, which
matters given ADIS-P2-001/-002; Phase 2 metrics are not collected.
Evidence: `docker-compose.yml`, `infrastructure/prometheus/prometheus.yml`.
Recommendation: Add supervised services and scrape targets; run a hosted deployment check.

**ADIS-P2-009**
Severity: MEDIUM
Component: Documentation accuracy
Problem: `docs/IMPLEMENTATION_STATUS.md:18` marks Phase 2 ✅ and
`docs/PHASE2_7_VERIFICATION_REPORT.md:7` states "Phase 2 implementation: PASS", while
the default configuration stalls on new hosts (ADIS-P2-001) and the backlog defect
(ADIS-P2-003) is unmentioned.
Impact: Overstates readiness for Phase 3.
Recommendation: Update status after fixes; record the audit outcome.

### LOW

**ADIS-P2-010**
Severity: LOW
Component: Statistical result reproducibility
Problem: Results store `policy_fingerprint` (hash) but not threshold/saturation/scale
values (`packages/statistical/baseline.py:141`).
Impact: A result cannot be explained without externally retained configuration.
Recommendation: Persist the policy values (small, fixed) alongside the fingerprint.

**ADIS-P2-011**
Severity: LOW
Component: Autoencoder calibration
Problem: Early stopping (`ml/training/autoencoder.py:123`) and the calibration quantile
(`:189`) use the same normal-validation set.
Impact: Slightly optimistic (low) threshold → more scores above 0.5 on new normal data.
Recommendation: Split normal validation into selection and calibration subsets.

**ADIS-P2-012**
Severity: LOW
Component: `adis.anomalies` topic contract
Problem: Standalone component events (`detector.*_scored`) and final results
(`detector.anomaly_fused`) share one topic.
Impact: Phase 3 consumers must filter by `event_type`; a mistake would treat component
scores as final decisions.
Recommendation: Document the contract prominently or use a dedicated final-result topic.

**ADIS-P2-013**
Severity: LOW
Component: Split design with labeled data
Problem: Time-based split without host or session purging; a long attack session can
straddle cutoffs beyond the 5-minute embargo.
Impact: Optimistic labeled metrics once labels exist (currently UNVERIFIED).
Recommendation: Add session/incident-aware purging when labels are introduced.

Counts: **CRITICAL 1, HIGH 2, MEDIUM 6, LOW 4.**

## 25. Acceptance Criteria

| Criterion | Result |
|---|---|
| canonical FeatureVector exists and is used by all detectors | PASS |
| feature generation does not leak future data | PASS |
| feature schema/version compatibility exists | PASS |
| Isolation Forest training and inference work | PASS |
| IF score direction and normalization are correct | PASS |
| Model Registry is authoritative | PASS |
| model versions are traceable | PASS |
| active model selection is safe | PASS |
| Autoencoder training and inference work | PASS |
| Autoencoder preprocessing does not leak validation/test data | PASS |
| Autoencoder scaler/preprocessing is identical at inference | PASS |
| Statistical Detector does not use future data | PASS |
| Statistical Detector safely handles insufficient history | PASS (detector level; see ADIS-P2-001 for fusion) |
| every detector returns valid bounded scores | PASS |
| Fusion Engine formula is correct | PASS |
| Fusion weights are validated | PASS |
| degraded detector behavior is explicit | PASS |
| model versions are persisted with final anomaly result | PASS |
| fusion version/config is persisted | PASS |
| anomaly results are persisted successfully | **FAIL** (default config, hosts in warm-up — ADIS-P2-001) |
| anomaly results are published through Kafka | PASS |
| duplicate processing is safe | PASS |
| no silent data loss exists in Kafka processing order | PASS |
| traceability SecurityEvent → FeatureVector → AnomalyResult works | PASS |
| ML artifacts are not publicly exposed | PASS (local Supabase Storage; hosted UNVERIFIED) |
| no critical data leakage exists | PASS |
| end-to-end Phase 2 integration test passes | **FAIL** (repository test PASS for a pre-seeded host; new host under default config FAIL) |
| Phase 1 regression tests still pass | PASS |

## 26. Phase Completion Decision

- Is Step 2.1 complete? **YES**
- Is Step 2.2 complete? **NO** (ADIS-P2-003)
- Is Step 2.3 complete? **YES**
- Is Step 2.4 complete? **YES**
- Is Step 2.5 complete? **YES**
- Is Step 2.6 complete? **YES**
- Is Step 2.7 complete? **NO** (ADIS-P2-001, ADIS-P2-002)
- Is Phase 2 complete? **NO**
- Can ADIS move to Phase 3? **NO**

Blockers:

1. ADIS-P2-001 — default strict fusion stalls permanently on hosts in statistical
   warm-up (needs an owner decision on the warm-up policy).
2. ADIS-P2-002 — transient baseline database failures crash strict fusion (and
   permanently degrade results in degraded mode).
3. ADIS-P2-003 — feature generator under-counts during backlogs (starved partitions
   released early).

Recommended before Phase 3 but not blocking: ADIS-P2-004 (poison vectors),
ADIS-P2-008 (supervised runtime wiring), ADIS-P2-009 (status documentation).

No fixes were applied during this audit. Awaiting approval before implementation.
