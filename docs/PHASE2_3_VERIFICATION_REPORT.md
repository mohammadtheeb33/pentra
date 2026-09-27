# Phase 2 Step 2.3 verification — Isolation Forest

Date: 2026-09-26. Scope: the existing ADIS repository after Steps 2.1 and 2.2.

## Result

Isolation Forest training, evaluation, artifact serialization/loading and cached online
inference are implemented using the existing canonical feature contract. Schema/order,
finite numeric input, score bounds and model compatibility are enforced. No raw telemetry
is passed to the model. No Step 2.4 registry, Autoencoder, fusion, DQN or response action
was implemented. No database migration was added.

The implementation reference and runnable commands are in [ISOLATION_FOREST.md](ISOLATION_FOREST.md).
[IMPLEMENTATION_STATUS.md](IMPLEMENTATION_STATUS.md) and [ARCHITECTURE.md](ARCHITECTURE.md)
describe the current scope and runtime path.

## Executed verification

All commands used the repository `.venv` on Windows, Python 3.12.0. Installed numeric
runtime: NumPy 2.5.3, sklearn 1.9.1, SciPy 1.18.1, skops 0.15.0. Editable workspace
installation with the dev dependency group succeeded. These are tested versions, not
a claim that other versions have been exercised; artifacts require exact runtime matches.

Disposable services used: local PostgreSQL 17 on port 55432, the existing Supabase
Postgres image `supabase/postgres:17.6.1.177` on port 55433, Kafka on port 9092 and Redis
on port 6379/database 15. No hosted Supabase database or Storage bucket was accessed.
`ADIS_REQUIRE_SERVICES=1` was used for infrastructure tests. Credentials were inherited
privately from the local test containers and were not printed or placed in source files.

| Check | Passed | Failed/errors | Skipped | Result |
|---|---:|---:|---:|---|
| Before-edit baseline: `python -m pytest tests/unit -q` | 1,980 | 0 | 2 | Baseline established |
| Final full unit suite: `python -m pytest tests/unit -q --tb=short` | 2,124 | 0 | 2 | PASS, 45.27 s |
| Detector-specific unit suite (included above) | 106 | 0 | 0 | PASS, 2.37 s |
| Full integration suite on Supabase Postgres image, Kafka and Redis | 73 | 0 | 0 | PASS, 62.49 s, before adding the CLI test |
| Feature-training database suite on Supabase image, including the added CLI test | 6 | 0 | 0 | PASS, 11.91 s; five overlap the preceding row |
| Final full integration suite on plain PostgreSQL, Kafka and Redis | 71 | 0 | 3 | PASS, 67.56 s; skips are Supabase-only role checks |
| Phase 1 end-to-end suite: `TEST_E2E=1 python -m pytest tests/e2e -q --tb=short` | 1 | 0 | 0 | PASS, 88.49 s |

The two unit skips are existing POSIX-only agent permission tests, in
`test_identity_and_backoff.py` and `test_spool_crypto.py`; they are not reported as passes.
Supabase role checks execute on the Supabase image and are not applicable to plain
PostgreSQL. Across the full and targeted Supabase-image runs, all 74 final integration
tests were exercised successfully. Test rows above overlap; do not sum them as distinct
tests. Final distinct coverage is 2,199 passing tests (2,124 unit, 74 integration,
1 end-to-end), with two platform-specific unit tests unexecuted on Windows.

An earlier attempt to run all `tests` with mandatory services but without `TEST_E2E`
returned 2,188 passed, 5 skipped and **one setup error**: the opt-in outage harness
refused to run without its explicit flag. The harness was subsequently run with
`TEST_E2E=1` and passed. No product defect was hidden by a skip. Initial lint/type
diagnostics were fixed before the final clean checks.

| Project command | Result |
|---|---|
| `python -m ruff check .` | PASS |
| `python -m ruff format --check .` | PASS — 278 files already formatted |
| `python -m mypy` | PASS — 259 source files, strict configuration |
| `python -m pip check` | PASS — no broken requirements |
| `docker compose config --quiet` | PASS |
| `python -m ml.training --help` | PASS |

GNU make is absent on this machine, so the equivalent direct project commands were
used. GitHub CI has not run: the pre-existing repository still has no first commit.
No commit, push, production deployment or production model promotion was performed.

## What the tests establish

- Real seeded Isolation Forest fitting on valid canonical synthetic vectors, explicit
  hyperparameters and threshold metadata, chronological splits and training fingerprints.
  Changing/reordering held-out rows does not change the fitted model's scores.
- At least a full five-minute separation between feature histories in different splits;
  late receipts, duplicate ids, invalid cutoffs and insufficient partitions are rejected.
- Exact feature order, cyclic calendar encoding, valid zero activity, every missing
  feature, extra fields, bad schemas, strings, booleans, empty data, NaN/infinity and
  float32 overflow. Canonical raw security events are refused by the runtime detector.
- Finite deterministic bounded scores with correct direction, endpoint clipping and
  explicit non-finite failures. Same model/vector yields exactly the same score and id.
- Real artifact round trips preserve all metadata and scores. Tests reject corrupt
  bundles, mismatched versions/dependencies/checksums/order/family/parameters, unknown
  skops types and unsafe version names. Integer and fractional feature parameters cannot
  be confused. Missing storage, unavailable storage and immutable concurrent writes are
  tested independently.
- Unsupervised statistics and optional external-label metrics. A known confusion matrix
  verifies precision/recall/F1/FPR and AUC numerically; single-class AUC/FPR are explicitly
  undefined. Synthetic anomaly separation is not evidence of real-world accuracy.
- Cached worker loading, ids/trace/host routing, duplicate result ids, score publication,
  invalid-input DLQ handling, no commit on model failure, publication retry, graceful
  stop and cancellation during outages, resource cleanup and broker-aware readiness.
  Metrics and JSON logs are checked without logging feature values.
- Real PostgreSQL/Supabase repository paging, reconstruction of `known_at`, schema
  filters, orphan/inconsistency rejection and explicit memory limits. Source rows are
  generated by the existing feature extractor and persisted with their source events.
- The training CLI is executed in a subprocess against the test database. It produces
  an immutable loadable artifact and separate validation/test JSON reports, each with
  40 held-out rows in the test fixture and no fabricated ground-truth labels.
- Integration runs the real path: stored features → repository training → artifact →
  detector service → real Kafka `adis.anomalies`. The emitted raw and normalized scores
  exactly match independent inference with the trained model.
- The existing Phase 1 end-to-end harness passes single/batch/invalid/duplicate input,
  real agent ingestion and database/Kafka outage recovery. Test containers are healthy
  after recovery.

No throughput benchmark, production-quality detection accuracy, hosted Supabase Storage
integration or live-traffic threshold validation is claimed.

## Runtime path and operational boundaries

```text
adis.features (features.vector_computed v1)
  → EventFeatureVector validation (schema 1.0 and original vector/event/host ids)
  → canonical FeatureVector
  → shared iforest-1.0 preprocessing (14 canonical → 16 encoded columns)
  → cached Isolation Forest score_samples
  → raw_score and anomaly_score = clip(-raw_score, 0, 1)
  → InferenceResult
  → adis.anomalies (detector.isolation_forest_scored v1, keyed by host)
```

Artifacts use the configured private `MODEL_LOCAL_CACHE` and an explicit
`DETECTOR_MODEL_VERSION`. The artifact is loaded once before consumption; no per-event
disk load or default/random prediction exists. Every valid vector emits a model score,
including normal observations. The threshold decision is strict `score > threshold`.
This is a per-model anomaly measure, not an attack probability or fused threat score.

The worker is launched separately with `python -m apps.detector` / `make detector`.
Health/readiness/metrics are available on its configured listener. No automatic compose
launch, Prometheus target, Grafana panels or persistent score table was added.

## Files added (30)

Paths below are relative to the repository root. They include this report.

```text
apps/detector/__main__.py
apps/detector/metrics.py
apps/detector/pipeline.py
apps/detector/runtime.py
apps/detector/service.py
apps/detector/settings.py
docs/ISOLATION_FOREST.md
docs/PHASE2_3_VERIFICATION_REPORT.md
ml/datasets/features.py
ml/evaluation/isolation_forest.py
ml/training/__main__.py
ml/training/isolation_forest.py
ml/training/split.py
packages/detection/__init__.py
packages/detection/artifacts.py
packages/detection/errors.py
packages/detection/model.py
packages/detection/normalization.py
packages/detection/preprocessing.py
packages/detection/result.py
tests/integration/database/test_feature_training.py
tests/integration/detector/conftest.py
tests/integration/detector/test_detector.py
tests/unit/detection/conftest.py
tests/unit/detection/samples.py
tests/unit/detection/test_artifacts.py
tests/unit/detection/test_inference.py
tests/unit/detection/test_preprocessing.py
tests/unit/detection/test_service.py
tests/unit/detection/test_training.py
```

## Files modified (19)

```text
.env.example
.gitignore
Makefile
README.md
apps/detector/__init__.py
docs/ARCHITECTURE.md
docs/DEVELOPMENT.md
docs/FEATURES.md
docs/IMPLEMENTATION_STATUS.md
ml/training/__init__.py
packages/config/__init__.py
packages/config/sections.py
packages/database/repositories/feature_vectors.py
packages/features/record.py
pyproject.toml
tests/integration/database/test_feature_vectors.py
tests/integration/feature_generator/test_feature_generator.py
tests/unit/config/conftest.py
tests/unit/config/test_environments.py
```

The existing feature-wrapper coercion gap was documented before it was tightened.
Valid schema 1.0 output and working public names are preserved. Two pre-existing
heterogeneous-event test lists received explicit canonical union annotations for strict
typing; one existing feature-generator test signature received Ruff-only formatting.
Other edits integrate dependencies, centralized configuration, commands and documentation.

Files deleted: **0**. Migrations added: **0**. Existing SQLAlchemy models and migrations
remain unchanged. Because every repository file was initially untracked, added/modified
classification uses a before-edit SHA-256 manifest rather than a misleading all-new git
diff. Ignored `.verification/step23` files contain local verification helpers/manifests;
they are not deliverable application code.

## Technical debt and deferred work

- There is no representative labeled security dataset. No proposal PDF accuracy values
  were reused; deployment thresholds, drift, false positives and cross-host behavior need
  empirical validation with appropriate labels and independent held-out periods.
- Step 2.2 does not store `known_at` on feature rows or coordinate retention. Offline
  training must retain source events for provenance and fails on orphaned rows.
- Missing telemetry currently resembles zero activity; agent process telemetry is absent,
  flow direction is flow-relative, UTC calendar features and fixed lateness have the
  limitations already documented by Steps 2.1/2.2.
- Training is bounded/in-memory. Large global scans may eventually need a new index;
  no speculative migration was introduced.
- Model Registry and private Supabase Storage integration belong to Step 2.4. The
  minimal `ArtifactStore` interface is ready for that adapter. Artifact signing,
  promotion, retention and a locked runtime environment remain deferred. Windows
  artifact directory privacy depends on operator-controlled ACLs.
- Score delivery is at least once. Future consumers must deduplicate deterministic
  result ids; Kafka retention is not permanent score storage. Persistent score history,
  deployment automation and monitoring dashboards remain explicit gaps.

Step 2.3 stops here; Step 2.4 has not been started.
