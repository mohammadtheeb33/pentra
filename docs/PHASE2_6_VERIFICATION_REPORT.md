# Phase 2 Step 2.6 verification — Autoencoder Anomaly Detector

Date: 2026-09-27. Repository: existing ADIS after completed Steps 2.3–2.5.

## Result

Step 2.6 is implemented and locally verified. A PyTorch Autoencoder consumes the
existing canonical feature contract and returns raw reconstruction error plus an
independent `autoencoder_anomaly_score` in 0..1. Isolation Forest, the Statistical
Detector and the existing Model Registry remain operational. Step 2.7/Fusion, combined
threat scoring and response actions are not implemented.

**FeatureVector → Preprocessing → Autoencoder → Reconstruction Error → AE Anomaly Score 0..1**

The 14 canonical features use the existing ordered numeric/cyclic encoding to produce
16 inputs. The AE applies `log1p` to the 12 nonnegative windowed numeric values, then
uses persisted population means/stddevs fitted only on selected normal training rows.
A configurable scale floor handles constant columns. Default architecture is
**16 → 32 → 16 → 4 → 16 → 32 → 16**, with ReLU hidden activations and linear output.
Input width derives from the canonical encoding; hidden and latent widths are configurable.

Offline training requires either complete external binary labels or an explicit,
documented reviewed-normal host cohort. Existing chronological splits, knowledge-time
cutoffs and five-minute window embargo prevent future/overlap leakage. DataLoaders,
locally seeded initialization/shuffling, Adam, sample-weighted MSE, validation loss,
configurable early stopping and atomic best-checkpoint persistence are implemented.
The actual lowest-validation-loss weights are restored before calibration/evaluation.
The held-out test partition affects neither scaler, weights, stopping nor calibration.

Calibration takes the default 99th percentile of normal-validation reconstruction
errors, with a float32-epsilon floor for degenerate distributions. For raw MSE `e`
and threshold `t`, the score is `e / (e + t)`, evaluated in an overflow-safe form.
The learned threshold maps to score 0.5; anomaly classification uses `e > t`. This is
an anomaly measure, not a probability or universal attack threshold.

The same registry lifecycle manages model type `autoencoder`: training produces a
candidate, and activation remains an explicit separate operation. Private Supabase
Storage holds a versioned JSON manifest and CPU `state_dict`. Existing registry
SHA-256 validation plus an internal weights checksum protect integrity. Restricted
`weights_only=True` loading, size bounds, strict architecture/scaler/calibration checks
and tensor shape/dtype/finiteness checks precede inference. No model or optimizer
runtime object is serialized. Trusted private artifacts remain the security boundary.

`python -m apps.detector --autoencoder` loads the selected active model once, caches
weights/scaler/calibration and publishes independent `detector.autoencoder_scored`
events on `adis.anomalies`. Its separate consumer group and health port 9106 allow all
three detectors to consume the same feature vectors. Structured logs and metrics
include model identity, vector identity, latency, raw error and score without raw
feature payloads. Training is not imported into the online worker.

No database migrations or tables were added. The existing migration head remains
`c29a471f0d62`. See [the Autoencoder guide](AUTOENCODER.md) for operation and contracts.

## Executed checks

Windows checks used Python 3.12.0 and PyTorch 2.14.0+cpu in the existing `.venv`.
Service suites required their infrastructure with `ADIS_REQUIRE_SERVICES=1`.
Synthetic fixtures test implementation behavior; these results do not measure
production detection quality.

| Check | Passed | Failed | Skipped / deselected | Result |
|---|---:|---:|---|---|
| Before-edit full unit baseline | 2,257 | 0 | 2 POSIX-only checks | PASS, 44.94 s |
| Full `python -m pytest tests/unit -q --tb=short` | 2,353 | 0 | 2 POSIX-only checks | PASS, 58.62 s |
| Full PostgreSQL/Kafka/Redis integration, `-m "not storage"` | 111 | 0 | 3 Supabase-only role checks; 8 Storage tests deselected | PASS, 99.77 s |
| Database suite on Supabase PostgreSQL, `DB_TRANSACTION_POOLER=true` | 89 | 0 | 0 | PASS, 67.31 s |
| `python scripts/storage_test.py tests/integration/storage -q --tb=short` | 8 | 0 | 0 | PASS, 48.57 s |
| Phase 1 end-to-end outage/recovery suite, `TEST_E2E=1` | 1 | 0 | 0 | PASS, 83.68 s |
| Final focused `python -m pytest tests/unit/autoencoder -q --tb=short` | 63 | 0 | 0 | PASS, 3.91 s |
| Final private Storage AE CLI/activation/runtime test | 1 | 0 | 0 | PASS, 28.60 s |

Rows overlap. There are **122 distinct passing integration tests** (111 ordinary,
3 Supabase role, 8 Storage), and **2,476 distinct passing tests overall** (2,353 unit
+ 122 integration + 1 end-to-end). The three role checks skipped on plain PostgreSQL
pass on Supabase. The two unit skips are unchanged Windows limitations for POSIX
filesystem permissions. No failing tests were disabled or converted to skips.

The final focused checks cover the last hardening changes: implausible finite scaler
statistics are rejected, calibration uses the declared numerical floor, and network
weights explicitly use float32 even if another caller changes PyTorch's global default
dtype. The full suites preceded the final dtype pin; affected AE tests and the real
Storage CLI round trip were rerun afterward.

| Project check | Result |
|---|---|
| `python -m ruff check .` | PASS |
| `python -m ruff format --check .` | PASS — 342 files |
| `python -m mypy` | PASS — 316 source files under strict configuration |
| `python -m pip check` | PASS — no broken requirements |
| `docker compose config --quiet` | PASS |
| Detector and AE training CLI `--help` | PASS |
| `docker build -f infrastructure/docker/Dockerfile -t adis-python:step26 .` | PASS — CPU PyTorch installed from the official CPU wheel index |
| Linux CPU training / artifact reload smoke | PASS — Python 3.12.14, PyTorch 2.14.0+cpu, UID 10001, network disabled |
| Existing migration upgrade/downgrade, drift and role checks | PASS in existing suites; no new migration |

The Linux smoke used the built runtime image with the final workspace mounted
read-only, so it includes the final dtype pin made while the image was building.
It trained two epochs on synthetic data and serialized/reloaded a model; the
reconstruction error and calibrated score were identical before and after reload.
The image was not deployed. CI's three Python dependency installations and the
Dockerfile now explicitly install the CPU wheel before installing the project.

Initial development diagnostics were corrected: a scaler test expected exact zero
despite floating-point residuals around 8e-15 and now uses a 1e-12 tolerance; the
disposable Linux smoke initially used `.vector` instead of the existing `.to_vector()`
conversion. Formatting/type diagnostics were also resolved. These fixture corrections
did not change feature extraction, production score behavior or failure handling.

## What the tests establish

- Default/configured input-output dimensions, local seed reproducibility and isolation
  from process-global random state. Network weights retain float32 regardless of the
  ambient PyTorch default dtype.
- A short real CPU optimization run completes; validation is sample-weighted, uses
  evaluation mode and no gradients. Controlled validation losses prove early stopping
  restores the actual best checkpoint, including improvements below `min_delta`.
- Scaler statistics match only selected normal training rows. Changing validation
  features cannot refit them; changing test features cannot alter weights, scaler,
  stopping history or calibration. Late receipts and embargo rows remain excluded.
- Explicit labels exclude attacks from fitting, stopping and calibration. Missing,
  extra, nonbinary and boolean labels fail; unlabeled selection requires an explicit
  reviewed cohort and reason. Insufficient normal samples fail the run.
- Raw reconstruction error matches mean squared normalized-space residuals. CPU
  inference is deterministic with fixed inputs, bounded batching, evaluation mode
  and no gradients. The calibrated score is finite and within 0..1, including
  degenerate calibration; invalid errors are never converted into normal scores.
- Scaler/model serialization round trips preserve metadata and predictions. Missing
  scaler fields, wrong dimensions/order/schema/runtime versions, incompatible
  architecture/calibration, corrupt bytes/checksums, invalid tensors and invalid
  scaler ranges fail before scoring.
- Missing/NaN/infinite/out-of-range inputs and non-finite/wrong-shape outputs fail
  explicitly. Configured unavailable CUDA and device execution errors do not silently
  fall back or publish score zero.
- Evaluation reports loss/error distributions, learned threshold, prediction ratio,
  and supplied-label precision/recall/F1/FPR/AUC. Undefined AUC/FPR remain null;
  unlabeled evaluation invents no labels or quality claims.
- Six real database cases exercise AE candidate creation, explicit activation,
  retirement/rollback, cached loading, failed normal selection and missing/corrupt/
  unavailable Storage. Upload failure does not activate or publish a usable candidate.
- A real private Storage test runs the offline training CLI against canonical database
  history, verifies checkpoint/report/candidate/scaler metadata, explicitly activates
  through the registry CLI and loads the stored artifact into the online runtime.
- A real Kafka test starts IF, Statistical and AE workers on three consumer groups.
  All receive the same persisted, canonically extracted feature vector and emit three
  separate result identities with host routing and trace preservation. Model scores
  equal direct inference; no combined score is emitted.
- Worker failure tests preserve offset/output semantics: invalid input follows the
  shared DLQ path, while model failure neither acknowledges successful inference nor
  dead-letters valid telemetry as a substitute for fixing the model.
- Existing IF training/inference/artifacts, statistical host history, registry
  activation/rollback, private Storage, feature extraction/persistence, ingestion,
  Kafka, Redis and Phase 1 outage/recovery regressions remain passing.

## Environment and scope

Used disposable PostgreSQL 17 (:55432), Supabase PostgreSQL
`supabase/postgres:17.6.1.177` (:55433), Kafka 3.9.1 (:9092), Redis 7.4
(:6379/database 15), and official `supabase/storage-api:v1.74.0` behind the loopback
test gateway (:55434). Storage's harness generates local credentials and cleans up
temporary Storage containers/artifacts. Hosted credentials were not used or printed.

The Supabase run exercises the application's transaction-pooler-safe configuration
against real Supabase PostgreSQL; it does not start an actual Supavisor proxy.
No hosted deployment, hosted migration, production activation, commit or push was
performed. Remote CI has not run; the repository still has no first commit. GNU make
is unavailable, so equivalent direct commands were executed.

CPU inference/training were exercised on Windows and Linux. CUDA configuration and
failure handling are tested, but no GPU training/performance claim is made.

## Files added

27 files:

- `apps/detector/autoencoder.py`
- `docs/AUTOENCODER.md`
- `docs/PHASE2_6_VERIFICATION_REPORT.md`
- `ml/datasets/normal.py`
- `ml/evaluation/autoencoder.py`
- `ml/training/ae_checkpoint.py`
- `ml/training/autoencoder.py`
- `ml/training/autoencoder_cli.py`
- `ml/training/registered_autoencoder.py`
- `packages/autoencoder/__init__.py`
- `packages/autoencoder/artifacts.py`
- `packages/autoencoder/errors.py`
- `packages/autoencoder/metadata.py`
- `packages/autoencoder/model.py`
- `packages/autoencoder/network.py`
- `packages/autoencoder/preprocessing.py`
- `packages/autoencoder/result.py`
- `packages/autoencoder/weights.py`
- `packages/model_registry/autoencoder.py`
- `tests/integration/database/test_autoencoder_registry.py`
- `tests/integration/detector/test_autoencoder.py`
- `tests/integration/storage/test_autoencoder_artifacts.py`
- `tests/unit/autoencoder/__init__.py`
- `tests/unit/autoencoder/conftest.py`
- `tests/unit/autoencoder/test_artifacts.py`
- `tests/unit/autoencoder/test_runtime.py`
- `tests/unit/autoencoder/test_training.py`

## Files modified

18 files:

- `.env.example`
- `.github/workflows/ci.yml`
- `Makefile`
- `README.md`
- `apps/detector/__main__.py`
- `apps/detector/metrics.py`
- `apps/detector/service.py`
- `apps/detector/settings.py`
- `docs/ARCHITECTURE.md`
- `docs/DEVELOPMENT.md`
- `docs/IMPLEMENTATION_STATUS.md`
- `docs/MODEL_REGISTRY.md`
- `docs/STATISTICAL_DETECTOR.md`
- `infrastructure/docker/Dockerfile`
- `packages/config/__init__.py`
- `packages/config/sections.py`
- `packages/model_registry/bootstrap.py`
- `pyproject.toml`

The inventory is relative to a pre-edit content-hash snapshot, because the repository
has no first commit. No files were deleted. Ignored disposable verification scripts,
the local virtual environment and the local Docker image are not project source files.

## Remaining limitations

- There is no representative labeled production dataset. Reviewed-normal selection
  is an explicit assumption that still needs operational validation. Synthetic
  separation tests do not establish precision, recall or false-alarm rates in ADIS.
- Validation is used for both checkpoint selection and threshold calibration, which
  can make validation metrics optimistic. Test data remains independent; a larger
  deployment dataset should reserve a separate calibration partition.
- Training checkpoints preserve best inference weights, not optimizer state for exact
  interrupted-run continuation. Experiment tracking and automated retraining are not
  implemented in this step.
- Exact runtime-version checks intentionally reject incompatible artifacts. CPU/CUDA
  build suffixes are permitted for the same PyTorch version; cross-device bitwise
  reproducibility is not promised. GPU behavior needs validation on actual hardware.
- Existing feature history still depends on retained source-event provenance for
  causal knowledge-time recovery. This step does not change retention or extraction.
- Fusion/Step 2.7 remains unstarted. The three detector results remain independent.
