# Autoencoder anomaly detector — Phase 2 Step 2.6

The Autoencoder learns to reconstruct explicitly selected normal behavioral vectors
through a smaller latent representation. Reconstruction error measures how poorly that
learned network reproduces an observation. Large error can indicate unfamiliar behavior;
it does not establish that an attack occurred. The calibrated score is a bounded anomaly
measure, not a probability. Isolation Forest, statistics and the AE remain independent.

```text
FeatureVector → Preprocessing → Autoencoder → Reconstruction Error → AE Anomaly Score 0..1
```

## Existing architecture reused

- Input: canonical `FeatureVector` / `EventFeatureVector`, schema 1.0 and catalog order.
  No second telemetry or feature model is introduced.
- Dataset: existing `DatabaseFeatureSource` over persisted `adis.feature_vectors` in a
  bounded read-only repeatable-read snapshot. Source-event projections recover `known_at`.
- Splits: existing `SplitPlan` / `split_vectors`: chronological train/validation/test,
  receipt cutoffs, duplicate rejection and at least a full five-minute feature-window
  embargo between partitions. Identifiers/timestamps/labels are never model inputs.
  Because `hour_of_day`/`day_of_week` are inputs, the **normal training rows actually
  fitted** must cover every weekday and every hour of day unless the plan sets
  `require_calendar_coverage: false` explicitly; the decision and the covered counts are
  recorded in the model provenance (ADIS-P2-006).
- Registry: the existing generic `ModelRegistry`, tables and private Storage bucket,
  with one additional family validator. No new migrations or registry are needed.
- Runtime: existing `DetectorService`, async runtime interface, Kafka publication/DLQ,
  readiness, graceful shutdown and metrics infrastructure. No training imports into the
  online worker and no artifact reads per event.

Inference lives in `packages/autoencoder`, offline selection/training/evaluation in
`ml/datasets/normal.py`, `ml/training/autoencoder.py` and `ml/evaluation/autoencoder.py`.

## What counts as normal

The repository contains synthetic test fixtures, but no labeled representative production
dataset. Severity hints, detector outputs and low reconstruction error are not labels.
Every AE training run requires a `NormalDataPolicy`; there is no implicit all-data mode.

1. **`labels`**: supply an external complete mapping from feature-vector UUID to integer
   `0` (normal) or `1` (anomaly) for the loaded snapshot, including purged records.
   Only label-0 training rows fit scaler/weights; only label-0 validation rows control
   stopping/calibration. Validation/test reports use all rows in those partitions with
   their supplied labels. Missing, nonbinary, boolean or extra labels fail the run.
2. **`reviewed_normal`**: without labels, explicitly name reviewed host IDs and explain
   why their telemetry in the training/validation periods is assumed normal. The split
   plan fixes those periods. Training and calibration use only that cohort; evaluation
   still describes all held-out source rows. This is an auditable assumption, not ground
   truth. Metrics requiring labels remain null. Supplied labels cannot be ignored by
   choosing this mode.

Example policy (replace the host and reason with an actual review):

```json
{
  "mode": "reviewed_normal",
  "host_ids": ["reviewed-lab-host"],
  "reason": "Operator reviewed the specified baseline collection intervals and excluded known incidents"
}
```

Labeled policy: `{"mode":"labels","reason":"Externally reviewed dataset labels"}`.
Training defaults require at least 20 selected normal training rows and 20 selected
normal validation rows. Those are minimum implementation guards, not evidence of sample
representativeness. Fingerprints record selected training/normal-validation content and,
when supplied, the label mapping. Full training labels/telemetry are not embedded in artifacts.

## Preprocessing and architecture

The shared existing numeric transform validates all 14 canonical fields and converts
hour/day to sine/cosine pairs, producing 16 encoded columns in the established order.
The AE adds `log1p` to the 12 nonnegative count/rate/byte features, then standardizes each
encoded column using population mean and standard deviation fitted only on normal
training rows:

```text
encoded = [log1p(windowed numeric features), existing cyclic calendar pairs]
normalized[j] = (encoded[j] - training_mean[j]) / max(training_stddev[j], scale_floor)
```

The default scale floor is 0.1, configurable in training parameters. It handles constant
columns without division by zero. Nothing is imputed or clipped; missing, non-finite,
wrong-schema/order or out-of-float32-range canonical inputs are rejected. Validation,
test and live inference reuse these frozen statistics. The manifest stores canonical
and encoded feature order, schema, encoding, dtype, scale floor, means, stddevs, fitted
count and preprocessing version `autoencoder-1.0`.

The network is a mirrored dense MLP with ReLU between linear layers and a linear output:

```text
16 → 32 → 16 → 4 → 16 → 32 → 16
```

Input/output dimensions derive from the current encoded schema, not hardcoded layer
widths. `hidden_dims` and `latent_dim` are configurable; the latent width must be smaller
than input and final encoder width, hidden widths decrease, and size bounds reject
unreasonable allocations. The linear output permits negative standardized values. No
dropout, batch normalization, variational objective or additional loss is introduced.

## Training and best checkpoint

`AEParameters` is the single validated offline configuration, optionally supplied as
JSON. Defaults: hidden dims `[32,16]`, latent 4, 100 epochs, batch size 64, Adam learning
rate 0.001, weight decay 0, patience 10, minimum improvement `1e-5`, seed 42, device
`cpu`, scale floor 0.1, calibration quantile 0.99, calibration fraction 0.5, and normal
sample minima 20/20.

The flow is:

1. Load the existing bounded snapshot, validate/split chronologically, select normals.
2. Fit preprocessing on normal training only and create CPU TensorDatasets/DataLoaders.
3. Initialize weights and shuffle using local seeded PyTorch generators. No process-wide
   random seeds are overwritten. DataLoader workers are zero for predictable small tabular
   workloads; only each batch moves to the configured device.
4. Use `model.train()`, zero gradients, forward MSE, backward and Adam updates. Reject
   non-finite loss, gradients or weights. Track sample-weighted training loss.
5. Use `model.eval()` and `torch.no_grad()` for the loss on the **model-selection** rows
   of normal validation each epoch (the earlier part; see calibration below).
6. Atomically save independent detached CPU `state_dict` weights whenever validation
   loss reaches an absolute new minimum. Patience resets on improvement greater than
   `min_delta`. Even improvements below `min_delta` update the best checkpoint.
7. Stop at patience/epoch limit and restore the saved best weights. Calibrate, then
   evaluate fixed training, normal-validation, full validation and untouched test sets.

The saved checkpoint is a best-weight checkpoint, not an optimizer/resumable-training
checkpoint. The CLI keeps it under the configured local cache unless `--checkpoint`
names a new path. The first write is create-only, so old runs cannot be overwritten.
Programmatic training without a checkpoint path uses a temporary checkpoint and removes
it afterward; the final registered artifact contains the restored best weights.

Same-environment CPU determinism is tested. CUDA or `cuda:N` is available when explicitly
configured with a suitable PyTorch build/device; an unavailable device fails explicitly,
without silent fallback or fake scores. Bitwise equality across GPU/CPU, library releases
and hardware is not promised. GPU execution was not available in local verification.
The implementation follows PyTorch's [state_dict/checkpoint guidance](https://docs.pytorch.org/tutorials/beginner/saving_loading_models.html)
and accounts for its [reproducibility limits](https://docs.pytorch.org/docs/2.14/notes/randomness.html).

## Reconstruction and calibration

For each vector, raw error is the mean squared difference across normalized input/output
columns. Accumulation uses float64 to avoid float32 squared-error overflow; weights and
model inputs remain float32. Training and inference use the same MSE definition.

Normal validation rows are split chronologically (ADIS-P2-011): the earlier rows select
the checkpoint (early stopping), the later `calibration_fraction` of them (default 0.5)
only calibrate the threshold, so the threshold is not tuned on the rows that chose the
weights. Both subsets need at least two rows. `calibration_fraction: 0` reuses every row
for both, which is how artifacts trained before this change were calibrated; those carry
no `training.calibration_count` and still load.

After restoring the best checkpoint, calculate the configured quantile (default 99th)
of the **calibration rows'** reconstruction errors, with NumPy's linear quantile method.
The positive threshold is `max(error_quantile, float32_epsilon)`; the epsilon is only
a numerical guard for an exactly degenerate error distribution. It is not a universal
attack threshold. Store quantile, actual error quantile, numerical floor, threshold,
normal-validation and calibration counts, the calibration rows' fingerprint and the
calibration method with the model version.

```text
autoencoder_anomaly_score = error / (error + calibrated_threshold)
```

The implementation evaluates the ratio stably. Zero error maps to 0, the calibrated
threshold maps to 0.5, and larger error approaches 1. Decisions use raw
`error > calibrated_threshold`. NaN/infinite/negative errors fail explicitly.
No calibration or early stopping uses the test partition.

Selection and calibration use disjoint validation rows, but both come from the
validation period, so validation results remain development measurements and can be
optimistic. Only the separately purged test is held out; repeated
tuning against its results invalidates that claim. The percentile does not guarantee a
deployment false-positive rate, especially with small/correlated samples or drift.

Reports contain actual train/validation loss history, best epoch/loss, stopped status,
error distributions (min/max/mean/stddev/p50/p95/p99), calibrated threshold and prediction
rates. With external labels they include precision, recall, F1, false-positive rate and
ROC-AUC where defined. AUC uses raw error to preserve ordering when extreme bounded scores
round to 1. FPR/AUC use null for undefined cases. No paper numbers are ADIS measurements.

## Registry, artifacts and commands

Training uses `model_type=autoencoder` in the existing lifecycle:
`training → candidate → active → retired`, with failure and explicit rollback paths.
Training never activates. The existing family uniqueness rule allows an active IF and
an active AE independently. The shared administration CLI supports AE show/history/
activate/retire/fail; its legacy `import-local` remains specific to Step 2.3 IF artifacts.

```sh
python -m ml.training.autoencoder_cli \
  --split-plan split.json --normal-policy normal-policy.json \
  --parameters ae-parameters.json --model-name autoencoder \
  --model-version ae-v1 --actor operator --report reports/ae-v1.json

# Add --labels labels.json for a policy whose mode is "labels".
# After reviewing the actual report:
python -m packages.model_registry activate --model-type autoencoder \
  --model-name autoencoder --version ae-v1 --actor operator \
  --reason "Reviewed cohort, validation and held-out evaluation"

python -m apps.detector --autoencoder
```

The trainer needs database and private Storage backend credentials; it does not need
Kafka. Use `--help` for explicit checkpoint/report/snapshot controls. Reports are new
files, never overwritten. Database/Storage upload failures retain recoverable training
state as in the existing registry; fitting failures mark the version failed. Cancellation
can leave a training row/checkpoint for operator recovery. There is no automatic cleanup
or activation of uncertain uploads.

Artifacts live in the existing private bucket at
`autoencoder/<model_name>/<version>/artifact.bin`. The bounded bundle contains
`manifest.json` plus `weights.pt` (CPU `state_dict` only), with an internal SHA-256 for
weights and the registry's independent checksum for the entire bundle. JSON records
architecture, hyperparameters, scaler, calibration, schema, normal-policy/provenance,
training summary and runtime versions. Whole model objects and optimizers are not saved.

Loading checks family/name/version, feature order/dimensions, scaler/calibration consistency,
dependency versions, bundle members/size, checksums and exact tensor keys/shapes/dtypes/
finiteness. It explicitly uses `torch.load(weights_only=True, map_location="cpu")`, then
strict `load_state_dict`; see PyTorch's [serialization semantics](https://docs.pytorch.org/docs/2.14/notes/serialization.html).
This restricted loader and bounds reduce attack surface; artifacts still require the
trusted private registry/Storage boundary. They are not a sandbox for hostile uploads.
Torch base version, NumPy and Python versions must match; CPU/CUDA build suffixes are
allowed to differ so GPU-trained CPU tensors can be loaded on CPU.

## Online output and operations

The AE worker resolves and caches one approved active artifact at startup. Restart it
after promotion/rollback; a model pin must match the active version. A missing/corrupt
or incompatible artifact prevents consumption. Once loaded, inference needs no database,
Storage or Redis requests. Model/device/output failures stop processing with offsets
uncommitted; valid input is not dead-lettered for model failure. Invalid input uses the
existing DLQ path. Broker publication is acknowledged before offset commit.

Independent default groups/ports are IF `adis-detector`/9104, statistics
`adis-statistical-detector`/9105 and AE `adis-autoencoder-detector`/9106. The AE settings
reject reuse of either other group. Run separate processes; no fusion has been added.
The online model supports bounded inference batches; the existing Kafka handler still
processes individual records. `AUTOENCODER_INFERENCE_BATCH_SIZE` bounds programmatic
batch calls and does not turn the worker into a vectorized Kafka batch processor.

Each `detector.autoencoder_scored` v1 envelope on `adis.detector.scores` (component
scores; final anomalies come only from fusion on `adis.anomalies`) includes input vector/
event/host, model name/version, registry UUID, feature schema, reconstruction error,
raw threshold, `autoencoder_anomaly_score`, its identical `anomaly_score` alias,
`is_anomaly` and inference time. The host key and trace ID are preserved. Result UUIDs
derive from the registry version and vector ID for replay deduplication. No combined
score is produced and existing IF/statistical contracts are preserved.

Structured logs include `model_type=autoencoder`, version/name, vector/event/host ID,
inference latency, raw reconstruction error and score, without full feature vectors.
`adis_autoencoder_*` metrics cover outcome counts, score, latency, reconstruction error,
invalid input and publication retries without per-host/vector labels. Standard health,
readiness and metrics routes use port 9106 by default. Settings are documented in
[DEVELOPMENT.md](DEVELOPMENT.md).

## Differences and limits

Isolation Forest isolates unusual combinations relative to its training population;
statistics detects deviations from a host's recent mean/stddev; the AE measures failure
to reconstruct explicitly selected normal behavior through a bottleneck. These methods
can disagree, and none is a final threat decision.

Normal-cohort contamination can teach attacks as normal. Some anomalies reconstruct
well, and harmless shifts can reconstruct poorly. Host mix, correlated per-event windows,
seasonality, class imbalance and missing telemetry affect results. Existing zero/default
feature limitations remain. Calibration/architecture need representative evaluation;
synthetic tests are not production acceptance. GPU behavior, large workloads, hyperparameter
search, drift/retraining policy, resumable optimization, MLflow tracking and durable score
storage are future work for standalone AE outputs. [Step 2.7/Fusion](FUSION.md) now
persists final anomaly results with their component evidence.

Executed checks and file inventory: [PHASE2_6_VERIFICATION_REPORT.md](PHASE2_6_VERIFICATION_REPORT.md).
