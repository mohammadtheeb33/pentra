# Isolation Forest — Phase 2, Step 2.3

Step 2.4 now supplies the [Model Registry](MODEL_REGISTRY.md). Default training creates
a candidate in PostgreSQL/private Supabase Storage; default detector startup resolves
the explicitly active version. The model, preprocessing, evaluation and local artifact
APIs below remain valid. Local CLI examples use explicit offline flags.

## Existing contract audit (before implementation)

The repository is the source of truth. Step 2.1 defines `FeatureVector` in
`packages/features/vector.py`; Step 2.2 wraps it in `EventFeatureVector` for storage
and Kafka. No replacement feature representation is needed.

- Version: `FEATURE_SET_VERSION = "1.0"` (`feature_set_version` on the vector,
  `feature_schema_version` on the wrapper). The catalog fixes all 14 feature names,
  ordering, types and windows; see [FEATURES.md](FEATURES.md).
- Numeric types: nonnegative integers except finite `event_rate` (float). Every
  feature is required. Empty windows already yield zero; absent keys are errors.
- Windows: `(as_of - window, as_of]`, 1 or 5 minutes; only telemetry received by
  `known_at` contributes. Calendar values use UTC.
- Stream: `adis.features`, `features.vector_computed`, envelope version 1, keyed by
  host. The envelope id is the deterministic vector id; payload `event_id` identifies
  the original event. Payload also includes host, window bounds and `known_at`.
- Persistence: `adis.feature_vectors`, numeric values in JSONB. `known_at` is **not**
  stored there; it must be recovered from `security_events.received_at`. No foreign
  key protects retention. Offline reads must reject orphaned or inconsistent rows.
- No labels, dataset files, trained models, registry or Storage adapter exist.
  `ModelStorageSettings` reserves a local directory and a Supabase bucket name.
  `ml/models` contains artifacts only and is excluded from distributions.

One incompatibility was discovered: the wrapper's numeric dictionary coerces numeric
strings and booleans before strict vector validation. Step 2.3 tightens the wrapper to
the documented numeric contract, rejects extra feature keys, and verifies envelope
timestamps. Valid Step 2.2 output, ids, schema version and public interfaces are unchanged.

## Purpose and boundaries

Step 2.3 supplies the first anomaly model, with offline training in `ml/training`,
evaluation in `ml/evaluation`, reusable inference in `packages/detection` and the
Kafka worker in `apps/detector`. Services do not import offline training code. No
Autoencoder, fusion/threat score, DQN or response action is implemented. Step 2.4 adds
the shared registry around these existing training and inference components.

```text
adis.feature_vectors → FeatureVectorRepository → chronological split → training
                                                                  ↓
                                                     versioned private .adis artifact
                                                                  ↓ load once
adis.features → EventFeatureVector → FeatureVector → Isolation Forest
                                                      ↓ raw score_samples
                                               clip(-raw, 0, 1)
                                                      ↓
                                 InferenceResult → adis.detector.scores
```

Training reads the persisted Step 2.2 features. The source-event join recovers only
receipt, host and timestamp provenance; no raw event payload or labels reach the model.
Runtime inference never queries raw events or recomputes their features.

## Input and preprocessing contract

Only feature schema `1.0` is supported. The input order is the existing catalog order:

```text
failed_logins_1m, failed_logins_5m, successful_logins_5m,
unique_source_ips_5m, unique_destination_ports_5m,
connection_count_1m, connection_count_5m, bytes_sent_5m, bytes_received_5m,
process_spawn_count_5m, unique_processes_5m, event_rate, hour_of_day, day_of_week
```

`iforest-1.0` preprocessing preserves the first 12 features and replaces the last two
with `hour_of_day_sin`, `hour_of_day_cos`, `day_of_week_sin`, `day_of_week_cos` in that
order: `sin(2π × value / period)`, `cos(2π × value / period)`, with periods 24 and 7.
This represents UTC calendar wraparound without treating Sunday and Monday, or 23:00
and 00:00, as far apart. There are 16 model columns, while the canonical vector remains
unchanged at 14 features. This is model preprocessing, not a new public feature schema.

The matrix is finite `float32`, matching sklearn's input representation. Counts/rates
are not scaled or log-transformed; there are no fitted preprocessing statistics.
Float32 can round large integers. Values outside its finite range fail explicitly.
Missing keys, extra keys, empty batches, booleans, numeric strings, invalid bounds,
NaN and infinity are refused. All-zero activity remains valid. Missing telemetry
cannot be distinguished from true zero activity by the current feature schema.

Names, both orders, schema version, preprocessing version, encoding, dtype and the
`reject` missing-value strategy are stored together. Loading rejects incompatible
metadata; training and inference use the same `FeaturePreprocessor`. Inference also
revalidates model objects, including mutable dictionaries and unchecked Pydantic copies.

## Training, separation and reproducibility

`DatabaseFeatureSource` pages `FeatureVectorRepository.find_vectors` in stable
`(window_end, id)` order inside a read-only **REPEATABLE READ** transaction. Concurrent
arrivals or retention cannot change later pages. Reads select schema and `[since,
test_until)` explicitly. The default 100,000-vector memory bound fails when exceeded;
it never silently samples or truncates the dataset. Orphaned vectors or inconsistent
source-event provenance fail instead of disappearing in an inner join.

The caller supplies UTC cutoffs before training:

| Partition | Eligible window end | Receipt cutoff |
|---|---|---|
| Training | `[since, train_until)` | `known_at < train_until` |
| Validation | `[train_until + embargo, validation_until)` | `known_at < validation_until` |
| Test | `[validation_until + embargo, test_until)` | `known_at < test_until` |

The embargo is at least 300 seconds, the longest feature look-back. Consequently,
windows on different sides of each boundary share no contributing event. Late receipts
and embargo rows are purged and counted. Duplicate vector ids are errors. At least two
training rows and one row in each held-out partition are required. This minimum checks
execution validity, not whether a dataset is representative or statistically adequate.

**Calendar coverage (ADIS-P2-006).** `hour_of_day` and `day_of_week` are model inputs, so
by default the training partition must contain every weekday and every hour of day; a
model fitted on part of the week scores unseen calendar values as anomalous. A shorter
window needs `"require_calendar_coverage": false` in the split plan. That explicit
decision and the covered weekday/hour counts are stored in the model provenance
(`require_calendar_coverage`, `training_weekdays`, `training_hours`); artifacts trained
before the check existed read as not checked. Coverage is a minimum, not evidence that
the data is representative.

**Session-aware purging (ADIS-P2-013).** `split_vectors(..., groups=...)` optionally maps
vector ids to a session or incident id. A group is never evaluated after it was seen:
its rows are removed from validation when it occurs in training, and from test when it
occurs in training or validation; the removed rows count as purged. No groups are derived
automatically; they are meant for labelled data, which the repository does not contain.

Only the training partition is passed to `fit`. Validation and test evaluate the fixed
model. Labels are accepted only by the separate evaluation API, keyed by vector id;
identifiers, timestamps, labels and severity hints are never matrix columns. Repeated
parameter selection against test results would invalidate that test set: operators must
reserve a fresh final period after tuning on validation data.

Defaults are explicit `ForestParameters`, overridable through a JSON parameter file:

| Parameter | Default | Meaning / validation |
|---|---|---|
| `n_estimators` | `100` | 1–2,000 trees |
| `contamination` | `"auto"` | sklearn default offset; alternatively a fraction `(0, 0.5]` |
| `max_samples` | `"auto"` | sklearn uses `min(256, training count)`; alternatively integer count or fraction `(0, 1]`; at least 2 selected rows |
| `max_features` | `1.0` | All 16 encoded columns; integer means count, float means fraction |
| `bootstrap` | `false` | No replacement when selecting samples |
| `random_state` | `42` | Explicit unsigned 32-bit seed |
| `n_jobs` | `1` | Fixed to one worker for repeatability |

Integer sample/feature requests exceeding the available counts fail rather than being
silently clipped. Training metadata records these settings, UTC cutoffs, partition and
purge counts, SHA-256 of the ordered training records, training time and exact Python,
NumPy, SciPy, sklearn and skops versions. Identical inputs/settings in the same runtime
produce identical scores; training timestamps and archive bytes need not be identical.

## Score normalization and threshold

sklearn's `score_samples` returns the **opposite** of the Isolation Forest anomaly
measure, with lower raw values more anomalous. ADIS stores that raw value and computes:

```text
anomaly_score = min(1.0, max(0.0, -raw_score))
```

This inversion restores the original direction: 0 is the strongly normal end and 1
the strongly anomalous end. It is deterministic and bounded, independent of the other
vectors in a batch or any test-set extrema. Non-finite scores raise `InvalidScoreError`
before clipping. Typical observations need not reach either endpoint. This is an
anomaly measure, **not a calibrated probability of attack or a fused ADIS threat score**.
See the [sklearn IsolationForest score contract](https://scikit-learn.org/stable/modules/generated/sklearn.ensemble.IsolationForest.html).

The default decision threshold is `-estimator.offset_` (0.5 for contamination `auto`).
An explicit `--anomaly-threshold` in `[0,1]` can be chosen before the final test.
`is_anomaly` uses strict `score > threshold`, matching sklearn's negative
`decision_function` rule at the default threshold. Normalization metadata version
`negative-score-samples-v1` and the threshold travel with the artifact.

**Calibrated mapping (`validation-quantile-v1`, trainings from 2026-10-27).** On real
traffic the inverted measure leaves normal rows near 0.5 and strong outliers rarely
above 0.75, so the fusion "high" score (0.7) was almost unreachable for the forest
([real-network review](PHASE2_REAL_NETWORK_REVIEW_20261027_AR.md)). Training now fits
`reference`, the 0.99 quantile of the **validation** partition's measures, and maps a
measure `m` to `0.5·m/reference` up to the reference and `0.5 + 0.5·(m − reference)/
(1 − reference)` above it: monotonic, bounded, 0.5 at the validation quantile (like the
Autoencoder). The threshold is then 0.5. The trees still see only the training
partition; the test partition changes nothing. `train(..., calibration_quantile=None)`
keeps the uncalibrated mapping, and existing artifacts keep their recorded version.

## Evaluation

Every training run returns separate validation/test reports with count, min/max,
mean, population standard deviation, median, p95, predicted anomaly ratio and a
threshold sweep at 0.25/0.5/0.75 plus the selected threshold. `evaluate` accepts a custom
sweep without changing the model.

With external ground-truth labels it also reports precision, recall, F1, false positive
rate and ROC-AUC. Labels must cover exactly the evaluated ids with integer 0/1 values.
Undefined precision/recall/F1 use zero; FPR is null without negatives, ROC-AUC is null
without both classes. Without labels, supervised metrics are null and the report says
why. The repository contains no labeled real dataset. Synthetic test separability is
only an implementation check; no proposal-paper accuracy figures or production-quality
detection claims are made.

## Artifacts and registry integration

`ArtifactStore` exposes only asynchronous exact-version `read` and immutable `write`.
The existing repository had no registry or Supabase Storage client. Step 2.3 therefore
implements `LocalArtifactStore` using `MODEL_LOCAL_CACHE` (default `ml/models`). Step 2.4
adds a generic path-based private Storage adapter around the same artifact bytes and
loader, with registry registration, approval and promotion. Exact-version local APIs
remain available. There were no migrations in Step 2.3; Step 2.4 migrations are described
in [MODEL_REGISTRY.md](MODEL_REGISTRY.md).

Model versions are 1–64 characters: an initial alphanumeric character followed by
alphanumerics, underscores or hyphens. No paths, public URLs or implicit `latest` alias
are accepted. `<version>.adis` is one ZIP bundle containing exactly:

- `manifest.json`: format version 1, complete `ModelMetadata` and estimator SHA-256;
- `estimator.skops`: the fitted Isolation Forest and its trees.

No pickle loader is used. The loader checks format, requested version, exact dependency
versions, schema/order, checksum, estimator family, fitted dimensions, tree count,
parameter values/types and a finite probe score. It refuses unknown skops types except
the fixed reviewed `sklearn.tree._tree.Tree` type required by this estimator; it never
automatically trusts artifact-discovered type names. See [skops persistence](https://skops.readthedocs.io/en/stable/persistence.html).
Artifact size is bounded to 128 MiB, manifest size to 1 MiB and expanded estimator
contents to 256 MiB. These are resource guards, not a sandbox for hostile model files.

Writes validate the complete bundle, flush/fsync a temporary file and atomically
publish an exclusive hard link. Existing versions are never replaced, including with
concurrent writers. The filesystem must support hard links. Missing files, invalid
bundles, wrong versions and unavailable storage have distinct exception types.

The directory is operator-controlled, private and outside web-served paths. POSIX new
files/directories are owner-only; Windows operators must restrict directory ACLs to
training and detector identities. Restrict an existing directory before use on either
platform. Checksums detect corruption, not malicious replacement. Dependency changes
require retraining or a reviewed migration; do not bypass the loader's compatibility
checks. Artifacts are git-ignored and excluded from Python distributions. No frontend
or Supabase service-role credential is involved in **local** inference. Registry loading
uses backend Storage credentials and an independent whole-bundle checksum in PostgreSQL.

## Run training and inference

Install the updated workspace with `python -m pip install -e . --group dev`. Use the
existing centralized database settings for offline training; see [DEVELOPMENT.md](DEVELOPMENT.md).
Choose cutoffs appropriate for your retained data. Save a file such as `split.json`:

```json
{
  "since": "2026-09-01T00:00:00Z",
  "train_until": "2026-09-15T00:00:00Z",
  "validation_until": "2026-09-20T00:00:00Z",
  "test_until": "2026-09-25T00:00:00Z",
  "embargo_seconds": 300
}
```

These dates are an example, not a claim that the repository contains such a dataset.
The two-week training window satisfies the default calendar-coverage check only if the
retained telemetry actually spans every weekday and hour of day.
Training needs retained feature rows **and** their source-event provenance throughout
the chosen range. Optional `parameters.json` can contain overrides such as
`{"n_estimators": 200, "max_samples": 256, "random_state": 42}`.

```sh
python -m ml.training --local-only --split-plan split.json --model-version iforest-v1 --report reports/iforest-v1.json
# Add --parameters parameters.json or --anomaly-threshold 0.6 when appropriate.
# --max-vectors bounds the offline snapshot; default 100000.
```

Both the model version and report path must be new. The report includes all metadata
and both held-out evaluation reports. If report writing fails after the model was
published, the immutable artifact remains; inspect it and choose a new version/report
on retry. No automatic replacement occurs.

For the independent API:

```python
from pathlib import Path
from apps.detector.runtime import RuntimeDetector
from packages.detection.artifacts import LocalArtifactStore

# Run inside an async function; `record` is an existing EventFeatureVector.
detector = await RuntimeDetector.load(LocalArtifactStore(Path("ml/models")), "iforest-v1")
result = detector.detect(record)
print(result.anomaly_score, result.raw_score)
```

The lower-level `IsolationForestModel.score` accepts the canonical `FeatureVector`
directly; `RuntimeDetector.detect` uses its `EventFeatureVector` wrapper to retain ids.
Applications should pass their configured artifact directory, not hardcode the example.

Set `MODEL_LOCAL_CACHE` to the private artifact directory, `DETECTOR_MODEL_VERSION` to
`iforest-v1`, and configure Kafka using existing settings. Start the worker with
`python -m apps.detector --local-artifact`. This offline mode needs no database connection.
Default `python -m apps.detector` and `make detector` use the registry instead.
It is a separate process; the existing compose `app` profile does not launch it.

## Output, worker lifecycle and observability

`InferenceResult` contains `feature_vector_id`, original `event_id`, `host_id`,
`model_name = isolation_forest`, `model_version`, `feature_schema_version`, `raw_score`,
`anomaly_score`, `anomaly_threshold` and UTC `inference_timestamp`. Its deterministic
local result id uses UUID5 over `(model name, model version, feature vector id)`. Registry
inference adds `registry_version_id` and `registry_model_name` and derives the result id
from `(registry version id, feature vector id)` to distinguish named models. Derived
`is_anomaly` and `id` are included in the emitted payload.

Every vector produces a `detector.isolation_forest_scored` version-1 envelope on the
`adis.detector.scores` topic, keyed by host with trace propagation. This includes normal
scores. The payload is a per-model component score, never a final anomaly: final results
come only from the fusion worker, on `adis.anomalies` (ADIS-P2-012; before this split the
component events shared `adis.anomalies`). Replays preserve scores and result ids;
inference timestamps may differ. Delivery is at least once, and downstream consumers
must deduplicate by result id. Step 2.3 adds no persistent score table or consumer.

The worker loads and validates one explicit model before connecting/consuming, caches
it in its service instance, and releases it at shutdown. Change versions by restarting;
there is no hot reload or uncontrolled global cache. Use a separate Kafka consumer group
to replay retained features for a new model. Missing/corrupt/incompatible artifacts fail
startup; there is no fallback prediction. Invalid feature records are dead-lettered
using existing Kafka infrastructure. Model execution failures stop the worker without
committing the batch. Broker outages retry with existing backoff; offsets advance only
after score/DLQ acknowledgement. Stop/cancellation cleans up clients and leaves unfinished
work uncommitted. CPU-bound inference runs off the event loop, sequentially per worker.

The existing `HealthServer` serves `/health`, `/ready` and (when enabled) `/metrics` on
`DETECTOR_HEALTH_HOST:DETECTOR_HEALTH_PORT` (development default `127.0.0.1:9104`, port
0 disables it). Readiness requires a loaded model, connected consumer and a live broker
ping. Configure a Prometheus scrape for that address when deploying; no detector scrape
target or Grafana panels are provisioned in compose yet. See the variable table in
[DEVELOPMENT.md](DEVELOPMENT.md).

Structured lifecycle logs include model/version, vector/event/host ids and inference
latency, controlled by existing `LOG_EVENT_LIFECYCLE`. They do not dump feature values.
Prometheus records inference outcome counts, inference latency and score histograms,
invalid vectors and publish retries, without host/event labels that grow without bound.

## Limitations and verification

Step 2.5 adds a complementary [statistical detector](STATISTICAL_DETECTOR.md), run with
`python -m apps.detector --statistical` in a separate consumer group. It compares each
host to recent persisted history and emits its own event type/score. Isolation Forest
keeps its existing registry, inference and output contracts. No fusion is implemented.

- No representative labeled dataset or live-traffic acceptance threshold exists yet.
  Class imbalance, concept drift, host population mix and detection quality require
  later empirical evaluation; a globally trained model may treat rare hosts as unusual.
- Step 2.2 allowed lateness and missing telemetry affect inputs. No process telemetry
  is emitted by the current agent; process features stay zero. Calendar values use UTC.
- Persisting `known_at` alongside vectors and coordinating retention of source events
  remain debt. The current source fails safely if required provenance has been deleted.
- Offline training is bounded and in memory. A global `(window_end, id)` index may be
  needed for large training scans; the existing host/window index is kept unchanged.
- Step 2.4 implements private Storage, the registry and explicit backend approval,
  promotion and rollback. Artifact signing, environment locking, monitoring panels and
  durable score persistence remain future work.

Executed checks, added/modified files and exact pass/fail/skip counts are recorded in
[PHASE2_3_VERIFICATION_REPORT.md](PHASE2_3_VERIFICATION_REPORT.md).
