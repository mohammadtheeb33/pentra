# Model Registry — Phase 2, Step 2.4

The registry is ADIS's authoritative catalog of trained model versions and the version
approved for deployment. PostgreSQL stores identity, provenance, evaluation and lifecycle;
private Supabase Storage holds immutable artifacts. Training output alone does not authorize
inference. This separates experiments from deployment and makes rollback auditable.

There is one service (`packages/model_registry/service.py`) and one `adis.model_versions`
table for every family. Isolation Forest, the Step 2.6 Autoencoder and the Phase 3 DQN
(recommendation-only, [DQN.md](DQN.md)) have installed validators. Future families add
adapters to this service.
See [AUTOENCODER.md](AUTOENCODER.md) for normal-data selection, training and tensor artifacts.

## Identity and versioning

`model_type` identifies a family, such as `isolation_forest`. `model_name` identifies a
named model within that family, such as `network`. `version` is an explicit release label,
such as `20260927-v1`. `(model_type, model_name, version)` is unique. Labels contain 1–64
alphanumeric, underscore or hyphen characters and start alphanumeric; family names use
lowercase letters, digits and underscores and start with a letter. There is no implicit
latest-version selection or semantic ordering. Lists paginate by UUIDv7 id.

The generated registry UUID distinguishes two named models using the same version label.
Inference retains the existing `model_name=isolation_forest` family field and adds
`registry_version_id` and `registry_model_name`. Registry inference result ids use UUID5
over registry version id and feature vector id. Offline Step 2.3 ids remain unchanged.

Identity cannot change or be deleted. Once an artifact is attached, its bucket, path,
checksum, schema, preprocessing, training inputs/timing, hyperparameters and metadata are
sealed by a database trigger. Evaluation can be recorded while training, then freezes
at candidate creation. A changed model, evaluation after approval, or changed dependency
environment requires a new version. The registry does not overwrite objects.

## Network scope and detector bundles (Step 2.9)

A version may belong to a network (`TrainingRun.network_id`, immutable); NULL is the lab.
At most one version per family **and network** is active. A network never falls back
to the lab: `get_active_version(..., network_id=X)` raises `NoActiveModelError` when X has
none.

A network's versions are never activated or retired one by one (`activate_version` and
`retire_version` refuse them). They are grouped in an immutable **detector bundle**
(`packages/model_registry/bundles.py`), because a fusion calibration is valid only for
the exact models it was measured with:

- `DetectorBundles.create(network, members)` checks each member's family, network and
  validation, and that a `fusion_calibration` member's `metadata.calibrated_models`
  names exactly the other members. The id is derived from the content (recording the
  same set twice gives the same bundle).
- `activate(bundle)` verifies every member artifact, then in one transaction retires each
  family's previous active version in the network, activates the members, replaces the
  network's active bundle and journals the change (`network_detection_events`, and
  `model_version_events` per version).
- `set_mode(network, mode)`: `shadow` needs an active bundle, `enforcing` a calibrated
  one; `learning` is always allowed.

Fusion loads a network's bundle as one immutable set
(`apps/detector/network_detectors.py`) and refreshes it live. Per-network model
selection takes effect with fusion `weighted-mean-v6` (Step 2.11); `v2`–`v5` keep using
the lab's active versions for every network, so deployments are unchanged.

## Actual lifecycle

```text
Training → Candidate → Active → Retired
    ↓          ↓                  │
  Failed     Failed               └──→ Active (explicit rollback)
```

1. `register_training_run` reserves the version and records dataset/split inputs,
   parameters, schema and start time before fitting.
2. `register_model_version` validates and uploads the artifact, records its SHA-256 and
   completed time, and seals its metadata. The row remains **training**.
3. `mark_candidate` downloads and validates the sealed artifact and freezes evaluation.
   `train_registered` completes here for Isolation Forest and the Autoencoder. A DQN
   first has to pass the acceptance gates of the policy evaluation, which alone calls
   `mark_candidate` for it and otherwise marks it failed
   ([POLICY_EVALUATION.md](POLICY_EVALUATION.md)). Nothing activates the model.
4. An operator reviews the stored evaluation and explicitly calls `activate_version`.
   Activation revalidates the artifact and retires the family's previous active version
   in the same transaction. This backend action records actor and reason; there is no
   UI, automatic quality threshold, identity provider or claimed human sign-off system.
5. `retire_version` explicitly removes a deployment. Reactivating a retired validated
   version performs the same checks and atomically retires the current version.

Failed versions cannot be promoted. An active/retired version cannot be marked failed.
Repeat activation of the already active version revalidates it without duplicating history.

A partial unique index on `model_type WHERE is_active` enforces **at most one active
version per family**, across model names. Zero active versions is valid before approval
or after retirement; runtime then fails explicitly. `is_active = (status = 'active')` is
also a database constraint. Transaction-scoped advisory locks serialize writes across
the whole family, including first activation when no active row exists. Concurrent valid
activations serialize; the last committed activation wins. Failure rolls back both the
old retirement and new activation. Tests exercise independent concurrent sessions and
direct SQL that bypasses application locking.

## Storage, integrity and compatibility

The platform migration provisions private bucket `adis-models` with a 128 MiB object
limit and `application/octet-stream` uploads. A version's exact path is:

```text
<model_type>/<model_name>/<version>/artifact.bin
```

The object contains the existing Step 2.3 `.adis` bundle, without changing its format.
The generic store is path-based because different named models can reuse version labels;
the offline `ArtifactStore` remains version-based. Both enforce create-only writes.

`SupabaseArtifactStorage` uses backend `SUPABASE_SERVICE_ROLE_KEY` (or the project's
backend secret key) and the authenticated download endpoint. It checks bucket privacy
on every operation, disables redirects, bounds reads/timeouts and sanitizes errors.
Credentials never enter the frontend, artifacts, registry metadata or journal. The
restrictive bucket/object RLS policies deny `anon` and `authenticated` access to this
bucket even when other permissive Storage policies exist. Service credentials remain
privileged: never distribute them to clients.

The complete artifact SHA-256 is stored independently in PostgreSQL and checked **before
deserialization**. This detects object replacement even if a replacement bundle has a
self-consistent internal manifest checksum. It does not protect against an actor able
to modify both the database and Storage; signatures and isolated signing keys are future
work. Storage immutability here is enforced by the application, not provider object-lock.

The Isolation Forest validator then uses the existing strict loader: feature schema
`1.0`, preprocessing `iforest-1.0`, feature order, bundle format, requested version,
exact dependency versions, reviewed skops types, estimator family/shape/parameters and
finite probe score. It compares artifact metadata and parameters to the registry by
parsing the recorded JSON into the same contracts and comparing the results
(`packages/model_registry/records.py`), so a contract can gain fields with backward-
compatible defaults without orphaning artifacts registered earlier; any recorded value
that differs, or a record that no longer validates, still fails.
Unknown families can reserve training identities but cannot attach/activate an artifact
without an installed validator. No arbitrary pickle loader is introduced.

## Actual runtime flow

```text
Detector startup → Model Registry → Active Isolation Forest version
  → private Supabase Storage artifact → whole-bundle SHA-256 check
  → schema/dependency/metadata validation → existing strict model loader
  → cached model → existing FeatureVector → inference → adis.anomalies
```

`DETECTOR_MODEL_NAME` selects the named model; the active family version must match it.
`DETECTOR_MODEL_VERSION`, when set, is an additional pin: a mismatch fails startup.
The registry checks selection again after downloading to detect a concurrent change.
There is no local-file fallback, latest alias or random model choice.

Workers retain the verified model loaded at startup. Activation changes database
selection for **new/restarted workers**; it is not a distributed revocation or hot reload.
Restart deployed workers after promotion/rollback. Existing workers may continue scoring
their previous version until restarted; every score identifies the version actually used.

## Setup and backend commands

Apply `supabase/migrations/20260927010000_private_model_artifacts.sql` with a Supabase
platform migration role able to manage Storage buckets and policies. Then run
`python -m alembic upgrade head` (revision `c29a471f0d62`) with existing database settings.
Alembic owns only `adis.*`; it never creates Supabase's Storage schema. Existing tables
are preserved. If an existing `adis-models` bucket is public, the migration fails rather
than silently changing its access. Review and repair that configuration before retrying.
Custom bucket names require equivalent private provisioning and restrictive policies.

Configure existing database settings, `SUPABASE_URL`, backend
`SUPABASE_SERVICE_ROLE_KEY`, `MODEL_STORAGE_BUCKET=adis-models` and
`MODEL_STORAGE_TIMEOUT_SECONDS=60`. The URL must be an HTTPS project origin; HTTP is
accepted only for loopback test services. The detector additionally needs Kafka settings.
The anon key is not required by the registry.

```sh
# Cutoffs and dataset requirements are described in ISOLATION_FOREST.md.
python -m ml.training --split-plan split.json --model-name network --model-version 20260927-v1 --actor trainer --report reports/20260927-v1.json
python -m packages.model_registry show --model-name network --version 20260927-v1
python -m packages.model_registry activate --model-name network --version 20260927-v1 --actor operator --reason "Reviewed held-out evaluation"
# Set DETECTOR_MODEL_NAME=network, then start or restart the worker.
python -m apps.detector
python -m packages.model_registry history --model-name network --version 20260927-v1
# Rollback uses activate with the exact prior retired version, actor and reason.
```

`list`, `active`, `retire` and `fail` are also available; use `--help`. The service API
supports bounded pagination, metrics and hyperparameter updates and exact artifact
resolution. No HTTP administrative endpoint is exposed. Actor/reason are attribution
provided by trusted backend callers, not a replacement for operator access control.

Existing local artifacts can become candidates using `import-local --artifact PATH
--model-name NAME --version VERSION --actor ACTOR --reason REASON` on the registry CLI.
The version must match the artifact. Import records original provenance, but marks the
legacy start time as unavailable and uses `trained_at`; it never invents an evaluation
report or activates the model. Legacy local export/inference remain available through
`python -m ml.training --local-only ...` and `python -m apps.detector --local-artifact`.
The latter requires `DETECTOR_MODEL_VERSION` and `MODEL_LOCAL_CACHE` but no registry or
Storage credentials. These flags are explicit offline workflows.

## Failures and audit

Unknown versions, no active model, invalid transitions, missing objects, corrupt objects,
incompatible schemas, conflicts, Storage failures and database failures are explicit
typed errors. Startup failures prevent consumption. Training/data failures are marked
failed with safe error classification; interruption may leave an inspectable training row.

Object storage and PostgreSQL do not share a transaction. Upload happens first; a failed
metadata commit can leave an orphan object and a training row. Retry
`register_model_version` with the **identical saved bytes and metadata**: an existing
object is attached only after its checksum matches. Re-serializing/retraining need not
produce the same bytes. Different content requires a new version. Do not delete uncertain
uploads automatically. Operators can inspect retained objects/rows and mark abandoned
training failed. CLI training/import requires a new version reservation; recovery of an
existing reservation uses the service API. A report-file failure may occur after candidate
commit; inspect the registry before starting a new run.

`adis.model_version_events` is an append-only lifecycle journal committed with every
service mutation, including registration, artifact attachment, candidate creation,
activation, retirement, failure and metric/parameter changes. It stores actor, reason,
statuses and time. Structured logs identify versions and lifecycle actions; validation
failures log error classification without bytes or credentials. This is model lifecycle
audit only, not Phase 4's unrelated response-action audit infrastructure.

## Verification

Run ordinary unit/integration suites as documented in DEVELOPMENT. Real Storage checks
are marked `storage` and run separately from plain PostgreSQL:

```sh
python -m pytest tests/integration -m "not storage" -q
# Set TEST_SUPABASE_DB_PASSWORD for the disposable compose service first.
python scripts/storage_test.py
```

The harness starts the existing `supabase-db-test` service, generates short-lived random
test JWTs, provisions the disposable Storage role and runs pinned official
`supabase/storage-api:v1.74.0` behind a loopback gateway. It applies the platform SQL as
the local Supabase administrator. It runs real private upload/download/duplicate/missing
object tests, denies anonymous/anon/authenticated clients, and trains/loads a real forest
through the database and Storage. It removes its Storage containers/artifact volume on
exit; the disposable database remains. Test credentials are stored only in ignored
`.verification/storage-test.env`; protect that directory's Windows ACL on shared hosts.
The harness honors the existing test DB port setting. It never reads hosted Supabase keys.

CI runs Storage fidelity separately and registry concurrency on both PostgreSQL and
Supabase, including the transaction-pooler configuration path. Exact executed counts
and remaining deployment prerequisites are in [PHASE2_4_VERIFICATION_REPORT.md](PHASE2_4_VERIFICATION_REPORT.md).

## Network training and calibration jobs (Step 2.12)

`train_network_detectors` registers three candidates of one network, named
`novelty-<network hex>`, `if-<network hex>` and `ae-<network hex>` with the request's
version; their `training_dataset` records the split plan and the clean selection (excluded
share, reasons, stop conditions, any written override). They are recorded as one bundle
and nothing is activated. `calibrate_network_fusion` registers `calibration-<network hex>`
with metadata `calibrated_models` (the bundle members it was measured with) and
`fusion_version` (the policy the replayed decision ran under), and `training_dataset.period`
(the `CAL` period); the TEST gates refuse results of another fusion version.

## Known-threat models (Step 2.13)

`train_known_threat` registers `known-<network hex>`: a `SupervisedModel` (XGBoost, safe JSON
artifact) over the feature set's windowed features (no calendar features), with its SELECT
operating point, metadata `known_eligible` and `eligibility_reasons`, the label card, and
TEST metrics for confirmed and synthetic labels separately. `KnownThreatValidator` refuses a
lab version, another feature set, a missing operating point or eligibility. When the network
has an active bundle, a new bundle with the model is recorded (uncalibrated: calibrate again).

## Role models (Step 2.21-a)

Feature set 5.0 (entity windows) is trained per **role** of the network's address ranges
(`network_profiles.range_roles`, set by the `set_range_roles` job; roles `servers`, `lab`,
`staff`, `wifi`, `infrastructure`; packages/features/roles.py). An address takes the role
of the most specific assigned range containing it.

- **Identity.** `model_versions.scope_role` names the role a version was trained for
  (NULL: the whole network, as every earlier version). It is part of the immutable
  identity, needs a network, and at most one version per family, network **and role** is
  active. Role models are named `if-<network hex>-<role>` and `ae-<network hex>-<role>`.
- **Training** (`train_network_detectors` with `feature_set` 5.0,
  `ml/training/role_detectors.py`). It reads the network's stored windows (`known_at` is the
  tick plus the generator's allowed lateness). Windows without a ready profile are left out.
  Clean windows are selected with the window danger rules that raise a level. The network's
  pair is trained on every kept window; each role gets its own pair only with at least
  `DETECTION_ROLE_MIN_ENTITIES` addresses and `DETECTION_ROLE_MIN_VECTORS` TRAIN windows,
  every weekday and hour, and a vouched-for address (`normal_hosts`) for the Autoencoder.
  Otherwise the report gives the reason (`ROLE_TOO_FEW_ENTITIES`, `ROLE_TOO_FEW_WINDOWS`,
  `ROLE_CALENDAR_UNCOVERED`, `ROLE_NO_NORMAL_HOSTS`, `ROLE_TRAINING_FAILED`) and the role
  uses the network's pair. The embargo is at least six hours (the beaconing window). No
  novelty baseline is learnt: novelty is part of feature set 5.0.
- **Preprocessing.** The existing version-aware encodings apply to 5.0 (`iforest-1.0`:
  windowed features as they are, the calendar as sine and cosine; `autoencoder-1.0`: `log1p`
  of the windowed features, then standard scaling). Completeness flags are never inputs.
  A model of another feature set refuses a window, and a 5.0 model refuses a per-event vector.
- **Bundle.** One bundle holds the network's pair, the role pairs
  (`detector_bundle_roles`, guarded by `guard_detector_bundle_role`), `feature_set` 5.0,
  the ranges and roles it was trained for (`scope`) and their SHA-256 (`scope_fingerprint`).
  The bundle id includes the role models and the fingerprint only when present, so earlier
  ids are unchanged. A network-level member may not be a role model. Activation switches
  the role models too: roles the new bundle lacks are retired.
- **Calibration (Step 2.23).** A bundle with role models accepts a fusion calibration
  measured with exactly its models: the network's families and each role model as
  `family@role` (`calibrated_models_of`). The provider checks the same mapping when it
  loads the bundle. A bundle without role models uses the earlier mapping unchanged.
- **Not built yet.** The live control job that measures that calibration from a
  network's stored windows, so a network's window decisions still reach `shadow` and
  never `enforcing`. Roles are assigned by the administrator only; the automatic
  suggestion is the console's (Step 2.25).
