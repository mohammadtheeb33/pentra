# Phase 2 Step 2.4 verification — Model Registry

Date: 2026-09-27. Repository: existing ADIS after completed Step 2.3.

## Result

Implemented one generic authoritative registry with private Supabase artifacts,
immutable/traceable versions, explicit candidate promotion, safe single-active-family
selection, rollback, compatibility/integrity checks and an atomic lifecycle journal.
Isolation Forest training and default detector startup now use it. Step 2.3 local APIs
remain intact; local CLI workflows require explicit `--local-only` / `--local-artifact`.
No Step 2.5, Autoencoder, DQN, fusion or response actions were implemented.

Actual lifecycle: **Training → Candidate → Active → Retired**. Training/candidate may
fail; a previously validated retired version may be explicitly reactivated. Training
never auto-activates. The partial unique index allows zero active versions, but never
two active versions in a family. A worker with no matching active version fails startup.

Actual loading flow: **Detector → registry active family/name → private Storage artifact
→ independent whole-artifact SHA-256 → schema/dependency/metadata validation → strict
Isolation Forest loader → cached model → existing canonical feature vector → inference**.
Worker restart applies promotion/rollback; existing workers keep their startup model and
emit its registry UUID. This step does not implement fleet hot reload.

## Executed checks

Commands used the existing Windows `.venv`, Python 3.12.0. Numeric dependencies remain
NumPy 2.5.3, sklearn 1.9.1, SciPy 1.18.1 and skops 0.15.0. No new Python dependency was
needed. Test artifacts were fitted from existing synthetic feature fixtures and persisted
test telemetry; they are not production models or evidence of detection accuracy.

All external-service suites used `ADIS_REQUIRE_SERVICES=1`. The ordinary integration
run excludes the `storage` marker intentionally; its tests run separately against the
official Storage service. Missing required services fail rather than silently skip.

| Check | Passed | Failed | Skipped / deselected | Result |
|---|---:|---:|---|---|
| Before-edit full unit baseline | 2,124 | 0 | 2 POSIX-only tests | PASS, 48.34 s |
| Final `python -m pytest tests/unit -q --tb=short` | 2,172 | 0 | 2 POSIX-only tests | PASS, 47.10 s |
| Full plain PostgreSQL/Kafka/Redis integration, `-m "not storage"` | 97 | 0 | 3 Supabase-only role tests; 7 Storage tests deselected | PASS, 79.90 s |
| Final database suite on Supabase Postgres with `DB_TRANSACTION_POOLER=true` | 77 | 0 | 0 | PASS, 46.33 s |
| `python scripts/storage_test.py tests/integration/storage -q --tb=short` | 7 | 0 | 0 | PASS, 21.11 s |
| Phase 1 end-to-end outage/recovery suite with `TEST_E2E=1` | 1 | 0 | 0 | PASS, 82.90 s |

The three role tests skipped on plain PostgreSQL all pass on Supabase. The two unit
skips are pre-existing Windows limitations in POSIX permission checks. Repeated suites
overlap: the final integration coverage is 107 distinct tests (97 ordinary passes,
3 Supabase role checks, 7 Storage checks), not the sum of all integration rows.
Final distinct passing coverage is **2,280 tests**: 2,172 unit, 107 integration and
1 end-to-end. Two POSIX-only unit checks remain unexecuted on Windows.

The Supabase database suite also passed in direct/session configuration before the last
two registry cases were added (75 tests, 28.44 s). All final database cases ran through
the pooler-safe configuration above. This exercises the application's NullPool/prepared
statement path against Supabase PostgreSQL; no actual Supavisor proxy was started.

| Project check | Result |
|---|---|
| `python -m ruff check .` | PASS |
| `python -m ruff format --check .` | PASS — 299 files |
| `python -m mypy` | PASS — 277 source files, strict configuration |
| `python -m mypy scripts/storage_test.py` | PASS — test harness separately checked |
| `python -m pip check` | PASS — no broken requirements |
| `docker compose config --quiet` | PASS |
| Storage compose configuration (`--env-file .verification/storage-test.env ... config --quiet`) | PASS |
| Registry and detector `--help` | PASS |
| Alembic upgrade, downgrade/upgrade, `alembic check`, offline migration/ORM equality | PASS in the database/unit suites; no drift |

Initial diagnostics were fixed before the clean checks. The real Storage test exposed
`KeyAlreadyExists` in Storage v1.74.0's duplicate-upload response; the adapter now handles
it alongside older codes. A retry test was corrected to retain exact serialized bytes:
re-serializing the same estimator need not produce an identical archive. Configuration
documentation tests first failed while their new variable descriptions were pending;
the final full unit run passes. No failures were converted to skipped tests.

## Real infrastructure and deployment scope

Verified on disposable PostgreSQL 17 (:55432), Supabase PostgreSQL
`supabase/postgres:17.6.1.177` (:55433), Kafka 3.9.1 (:9092), Redis 7.4 (:6379/database 15)
and official `supabase/storage-api:v1.74.0` behind a loopback gateway (:55434).
`scripts/storage_test.py` generates random, short-lived test credentials and prepares
only the explicitly named disposable compose database. Its private artifacts and Storage
containers are removed afterward. Hosted Supabase credentials were not used or printed.

The hosted service-role key was absent. No hosted bucket, migration, model activation,
production deployment, commit or push was performed. Hosted rollout requires applying
the two migrations, configuring the backend key and reviewing/promoting an actual trained
candidate. GitHub CI is updated but has not run remotely; this repository still has no
first commit. GNU make is unavailable, so checks used equivalent direct commands.

## What the tests establish

- Exact registration/retrieval/listing, duplicate identity refusal and candidate creation
  without activation; metrics freeze at candidate and parameters freeze at artifact seal.
- Explicit retirement and rollback preserve version IDs and committed audit evidence.
- Four simultaneous activations across different model names, repeated three times,
  leave one active family version. A direct SQL attempt is independently rejected by
  the partial unique index.
- Database triggers reject identity/artifact/parameter/evaluation replacement and audit
  edits/deletion. Injecting a database error after retirement rolls back both model state
  changes and journal writes, preserving the prior deployment.
- Missing/corrupted artifacts, incompatible schemas/preprocessing, runtime compatibility
  changes, invalid transitions and unsupported families fail explicitly. Storage outage
  does not seal or promote a version. Identical orphan-upload retries are recoverable.
- Real fitted Isolation Forest artifacts load through the registry with exact scoring
  equivalence and registry identity on inference output. Real Kafka processing works
  both through the registry and the retained local artifact path.
- Real Supabase Storage rejects overwrite, reports missing objects, denies anonymous,
  anon and authenticated access, and stores/downloads actual model bundles privately.
- Default training CLI creates a candidate; backend activation selects it; legacy local
  import creates a separate candidate without changing the active version.
- Earlier feature, training, inference, ingestion, database, Kafka, Redis and service
  tests remain passing. The original local-training CLI test now explicitly passes
  `--local-only`, reflecting the documented default registry workflow.

## Migrations

1. `packages/database/migrations/versions/20260927_0100_c29a471f0d62_model_registry.py`
   follows `8d71974ea3aa`, adding only `adis.model_versions` and
   `adis.model_version_events`, their constraints/indexes/RLS and immutability triggers.
   Existing agent/event/feature tables are preserved. Downgrade removes the new registry
   tables/history only; export that history before a non-test downgrade.
2. `supabase/migrations/20260927010000_private_model_artifacts.sql` provisions private
   `adis-models` and restrictive backend-only policies. It fails on an existing public
   bucket. It does not create or replace Supabase's platform schema. Applied successfully
   as the local platform administrator against the actual Storage schema.

Deploy platform SQL first, Alembic second, services last. The runtime intentionally
refuses missing/public/inaccessible buckets and unapproved or incompatible models.

## Files added

24 files:

- `docs/MODEL_REGISTRY.md`
- `docs/PHASE2_4_VERIFICATION_REPORT.md`
- `infrastructure/docker/storage-test-nginx.conf`
- `infrastructure/docker/storage-test.compose.yml`
- `ml/training/registered.py`
- `packages/database/migrations/versions/20260927_0100_c29a471f0d62_model_registry.py`
- `packages/database/models/model_versions.py`
- `packages/database/repositories/model_versions.py`
- `packages/model_registry/__init__.py`
- `packages/model_registry/__main__.py`
- `packages/model_registry/bootstrap.py`
- `packages/model_registry/domain.py`
- `packages/model_registry/errors.py`
- `packages/model_registry/isolation_forest.py`
- `packages/model_registry/service.py`
- `packages/model_registry/storage.py`
- `scripts/storage_test.py`
- `supabase/migrations/20260927010000_private_model_artifacts.sql`
- `tests/integration/database/test_model_registry.py`
- `tests/integration/storage/conftest.py`
- `tests/integration/storage/test_private_artifacts.py`
- `tests/unit/model_registry/__init__.py`
- `tests/unit/model_registry/helpers.py`
- `tests/unit/model_registry/test_storage.py`

## Files modified

23 files:

- `.env.example`
- `.github/workflows/ci.yml`
- `Makefile`
- `README.md`
- `apps/detector/__main__.py`
- `apps/detector/runtime.py`
- `apps/detector/service.py`
- `docs/ARCHITECTURE.md`
- `docs/DATA_MODEL.md`
- `docs/DEVELOPMENT.md`
- `docs/IMPLEMENTATION_STATUS.md`
- `docs/ISOLATION_FOREST.md`
- `ml/training/__main__.py`
- `packages/config/__init__.py`
- `packages/config/sections.py`
- `packages/database/models/__init__.py`
- `packages/detection/result.py`
- `pyproject.toml`
- `tests/integration/database/conftest.py`
- `tests/integration/database/test_feature_training.py`
- `tests/integration/database/test_supabase_roles.py`
- `tests/integration/detector/test_detector.py`
- `tests/unit/database/test_schema_migration.py`

No existing files were deleted. Inventories compare file hashes with the pre-Step-2.4
snapshot because the pre-existing repository has no Git baseline commit. Ignored local
verification scripts, test credentials, logs and fitted artifacts are excluded.

## Limits retained deliberately

The registry checksum detects Storage-only tampering, not a simultaneous compromise of
both authorities. Artifact signing, immutable provider object-lock, environment lockfiles,
orphan cleanup, fleet hot reload, a human approval UI and representative labeled-data
evaluation are outside this step. Backend actor/reason are audit attribution, not a new
authentication system. Private data remains subject to the project's existing backend
database-role limitations. No future model family or Step 2.5 work was started.

Operational semantics and recovery instructions: [MODEL_REGISTRY.md](MODEL_REGISTRY.md).
