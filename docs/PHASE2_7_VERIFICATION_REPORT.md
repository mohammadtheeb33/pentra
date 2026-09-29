# Phase 2 Step 2.7 verification — Anomaly Fusion Engine

Date: 2026-09-27. Existing ADIS after completed Steps 2.3–2.6.

> **Erratum (2026-09-27, after the [Phase 2 audit](PHASE_2_AUDIT.md)).** The
> "Step 2.7: PASS / Phase 2 implementation: PASS" verdict below was incorrect. The
> default strict configuration stalled on every new host (statistical warm-up stopped
> the worker; ADIS-P2-001), a database outage during the statistical history read
> produced degraded results instead of retries (ADIS-P2-002), and the feature
> generator could under-count during backlogs (ADIS-P2-003); none of these paths was
> exercised by the tests reported here. They were fixed and verified against real
> services in the [pre-Phase-3 completion report](PRE_PHASE3_COMPLETION_REPORT.md),
> which supersedes this report's verdict. Component events have since moved from
> `adis.anomalies` to `adis.detector.scores` (ADIS-P2-012). The text below is kept
> unchanged as the record of what was claimed at the time.

## Result and scope

**Step 2.7: PASS. Phase 2 implementation: PASS.** The requested security-event-to-final-
anomaly path is implemented and locally verified. Phase 3 remains unstarted. These
statuses describe implementation and delivery correctness, not measured production
detection accuracy or hosted deployment readiness.

```text
Security Event
      ↓
Feature Extraction → canonical FeatureVector
      ↓
Isolation Forest + Autoencoder + Statistical Detector
      ↓
Versioned Fusion
      ↓
anomaly_results (committed authoritative evidence)
      ↓
adis.anomalies / detector.anomaly_fused v1
```

The existing extraction, model training, public detector results, registry and private
Storage are preserved. Fusion runs through `python -m apps.detector --fusion`, using
the shared worker lifecycle, an independent consumer group and health port 9107.
Independent IF, statistical and AE worker APIs remain available.

## Implemented behavior

- Central finite/nonnegative weights default to **0.4 IF / 0.4 AE / 0.2 statistical**.
  Their sum must equal 1 within absolute tolerance 1e-9. The positive weighted mean
  stays in 0..1 without score clipping. Input scores reject NaN/infinity, booleans,
  strings, negative/out-of-range values, wrong lineage/schema and wrong model versions.
- **Strict mode is default.** All three detectors must supply valid available scores.
  Opt-in degraded mode renormalizes available positive weights, records missing scores
  as null, and includes `degraded`, missing detector names/reasons and effective weights.
  Statistical warm-up is abstention. No positively weighted available detector fails.
- Bounded reason codes identify high contributors, multi-model agreement and degradation.
  Confidence is omitted; its reserved database column remains null. Neither the score
  nor agreement is presented as a scientific attack probability.
- A policy revision plus full SHA-256 covers algorithm, configured weights, degraded
  behavior and reason threshold. Exact trained-model registry identities and statistical
  algorithm/policy/baseline fingerprints are retained alongside component result snapshots.
- Final UUIDv5 and database uniqueness identify `(feature_vector_id, fusion_version)`.
  **First committed result wins.** Model changes, history changes and degraded recovery
  do not rewrite saved evidence. Deliberate rescoring uses a new policy revision/replay.
- The final result is committed before publishing its original saved envelope. Broker
  acknowledgement is followed by a committed delivery receipt, then input offset commit.
  Each poll, including idle polls, recovers a bounded set of pending rows across policy
  revisions. Thus pending delivery does not depend solely on input-topic retention.
- Database/Kafka outages retry with backoff and interruptible shutdown. Invalid input
  uses existing DLQ acknowledgement semantics. Model/integrity/programming failures
  stop uncommitted; they do not dead-letter valid telemetry or fabricate normal scores.

Alembic migration **`d8f7a6b5c4e3`** follows `c29a471f0d62` and creates private
`adis.anomaly_results`: complete result evidence, score/JSON constraints, source-vector
and source-event foreign keys, RLS, unique logical identity and an immutable-evidence
trigger. Only the one-time delivery receipt is mutable. Host/time, creation-time BRIN
and partial pending-delivery indexes serve current operations. Supabase-platform
migrations and model Storage layout are unchanged.

## Executed verification

Windows checks used the existing Python 3.12.0 environment, PyTorch 2.14.0+cpu and
existing dependencies. Service tests set `ADIS_REQUIRE_SERVICES=1`; unavailable required
infrastructure was not silently skipped. Synthetic fixtures are labeled as such.

| Check | Result |
|---|---|
| Before-edit full unit baseline | 2,353 passed, 2 unchanged POSIX-only Windows skips; 53.53 s |
| Full unit regression | **2,472 passed**, 2 unchanged POSIX-only Windows skips; 67.56 s |
| Full PostgreSQL/Kafka/Redis integration excluding Storage | **118 passed**, 3 Supabase-only role checks skipped, 8 Storage tests deselected; 109.55 s |
| Supabase database suite, transaction-pooler-safe configuration, after race correction | **95 passed**, 0 skipped; 70.85 s |
| Full real private Supabase Storage suite | **8 passed**, 0 skipped; 48.64 s |
| Phase 1 end-to-end outage/recovery regression | **1 passed**, 0 skipped; 82.34 s |
| Focused fusion unit suite | **87 passed**, 0 skipped; 7.40 s |
| Final affected database + complete Phase 2 Kafka integration | **7 passed**, 0 skipped; 15.11 s |
| Focused Supabase anomaly persistence suite after race correction | **6 passed**, 0 skipped; 9.15 s |
| Final focused fusion/schema/log regression | **281 passed**, 0 skipped; 10.38 s |

Rows overlap. Distinct totals are **129 integration tests** and **2,602 passing tests
overall** (2,472 unit + 129 integration + 1 end-to-end), with two unchanged POSIX-only
Windows unit skips.
The three role checks skipped on ordinary PostgreSQL run against real Supabase roles.
No failing test was disabled or converted to a skip.

| Tooling check | Result |
|---|---|
| `python -m ruff check .` | PASS |
| `python -m ruff format --check .` | PASS — 365 files |
| `python -m mypy` | PASS — 336 source files under strict configuration |
| `python -m pip check` | PASS — no broken requirements |
| `docker compose config --quiet` | PASS |
| `python -m apps.detector --help` | PASS — fusion plus preserved mutually exclusive standalone choices |
| Linux CPU final-source smoke | PASS — non-root UID 10001, network disabled, read-only final workspace mount; expected score 0.5 and versioned final envelope |

The Linux smoke reused the Step 2.6 CPU runtime image with the final workspace mounted
read-only; no new image build or deployment is claimed. There are no new dependencies.
Full PostgreSQL integration includes existing migration round trips and Alembic drift
checks; the offline DDL test verifies exact migration/model columns, constraints and
indexes. Supabase role tests include the new anomaly table.

The full unit/ordinary integration suites preceded the final unique-conflict fix;
affected persistence and complete Phase 2 integration were rerun afterward. Final
focused unit/schema/log checks and lint/type checks were also rerun after hardening.

## Complete Phase 2 integration evidence

`tests/integration/detector/test_fusion.py` uses real Kafka and PostgreSQL, real
feature-generator and fusion service loops, real canonical extraction, real fitted
IF/AE inference and the actual SQL-backed statistical baseline. The model versions
are trained from persisted synthetic normal history and explicitly activated through
the existing registry. This test uses its existing in-memory artifact adapter; real
private Supabase Storage is verified separately by the complete Storage suite.

The test publishes a canonical security event on `adis.security.events`. It verifies:

- The real feature worker emits and persists the same canonical vector identity.
- The final envelope preserves the source event, feature-vector ID, host routing key
  and trace ID; event type/version distinguish it from independent component outputs.
- Each component score equals direct inference through its existing implementation.
- IF/AE registry UUIDs and statistical algorithm identity match the actual runtimes.
- Effective weights equal the configured policy and the final score equals the
  weighted formula. Fusion policy version and non-degraded status are correct.
- PostgreSQL contains the same complete final payload and an acknowledged delivery
  receipt, linked to the feature/source event.
- Replaying the same feature under a different transport trace retains the original
  stored evidence and produces one logical row, without another normal publication.

## Additional invariants tested

- Default formula, boundary scores, randomized nonnegative normalized weights, invalid
  sums/negative/non-finite weights, and content-derived policy identity.
- Agreement/disagreement reason codes, disabled weight behavior, all one/two/three-
  missing-detector combinations, strict refusal, degraded renormalization, and explicit
  statistical warm-up with retained explanation metadata.
- Rejection of every detector's malformed score, wrong source/vector/host/schema/model
  version, corrupt history and invalid returned result even when degradation is enabled.
- Startup distinguishes unavailable artifacts from corruption/incompatibility/version
  pin mismatch. Database readiness remains mandatory and groups cannot compete with
  independent component consumers.
- Saved output precedes publication; input commits follow delivery receipt. Crashes
  before publication and after broker acknowledgement leave recoverable pending rows.
  Retries/restarts reproduce the original envelope without rerunning inference.
- Idle recovery publishes an older policy result without a new input event. A receipt
  database outage retries the receipt without republishing in the same attempt. Kafka
  recovery does not rescore or commit early; shutdown preserves pending work/offsets.
- Invalid input follows the existing DLQ path. Model failures do not send valid input
  to DLQ. No successful result is emitted when required evidence is unavailable.
- Real database tests verify atomic fields, immutable evidence/receipt, nine concurrent
  writers returning the same first committed result, a new revision permitting deliberate
  rescoring, conflicting-input refusal, waiting for feature commit, source foreign keys,
  and rollback leaving no partial row after a rejected insert.
- Existing IF, AE, statistical, registry, canonical feature, ingestion, Kafka, Redis,
  private Storage and Phase 1 outage/recovery regressions remain covered.

## Issues found and corrected

The Supabase concurrency run exposed a real insert race: targeting only the composite
feature/policy unique constraint could still fail against the simultaneous deterministic
primary-key constraint (`SQLSTATE 23505`). The insert now uses `ON CONFLICT DO NOTHING`
without a single arbiter target, then reads/validates the authoritative winner. The
regression uses nine concurrent writers and waits for all transactions to finish.

Other development fixes included a missing import in pending-row recovery, raw-score
validation avoiding Pydantic serializer warnings before rejecting invalid values,
standard floating-point test tolerance, correct typed Kafka topic fixtures, and test
cleanup that waits for both workers even when one fails. Lint/type diagnostics were
resolved. No tests were weakened to hide a delivery or score failure.

## Environment, limits and work before Phase 3

Verification used disposable PostgreSQL 17 (:55432), Supabase PostgreSQL
`supabase/postgres:17.6.1.177` (:55433), Kafka 3.9.1 (:9092), Redis 7.4
(:6379/database 15), and official private Storage through the existing disposable
test harness. The Supabase run exercises the transaction-pooler-safe application code
against real Supabase PostgreSQL; it does not launch a Supavisor proxy.

No hosted credentials were used or printed; no hosted migration, production model
activation, deployment, commit or push was performed. Remote CI has not run because
the repository still has no first commit. GNU make is unavailable; equivalent direct
commands were executed.

No implementation blocker remains for beginning the next authorized phase. Operational
work still includes representative labeled evaluation of detectors/weights/thresholds,
reviewed normal-data cohorts and activation, hosted migration/Storage rollout, production
capacity/drift testing, least-privilege database roles and retention/replay procedures.
Sparse hosts require an explicit strict-versus-degraded decision. Kafka output is at
least once, so downstream consumers must deduplicate final IDs. Pending recovery needs
a running worker; immutable results require a new policy revision for deliberate rescoring.
These limitations are documented, not converted into invented confidence or accuracy.

Phase 3 clustering, immune memory, DQN, response integration, blocking/isolation and
honeypots were not started.

## File inventory

22 added files:

- `apps/detector/fusion.py`
- `apps/detector/fusion_metrics.py`
- `apps/detector/fusion_pipeline.py`
- `apps/detector/fusion_service.py`
- `docs/FUSION.md`
- `docs/PHASE2_7_VERIFICATION_REPORT.md`
- `packages/database/migrations/versions/20260927_0300_d8f7a6b5c4e3_anomaly_results.py`
- `packages/database/models/anomaly_results.py`
- `packages/database/repositories/anomaly_results.py`
- `packages/fusion/__init__.py`
- `packages/fusion/contracts.py`
- `packages/fusion/engine.py`
- `packages/fusion/errors.py`
- `packages/fusion/policy.py`
- `packages/fusion/storage.py`
- `tests/integration/database/test_anomaly_results.py`
- `tests/integration/detector/test_fusion.py`
- `tests/unit/fusion/__init__.py`
- `tests/unit/fusion/helpers.py`
- `tests/unit/fusion/test_engine.py`
- `tests/unit/fusion/test_runtime.py`
- `tests/unit/fusion/test_service.py`

18 modified files:

- `.env.example`
- `Makefile`
- `README.md`
- `apps/detector/__main__.py`
- `apps/detector/metrics.py`
- `apps/detector/service.py`
- `apps/detector/settings.py`
- `docs/ARCHITECTURE.md`
- `docs/AUTOENCODER.md`
- `docs/DATA_MODEL.md`
- `docs/DEVELOPMENT.md`
- `docs/IMPLEMENTATION_STATUS.md`
- `packages/config/__init__.py`
- `packages/config/sections.py`
- `packages/database/models/__init__.py`
- `tests/integration/database/conftest.py`
- `tests/integration/database/test_supabase_roles.py`
- `tests/unit/database/test_schema_migration.py`

Inventory compares source content with the 371-file pre-edit hash snapshot because
the repository has no first commit. No source files were deleted. Ignored verification
scripts and temporary service artifacts are excluded.
