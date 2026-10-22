# Phase 7 remediation report: ADIS-P7-002 and ADIS-P7-003

Date: 2026-10-12 to 2026-10-13. Plan: [PHASE_7_REMEDIATION_PLAN.md](PHASE_7_REMEDIATION_PLAN.md),
pre-registered on 2026-10-12 19:10 UTC (`ml/experiments/phase7r/preregistration.json`,
SHA-256 of the plan and of `tests/e2e/phase7/scenarios_v2.py`; both files are unchanged,
re-verified by `scripts/phase7_audit_checks.py`). Every result below is reported against
the bars fixed before any new feature, profile or model existed.

```text
ADIS-P7-003 (browser journeys):   CLOSED   7 of 7 journeys pass against the real stack
ADIS-P7-002 (detection transfer): OPEN     bar 1 FAILED (3 of 3 runs), bar 2 FAILED, bar 3 met
```

## 1. ADIS-P7-003: browser journeys

**Built.** Playwright 1.63.0 (pinned; the newer 1.64.0 was five days old) drives Chromium
against everything the console talks to, started by `tests/browser/stack.py`:

- the loopback Auth fixture (`apps/demo_auth.py`, now with several accounts, a
  configurable port and allowed origins; the single-account demo format still works),
  with a viewer and an analyst whose random passwords exist only in the git-ignored
  state directory;
- the operator API and the **response engine worker** (lab mode for one host, the
  simulated lab controller), on the disposable database, migrated and emptied, seeded
  with an event, an anomaly, a threat and an authoritative `rate_limit` decision;
- a production build of a copy of `frontend/`, so the developer's running `next dev`
  and `frontend/.next` are never touched.

**Result** (`cd frontend && npm run test:e2e`): 7 passed.

| Journey | What the browser proves |
|---|---|
| wrong password | refused with an alert; still on sign-in |
| sign in, pages, sign out | events (history), threats and responses show the seeded records; sign-out returns to sign-in and a protected page redirects there |
| empty and error states | a filter without matches shows "No records found"; an unreachable API shows "Unable to load data" with Retry |
| live stream | an event stored after the page opened appears over the WebSocket |
| viewer cannot approve | no Approve control for a pending `rate_limit`, and the API answers 403 to the viewer's token |
| analyst approves and rolls back | approval through the dialog; the worker executes it on the lab (`successful`); the analyst's rollback request is executed (`rolled_back`) |
| expired session | an expired session with an invalid refresh token returns to sign-in |

**Found while building it (fixed before anything ran).** The first stack run started
Alembic before isolating its configuration, and Alembic's settings read the developer's
`.env`, whose `SUPABASE_DB_URL` names the hosted Supabase project. The connection was
refused (`tenant/user ... not found`), so nothing reached it. The stack now pins
`SUPABASE_DB_URL` to `TEST_DATABASE_URL`, runs from a directory that holds no `.env`, and
refuses to start if one appears there. Windows also reserves 54306–54405, so the
fixture uses port 46321.

## 2. ADIS-P7-002: what was added

| Area | Addition |
|---|---|
| Features | **Feature set 2.0** (`packages/features`): 1.0 unchanged, plus `failed_logins_external_5m`, `failed_login_usernames_5m`, `login_failure_ratio_5m`, `external_connection_count_5m`, `external_inbound_ports_5m`, `external_bytes_sent_5m`, `unique_destination_ips_5m`; both extractors, equality-tested on random streams ([FEATURES.md](FEATURES.md#feature-set-20)) |
| Pipeline | `FEATURE_GENERATOR_FEATURE_SET` (default `1.0`); Isolation Forest and Autoencoder preprocessing, artifacts, training and the registry are version-aware; the statistical detector and `behavior/v1` fingerprints accept 2.0 vectors (same fingerprint for the same behavior) |
| Training data | Lab generator **operations profile** (opt-in; v1 generation byte-identical): monitoring, log shipping, web, nightly database batches, nightly rsync backups, weekday deployments with tool starts, weekly service restarts, morning shift logins. **ADIS-LAB-v2**: 298,990 vectors, 160 attacks; TRAIN 139,884, CAL 44,018, VAL 57,644, TEST 57,163 |
| Models | Autoencoder early stopping (at most 300 epochs, patience 20); fusion weights chosen on validation (ADIS-P7-004); dataset-native K-Means distance detector; signed-log forest variant |
| External data | **CSE-CIC-IDS2018**, nine processed files (2.83 GB, checksums in `ml/experiments/phase7r/cse_cic_ids2018_files.json`), parser with an explicit 77-column map to CICIDS-2017 |
| Evaluation | `ml/evaluation/detection/remediation.py` (freeze, single reads, own ledger); `tests/e2e/test_phase7r_simulation.py` (three runs = one read) |

## 3. ADIS-P7-002: results

### 3.1 Frozen candidates (validation only)

| Candidate | Chosen on VAL | VAL result |
|---|---|---|
| ADIS detectors, ADIS-LAB-v2 | fusion weights IF 0.1 / AE 0.8 / STAT 0.1; OP-B 0.7145; `cp-fpr-v2` `rate_limit` 0.7124, `block` 0.7733, `isolate` none | fused PR-AUC 0.998; AE stopped at epoch 50 (best 30) |
| Dataset-native, CICIDS-2017 | forest on raw features 0.3, AE 0.4, K-Means k=8 0.3; OP-B 0.3483 | fused ROC-AUC 0.927, PR-AUC 0.814 (AE alone 0.765); AE stopped at 279 (best 259) |

### 3.2 Bar 1: simulation set v2 through the live pipeline (FAILED)

Feature set 2.0 end to end, the frozen v2 models, chosen weights and cut-off; three runs
(`ml/experiments/phase7r/simulation/run-{1,2,3}.json`), identical outcomes:

| Kind | Result (each run) | Bar |
|---|---|---|
| attacks (8) | **8 of 8 detected**: slow SSH brute force, credential stuffing, lateral movement, outside scan, 1.2 GB upload, outbound internal scan, C2 beacon, attacker tools | ≥ 6 ✔ |
| in-profile operations (5) | **4 of 5 flagged**: nightly backup (max 0.768), deployment (0.821), database batch (0.931), service restart (0.737); shift logins not flagged (0.63) | ≤ 1 ✘ |
| out-of-profile (3) | 3 of 3 flagged (OS update, RDP, authorized scanner) | no bar |
| high-impact actions started | 0 | 0 ✔ |

### 3.3 Bar 2: CSE-CIC-IDS2018, never seen (FAILED)

8,247,888 flows (2,170,743 malicious; 59 repeated header lines and 36,307 non-finite rows
dropped by the pre-registered parsing rule). Fused **ROC-AUC 0.524** (bar ≥ 0.80),
PR-AUC 0.257. At the frozen OP-B: recall 0.368, precision 0.221, and **46.5 % of benign
flows flagged**. Per family at OP-B: FTP brute force, SlowHTTPTest, Slowloris and
LOIC-UDP 100 %; web brute force, XSS and SQL injection 76–79 %; infiltration 56 %; bot
50 %; HOIC 29 %; GoldenEye 24 %; Hulk 2.5 %; SSH brute force 0.4 %.

### 3.4 Bar 3 (informational): ADIS-LAB-v2 locked TEST (met)

Fused ROC-AUC 0.9995, PR-AUC 0.998; at OP-B precision 0.993, recall 0.989, F1 0.991,
FPR 0.05 % (ADIS-LAB-v1 at OP-B: F1 0.965). All 33 attacks detected at every operating
point. `cp-fpr-v2`: `rate_limit` flagged 6 of 480 benign host-hours (1.25 %, target 2 %),
`block` 2 (0.42 %, target 1 %); `isolate` stays uncalibrated. Single detectors at OP-B:
AE F1 0.994, IF 0.831, statistical 0.811.

### 3.5 Reading the results (after the fact, not a test)

- The added features and training data made attacks unmistakable (every attack, new
  kinds included, scored 0.86–0.96), but the models learned an operation **together
  with its host and hour**: backups happen on the file server around 02:00, database
  batches on the database server around 01:00. The simulation plays the same operations
  on fresh hosts at the time of the run; the Autoencoder (weight 0.8) scores them as new.
  An anomaly detector cannot know that an unfamiliar context is harmless.
- Models fitted on one network's normal traffic do not transfer to another network:
  half of the 2018 benign flows look anomalous to the 2017 candidate. ADIS is meant to
  learn the normal of the deployment it protects (a reviewed normal cohort), which
  this test deliberately did not allow.
- Both point the same way: closing P7-002 needs the deployment's own normal (operations
  in their real context) and the analyst's feedback (immune tolerance of confirmed false
  positives), measured on data of that deployment. A better feature set alone did not.

## 4. Status of related findings

| Finding | Status |
|---|---|
| ADIS-P7-003 | **CLOSED** (§1) |
| ADIS-P7-002 | **OPEN**: the pre-registered bars 1 and 2 failed; the attack side and the lab improved (§3) |
| ADIS-P7-004 fusion weights | addressed for the 2.0 candidates (validation-selected); the shipped default weights are unchanged |
| ADIS-P7-017 autoencoder epoch cap | both remediation autoencoders stopped early with the larger budget; the default `AE_*` budget is unchanged |
| ADIS-P7-001 `cp-fpr-v2` | holds again on the ADIS-LAB-v2 locked test (§3.4) |

Defaults stay safe and unchanged: feature set 1.0, fusion weights 0.4/0.4/0.2, DRY_RUN on,
lab mode off. Feature set 2.0 with the frozen weights is an opt-in configuration.

## 5. Verification

On 2026-10-13, against the disposable PostgreSQL 17, Kafka 3.9.1 and Redis 7.4 (outputs in
the git-ignored `.verification/p7r*`).

| Check | Result |
|---|---|
| Unit | 4,618 passed, 2 skipped (POSIX-only); 54 new tests (feature set 2.0, operations profile, remediation runner, Auth fixture, fingerprints) |
| Integration (Storage excluded) | 419 passed, 3 skipped (Supabase roles on plain PostgreSQL) |
| End-to-end, all suites | 24 passed, 5 skipped (MEDIUM/LARGE load not selected; the three simulation-v2 runs skip because their single pre-registered read is complete). A first full run during a machine-wide slowdown (every test 2–5 times slower) failed `test_faults_under_traffic` by its drain timeout; alone it passed in 335 s (drain 169 s), and the full rerun passed; recorded with ADIS-P7-020 |
| Browser journeys (Playwright) | 7 passed |
| Audit checks | every section `ok`, including the new `remediation` section: pre-registered files unchanged, both freezes after the registration, each of the three reads once, after its freeze |
| Static | `ruff check`, `ruff format --check` (680 files), strict `mypy` (616 files, 0 errors), frontend typecheck, lint (now including the Playwright specs) and 4 Vitest tests, `npm audit --omit=dev` 0, `docker compose config`, `pip check` |
| Dataset integrity | ADIS-LAB-v1 manifests still byte-identical after the generator and builder changes (`prepare --check`) |

Tests changed because "2.0" was their example of an unsupported version (now a real
version): the catalog test covers every set's functions; the preprocessing, fingerprint
and registry tests use "9.0" for an unknown set and add the case of a supported set the
data does not match (still refused). No assertion was relaxed.

## 6. Result

```text
ADIS PHASE 7 REMEDIATION
Critical remaining: 0
High remaining: 1 (ADIS-P7-002)
ADIS-P7-003: CLOSED (7/7 browser journeys)
ADIS-P7-002: OPEN (pre-registered bars 1 and 2 failed)
Leakage: NONE FOUND (every new read once, after its freeze)
Phase 7: PARTIAL
Ready for Phase 8: NO
```
