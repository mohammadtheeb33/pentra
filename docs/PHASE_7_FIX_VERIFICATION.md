# ADIS Phase 7 fix verification

Date: 2026-10-12. Input: [PHASE_7_AUDIT.md](PHASE_7_AUDIT.md) (pre-fix evidence, kept
unchanged in its findings: 0 critical, 3 high, 7 medium, 9 low). This report covers the
blocking findings first, then the non-blocking ones that had a small, safe fix. Nothing
here retunes a model, and no locked test was read again: every locked test keeps its
single ledger read, and the fix of ADIS-P7-001 was judged on a **new, untouched holdout**.

## 1. Summary

| ID | Severity | Status after this stage |
|---|---|---|
| ADIS-P7-001 | HIGH | FIXED for host- and time-stamped data (`cp-fpr-v2`), verified on a fresh, untouched lab holdout; NOT APPLICABLE to NSL-KDD and CICIDS-2017 (no hosts or time) |
| ADIS-P7-002 | HIGH | OPEN after the owner-requested remediation: feature set 2.0, ADIS-LAB-v2 and new candidates met the lab bar but failed the pre-registered simulation and external bars ([remediation report](PHASE_7_REMEDIATION_REPORT.md)) |
| ADIS-P7-003 | HIGH | CLOSED by the owner-requested remediation: Playwright browser journeys, 7 of 7 pass against the real stack ([remediation report](PHASE_7_REMEDIATION_REPORT.md) §1) |
| ADIS-P7-012 | LOW | FIXED (search wildcards); the read-scoping half stays OPEN |
| ADIS-P7-019 | LOW | FIXED |
| ADIS-P7-004 to 011, 013 to 018 | MEDIUM/LOW | OPEN, unchanged (§4) |
| ADIS-P7-020 | LOW | NEW, found while verifying (§5); OPEN |

## 2. Fixed findings

### ADIS-P7-001 (HIGH): calibrated false-positive bound exceeded

**Root cause.** `cp-fpr-v1` computed a Clopper-Pearson bound with every benign
observation as an independent Bernoulli trial. Consecutive observations of one host are
strongly correlated (they share their 1- and 5-minute aggregation windows, so a benign
burst produces a run of high scores), which makes the effective sample size far smaller
than the row count. On the lab's VAL, 28,211 benign rows were treated as 28,211 trials;
there are only 480 host-hours. The bound was therefore far too tight, and the thresholds
it chose (0.365 / 0.398 / 0.449) let whole benign bursts through on TEST.

**Fix (smallest correct).** A new calibration version, `cp-fpr-v2`, computes the bound
over **independence units** instead of rows:

- `packages/calibration`: `LabelledScore.unit` (optional); when every sample names a unit
  (mixing is refused), each benign unit contributes one trial, its highest benign score,
  and a unit is a false positive when that score reaches the threshold. Thresholds are
  searched over unit maxima; `TierCalibration` records `benign_units` and
  `false_positive_units`; the result's version and the presence of unit counts must
  agree (validator); units are part of `dataset_sha256`. Row counts are still reported.
- `CalibrationRepository.labelled_anomalies` returns each sample's labelled host and its
  event's occurrence time; `ml.evaluation.calibration.compute_calibration` sets the unit
  to the host and UTC hour (`independence_unit`). Operator calibrations are now
  `cp-fpr-v2`.
- The immune engine reads only tier thresholds, so it needed no change; `cp-fpr-v1`
  calibrations already stored remain readable (see residual risk).

**Regression tests.** `tests/unit/calibration/test_units.py` (8): correlated rows cannot
buy a threshold that units do not support (150 units × 40 rows: v1 calibrates `isolate`,
v2 refuses it); a unit calibration equals one sample per unit at its highest score; too
few units calibrate nothing however many rows; mixed samples are refused; units change
the fingerprint; version and unit counts must agree; a unit is a host and a UTC hour
across time zones. `tests/integration/database/test_calibration.py::
test_an_operator_calibration_counts_each_host_hour_once` (PostgreSQL 17): the repository
returns host and time, the operator workflow stores a `cp-fpr-v2` candidate with 3 units
from 5 benign results, and the stored tiers round-trip. This also closes a coverage gap:
`labelled_anomalies` and `compute_calibration` had no test before.
`tests/unit/detection_evaluation/test_holdout.py` (3) covers the holdout's measurement.

**Re-evaluation.** TEST was read in Phase 7.2, so it cannot judge the fix
independently. `python -m ml.evaluation.detection.holdout`:

1. `freeze` (VAL only): rebuilt ADIS-LAB-v1 (checked against its Step 7.1 manifest),
   attached each saved VAL score to its unit, measured both versions and checked that
   `cp-fpr-v1` reproduces the frozen OP-C exactly. Freeze `d27b7ed9…`, written before any
   holdout data existed, with the holdout's configuration.
2. `test` (once, ledger `adis_lab_holdout_v1`): a new lab run (`p7-lab-holdout-v1`, seed
   8, the same simulator and 5 hosts, 2026-06-22 to 2026-06-30, right after ADIS-LAB-v1,
   61 attacks at ADIS-LAB-v1's rate), scored by the frozen Phase 7.2 artifacts (checksums
   verified) and the unchanged fusion policy; the first day only provides the statistical
   history.

Holdout (independent: ledger `first`; 55,536 rows from 2026-06-23, 49,882 benign rows in
840 benign host-hours, 56 attacks; scores `3ea83faf…`). A unit is a false positive when
any of its benign observations reaches the threshold; recall is per row, attacks are
counted detected when any of their rows is flagged.

| Calibration | Tier (target) | Threshold (VAL) | Benign units flagged | Benign rows flagged | Target met | Row recall | Attacks detected (median delay) |
|---|---|---|---|---|---|---|---|
| `cp-fpr-v1` | `rate_limit` (2 %) | 0.3646 | 347 / 840 = **41.3 %** | 1,121 = **2.25 %** | no | 0.975 | 56 / 56 (3.6 s) |
| `cp-fpr-v1` | `block` (1 %) | 0.3976 | 167 / 840 = **19.9 %** | 513 = **1.03 %** | no | 0.966 | 56 / 56 (6.8 s) |
| `cp-fpr-v1` | `isolate` (0.5 %) | 0.4488 | 65 / 840 = **7.7 %** | 218 = 0.44 % | units no, rows yes | 0.954 | 56 / 56 (9.3 s) |
| `cp-fpr-v2` | `rate_limit` (2 %) | 0.5852 | 6 / 840 = 0.71 % | 8 = 0.016 % | **yes** | 0.904 | 56 / 56 (20.5 s) |
| `cp-fpr-v2` | `block` (1 %) | 0.6179 | 2 / 840 = 0.24 % | 2 = 0.004 % | **yes** | 0.890 | 56 / 56 (22.9 s) |
| `cp-fpr-v2` | `isolate` (0.5 %) | none (480 VAL units cannot support 0.5 %) | 0 | 0 | yes (tier blocked) | 0 | not available |

On VAL, v2's bound counts 480 benign units: `rate_limit` 4 flagged (upper bound 1.90 %),
`block` 1 (0.98 %). The fresh data reproduces the original failure of `cp-fpr-v1` (row
targets exceeded for `rate_limit` and `block`; four in ten benign host-hours would have
been rate-limited at least once), and `cp-fpr-v2` stays within every target. The price is
detection speed and coverage: rows flagged drop by about 7 points and the median time to
the first flagged row of an attack (event time) rises from 3.6 s to 20.5 s at
`rate_limit` and from 6.8 s to 22.9 s at `block`; every attack is still
detected at `rate_limit` and `block`, and `isolate` needs about 600 labelled benign
host-hours before it can be calibrated at all.

The already-read lab TEST, re-measured with both frozen calibrations (**not independent**,
reported only for comparison): v1 flagged 245 / 115 / 51 of 480 benign units (51 %, 24 %,
11 %), v2 4 and 1 (0.83 %, 0.21 %), `isolate` none.

**Metric impact.** The Phase 7.2 detection metrics (OP-A, OP-B) are unchanged and remain
valid: no model, score or OP-B threshold changed. The OP-C rows of
[PHASE_7_DETECTION_EVALUATION.md](PHASE_7_DETECTION_EVALUATION.md) remain valid as a
measurement of `cp-fpr-v1`, which is now superseded. The 7.6 loop approved the frozen
`cp-fpr-v1` calibration; its MTTD and MTTR do not depend on the tier thresholds above
`rate_limit`'s band and are not re-stated. NSL-KDD and CICIDS-2017 rows have no host or
time, so a unit cannot be defined and `cp-fpr-v2` is NOT APPLICABLE there; their OP-C
results stay as recorded.

**Residual risk.** (1) Units of one host-hour assume that different hours are
independent; slow drifts longer than an hour are not covered. (2) Neither version covers
a shift of benign behavior between the labelled period and the period of use. (3) An
operator who approved a `cp-fpr-v1` calibration before this change keeps it until it is
retired; the immune engine does not refuse it.

### ADIS-P7-012 (LOW, search half): LIKE wildcards in operator search

**Root cause.** `/events` and `/threats` built `host_id ILIKE '%<search>%'` from the raw
text, so `_` and `%` acted as wildcards (`b_1` also matched `webx1`; `%` matched every
host). **Fix.** `host_id.icontains(search, autoescape=True)` in both routes
(`apps/operator_api/app.py`). **Regression test.**
`tests/integration/response_engine/test_phase7_operator_security.py::
test_a_search_matches_its_text_literally`, which fails on the old code
(`['web_1', 'webx1'] != ['web_1']`) and passes on the new. **Metric impact:** none.
Read scoping by role (the other half) stays OPEN.

### ADIS-P7-019 (LOW): strict mypy errors in Phase 5 tests

**Root cause.** `text()` query results are untyped under mypy 2.3.1 / SQLAlchemy 2.1.0.
**Fix.** Explicit annotations on the five results (`list[int]`, `datetime | None`,
`int`, `set[str]`) in three Phase 5 integration tests. **Regression test:** the strict
mypy run itself; the 89 immune-memory and calibration integration tests pass unchanged.

## 3. Open blocking findings

**ADIS-P7-002 (HIGH), detection transfer.** Root cause: feature set 1.0 (14 per-host
counts and rates) does not contain what separates the benign controls from attacks
(source locality, account and service context, destination role), and the fixed fusion
weights let a weak forest dilute the autoencoder (ADIS-P7-004). A correct fix needs new
features or models and then an evaluation on data nobody has seen. The public locked
tests have been read and no untouched public holdout exists here, and changing the
detectors and judging them on the lab holdout alone would only measure the simulator.
Re-tuning on the read tests would be exactly what the protocol forbids. Not fixed.

**ADIS-P7-003 (HIGH), Phase 6 browser journeys.** Needs a provisioned Supabase Auth
fixture and a Playwright suite (ADIS-P6-002). The frozen plan carries Phase 6's open
findings as limits that cannot be closed in Phase 7. Not fixed.

## 4. Open non-blocking findings

Unchanged and still open: P7-004 fusion weights, P7-005 response flood and learning
delay, P7-006 operator API body, rate and WebSocket limits, P7-007 audit retention GUC
and owner role, P7-008 throughput, P7-009 lab optimism, P7-010 cancelled-task
connections, P7-011 local harness credentials, P7-012 read scoping, P7-013 frontend
development advisories, P7-014 cut-off versus response bands, P7-015 live cursor, P7-016
uncommitted freezes, P7-017 autoencoder epoch cap, P7-018 fingerprint drift. Each needs a
design decision or exceeds a smallest fix; none is a safety bypass.

## 5. Full revalidation

After every fix, on 2026-10-12, against the disposable PostgreSQL 17, Kafka 3.9.1 and
Redis 7.4 (outputs under the git-ignored `.verification/p7-fix*`).

| Check | Result |
|---|---|
| Dataset integrity (`prepare --check`) | 9 of 9 manifests, quality audits and split manifests byte-identical |
| Leakage and protocol (`scripts/phase7_audit_checks.py`) | every section `ok`: one read per frozen candidate after its freeze, OP-B thresholds equal max-F1 on the saved validation scores, every report recomputes, lab partitions/cut-offs/embargo and label independence hold, 0 exact twins across public fit and validation partitions, safety defaults deny, and the new holdout check (one read, after its freeze, v1 equal to the frozen OP-C) |
| Validation evaluation | not re-run: no model, feature, fusion or OP-B rule changed; validation reports recompute identically from the saved scores |
| Locked tests | **not read again**; the ledger still shows one read per candidate. The fix was judged on the new holdout, read once (`adis_lab_holdout_v1`) |
| Simulation (7.3) | first full post-fix run: **failed by timeout** (all events not scored within the 180 s wait; the test ran 219 s, last in the suite after the fault and soak tests). Rerun alone: passed (118 s); full-suite rerun: passed (150 s). Every run: attacks 8 of 8, 0 high-impact starts, memory isolated; benign controls flagged 3 or 4 of 5 (ADIS-P7-002, run-to-run variation in the 7.3 report) |
| Reliability (7.4) | SMALL load, faults under traffic and a 60 s soak passed in both post-fix full runs: 0 loss, 0 duplicates; MEDIUM and LARGE not re-run (no pipeline code changed) |
| Security (7.5) | auth matrix, input validation and operator security tests pass (with the new literal-search test); secret scan: the same 19 triaged pattern hits as Step 7.5, nothing new |
| Final loop (7.6) | passed in both post-fix runs: MTTD mean 0.71 s and 0.69 s, MTTR mean 5.6 s and 5.9 s, recognition at the fourth incident, 0 lab controls at the end. Both runs reproduced ADIS-P7-018 (incident 1's fingerprint differs) |
| Phase 1–6 regressions | Phases 1–5, full chain and full system end-to-end suites pass; Phase 6 operator API integration tests pass |
| Unit | 4,564 passed, 2 skipped (POSIX-only) |
| Integration (Storage excluded) | 418 passed, 3 skipped (Supabase roles on plain PostgreSQL) |
| End-to-end, all suites | first run 23 passed, 1 failed (the timeout above), 2 skipped; full rerun **24 passed, 2 skipped** (MEDIUM/LARGE deselected) |
| Storage harness | not re-run (no Storage code changed); 10 passed earlier on 2026-10-12 |
| Static checks | `ruff check`, `ruff format --check` (670 files), strict `mypy` (607 files, **0 errors**), frontend typecheck, lint and 4 Vitest tests, `docker compose config`, `pip check`: pass. The frontend build was not re-run (no frontend change) |

Found while verifying (not in the audit):

| ID | Severity | Finding |
|---|---|---|
| ADIS-P7-020 | LOW | The 7.3 simulation test waits at most 180 s for its 3,390 events to be scored; it takes 118–150 s in normal runs, so a slow run (219 s) fails by timeout although no event is lost. The same happened to `test_faults_under_traffic` on 2026-10-13 during a machine-wide slowdown (it passed alone in 335 s). The budgets were not raised: a test is not relaxed to make a report green |

## 5a. After this report

At the owner's request (2026-10-12) a pre-registered remediation addressed the two open
high findings ([plan](PHASE_7_REMEDIATION_PLAN.md), [report](PHASE_7_REMEDIATION_REPORT.md)):
ADIS-P7-003 is closed; ADIS-P7-002 remains open on its pre-registered evidence. The
result block below is this stage's and is superseded by the remediation report's.

## 6. Result

```text
ADIS PHASE 7 FIX VERIFICATION
Critical remaining: 0
High remaining: 2 (ADIS-P7-002 detection transfer, ADIS-P7-003 Phase 6 browser journeys)
Leakage: NONE FOUND (session control UNVERIFIED on NSL-KDD and CICIDS-2017: no identifiers)
Locked Test: VALID (each read once, never reused; the fix was judged on a new untouched holdout, read once)
Metrics: REPRODUCIBLE
Reliability: PASS
Security: PASS (non-blocking hardening gaps P7-006, P7-007, P7-012 read scoping remain open)
Full E2E: PASS (24 passed, 2 skipped by selection; one earlier timeout recorded as ADIS-P7-020)
Full Tests: 5,006 passed / 0 failed / 7 skipped (unit, integration and end-to-end, final runs)
Phase 7: PARTIAL
Ready for Phase 8: NO
Report: docs/PHASE_7_FIX_VERIFICATION.md
```

Phase 7 cannot pass while two high findings are open, and neither can be closed inside
Phase 7's rules: P7-002 needs new detection work and a new, untouched evaluation, and
P7-003 is a Phase 6 limit the plan carries. The evaluation itself is sound and
reproducible, and the one guarantee the audit found broken (the calibrated
false-positive bound) now holds on data the system had never seen.
