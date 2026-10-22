# ADIS Phase 7 audit

Date: 2026-10-05 to 2026-10-12. Scope: Steps 7.0 to 7.6 of Phase 7 (testing, evaluation, validation
and system assurance) at the working tree on commit `33212e8` (Phase 6 and Phase 7
changes uncommitted). This report is pre-fix evidence; fixes are recorded in
[PHASE_7_FIX_VERIFICATION.md](PHASE_7_FIX_VERIFICATION.md).

**Independence.** The audit was performed in the same working session that produced
Phase 7, so it is not organizationally independent. To compensate it trusts no Phase 7
report: every claim below was re-derived from code, saved artifacts, the ledger or a fresh
run (`scripts/phase7_audit_checks.py`, `prepare --check`, `recompute`, a fresh fault
run, a fresh secret scan, the full suites). Where a claim could not be re-derived it says
so.

## 1. Verdict

```text
Critical: 0
High: 3 (ADIS-P7-001 calibration guarantee, ADIS-P7-002 detection transfer, ADIS-P7-003 Phase 6 browser journeys)
Medium: 7
Low: 9
Leakage found: NO (session control UNVERIFIED on the public datasets: no identifiers exist)
Locked test reused or tuned on: NO (one read per frozen candidate)
Metrics reproducible: YES (every report recomputes from saved scores)
Safety bypass found: NO
Phase 7 (pre-fix): PARTIAL
Ready for Phase 8: NO
```

No step failed its gate, and the evaluation is methodologically sound: leakage, tuning on
the test, reproducibility and safety were each re-derived independently and hold. The
system nevertheless does not deliver two things the phase set out to measure: a
calibrated false-positive guarantee (P7-001) and detection that holds outside the lab
simulator (P7-002), and the operator UI's browser journeys remain unverified (P7-003).

## 2. Critical questions

| # | Question | Answer | How it was checked |
|---|---|---|---|
| 1 | Was the locked test untouched until decisions were frozen? | **Yes** for model outputs: each ledger has exactly `read_started` then `evaluated`, started after its freeze. The test partitions were *profiled* in Step 7.1 (class counts, duplicate overlap, no model applied). The order is evidenced by the ledger and file times only: nothing was committed between freeze and read | `phase7_audit_checks.py` (ledger), code of `runner.locked_test_*` (the ledger entry is written immediately before test data is parsed) |
| 2 | Was preprocessing fit only on permitted data? | **Yes**: forest without scaling; ADIS AE scaler on normal TRAIN; native vocabularies and scalers on FIT; AE thresholds on CAL (lab, CICIDS-2017) or VAL normal rows (NSL-KDD) | code review of `native.py`, `ml/training/autoencoder.py`; unit test `test_preprocessing_is_fitted_on_its_partition_only` |
| 3 | Were labels excluded from features? | **Yes**: lab telemetry carries only `simulated` and the run id; stored vectors recompute from events alone; parsers keep labels and difficulty in separate arrays | audit script (`vectors_from_events_only`, `telemetry_carries_no_label`), ingestion tests |
| 4 | Was session/group leakage prevented where possible? | **Yes** for the lab (attack groups, embargo, cut-offs re-verified); exact-duplicate groups never span fit and validation/calibration on NSL-KDD and CICIDS-2017 (0 overlap re-measured); session control **UNVERIFIED** for the public datasets (no identifiers exist) | audit script (`lab`, `public`) |
| 5 | Were thresholds tuned without the locked test? | **Yes**: every OP-B threshold equals max-F1 recomputed from the saved validation scores | audit script (`thresholds`) |
| 6 | Are metrics reproducible from saved artifacts? | **Yes**: every validation and test report recomputes identically | audit script (`recompute`) |
| 7 | Are false positives and negatives reported honestly? | **Yes**, including the unfavorable results (CICIDS-2017 fusion recall 0.28, port scans 0; all five benign simulation controls flagged; OP-C bounds exceeded) | report review against `test.json` and `results.json` |
| 8 | Do response-safety tests exercise backend controls? | **Yes**: the real engine, gate and PostgreSQL; HTTP calls bypass the UI; the 7.3 run counted 0 high-impact starts among 995 responses | `tests/integration/response_engine`, operator security test, simulation results |
| 9 | Did failure injection prove no silent loss and no double execution? | **Yes** for the faults injected: Kafka, PostgreSQL and Redis stops and every worker killed under traffic, 0 loss and 0 duplicates at every stage; crash windows covered by dedicated tests | reliability reports, fresh PostgreSQL-only run (0 loss, 0 leaked resources) |
| 10 | Are MTTD and MTTR definitions consistent? | **Yes**: defined once (plan §4.3) and applied by `test_phase7_final.py`; event-time detection delay is reported under its own name | code review |
| 11 | Are production-readiness claims supported? | **No claim is made**; reports state that lab results describe the simulator and that local throughput is a single-process lower bound | report review |
| 12 | Are critical skips hidden? | **No**: 2 POSIX-only unit skips, 3 Supabase-role integration skips on plain PostgreSQL, Phase 6 browser journeys UNVERIFIED, public datasets' statistical detector NOT APPLICABLE; each is stated | suite outputs |

## 3. Reproduction

Everything below ran on 2026-10-05 and 2026-10-12 on Windows 11, Python 3.12, against
the disposable Docker services (`docker compose --profile test up -d --wait kafka
postgres-test redis`); the public copies come from `ADIS_PUBLIC_DATASETS_DIR`.

| Check | Command | Result |
|---|---|---|
| Ledger, thresholds, recompute, lab partitions and labels, public overlaps, safety defaults | `python scripts/phase7_audit_checks.py --out ml/experiments/phase7/audit/checks.json` | every section `ok` (exit 0) |
| Dataset manifests and splits | `python -m ml.datasets.benchmarks prepare --check` | identical to the Step 7.1 manifests |
| Reports from saved scores | `python -m ml.evaluation.detection recompute --dataset D --of validate|test` | identical for all three datasets |
| Secret scan | `python scripts/phase7_secret_scan.py` | no secret in tracked or untracked source; local harness credentials under the git-ignored `.verification/` (P7-011) |
| Safety suite | `pytest` on the Phase 4 safety, operator security and auth-matrix tests | 381 passed |
| Full suites | unit, integration, Storage harness, all end-to-end ([PHASE_7_FINAL_EVALUATION.md](PHASE_7_FINAL_EVALUATION.md) §3) | 4,552 / 416 / 10 / 24 passed; skips listed there |
| Fault run | `PHASE7_FAULTS=postgres pytest tests/e2e/test_phase7_reliability.py -k faults` | 0 loss, 0 duplicates, no leaked connection |
| Static checks | `ruff check`, `ruff format --check`, `mypy`, frontend `typecheck`/`lint`/`test`/`build`, `npm audit --omit=dev` | clean except 5 mypy errors (P7-019) |

Not reproduced: the hosted Supabase project, a real lab network, browser journeys.

## 4. Findings

Severity: CRITICAL (safety or integrity broken), HIGH (a phase objective or a stated
guarantee does not hold), MEDIUM (a weakness with a bounded impact), LOW (hygiene,
latent or documentation).

| ID | Severity | Area | Finding | Evidence |
|---|---|---|---|---|
| ADIS-P7-001 | HIGH | Calibration (Phase 4 interlock) | `cp-fpr-v1` promises, per response tier, a 95 % upper bound on the false-positive rate. On every locked test the realized FPR exceeds the target: lab 3.04 / 1.42 / 0.70 % against 2 / 1 / 0.5 %; NSL-KDD 2.54 / 1.44 / 0.73 %; CICIDS-2017 4.13 / 3.05 / 1.56 %. The Clopper-Pearson bound treats every benign vector as an independent sample, but consecutive vectors of one host share their windows (strongly correlated), and benign behaviour shifts between periods. A calibration that authorizes an automatic `rate_limit` therefore overstates its guarantee | `docs/PHASE_7_DETECTION_EVALUATION.md` §7, `test.json` of each dataset |
| ADIS-P7-002 | HIGH | Detection quality | Feature set 1.0 cannot separate common benign bursts from attacks: all five benign simulation controls were flagged (2 GB internal backup, deployment fan-out, database workload, shift-start logins, a service restart at the cut-off). On public traffic the fused detector at its validation operating point recalls 0.28 of CICIDS-2017 test attacks (port scans 0, web attacks 0.003, bot 0.02). Lab precision (0.991) does not transfer | 7.3 `results.json`; 7.2 CICIDS-2017 `test.json` |
| ADIS-P7-003 | HIGH | Phase 6 (carried) | No provisioned Supabase browser fixture or Playwright suite: login, live stream and UI approval journeys remain UNVERIFIED (ADIS-P6-002, still open) | Phase 6 audit; no Playwright tests in the repository |
| ADIS-P7-004 | MEDIUM | Fusion | Fixed weights (0.4 / 0.4 / 0.2, renormalized to 0.5 / 0.5 without history) let a weak forest pull down a strong autoencoder: at OP-B the autoencoder alone has a higher F1 on all three datasets (CICIDS-2017 0.822 against 0.405) | 7.2 §7 |
| ADIS-P7-005 | MEDIUM | Phase 3/4/5 | One threat yields one rule decision and one response per anomaly: S-01 alone created 141 `block` responses. Under a lab configuration each waits for an approval (only one can execute), and memory does not learn a resolved threat until every one of them finishes (approval TTL 3,600 s by default) unless an operator rejects them one by one (seen in the 7.6 loop) | 7.3 §3; 7.6 §4 |
| ADIS-P7-006 | MEDIUM | Operator API | No request body size limit (the body is read whole before validation), no request rate limit (ADIS-P6-005) and no cap on concurrent WebSocket streams per subject (each polls PostgreSQL every 2 s) | `apps/operator_api/app.py`; 7.5 §10 |
| ADIS-P7-007 | MEDIUM | Audit integrity | The audit log's delete/truncate guard yields to any session that sets `adis.audit_retention = 'on'`; services connect as the table owner (no least-privilege role, OD-11). Probe: a rolled-back transaction truncated the test journal | 7.5 §8 |
| ADIS-P7-008 | MEDIUM | Performance | Fusion is the pipeline's bottleneck: 13.2 events/s (SMALL), 11.4 (MEDIUM) and lower with 50 hosts in one process; latency under sustained load is queueing (MEDIUM p50 218 s from receipt to final anomaly). Combined with the hosted-database round trips measured earlier (0.16 events/s), real-time operation at volume is not demonstrated | `load_*.json`; AUDIT_FOLLOW_UP_REPORT.md |
| ADIS-P7-009 | MEDIUM | Evaluation validity | The lab evaluation is optimistic by construction: the autoencoder was trained on ground-truth benign rows (deployment trains on a reviewed cohort that may contain attacks) and the simulator's benign traffic is stationary; Step 7.3 shows the consequence | 7.2 §1, 7.3 |
| ADIS-P7-010 | LOW | Robustness | A worker task cancelled in the middle of a query abandons its asyncpg connection until garbage collection (only seen when a worker is killed in-process; outages leak nothing) | fault attribution runs |
| ADIS-P7-011 | LOW | Secrets hygiene | Local harness credentials persist in clear text after their runs under the git-ignored `.verification/` (Storage harness keys, demo signing key and password) | secret scan |
| ADIS-P7-012 | LOW | Authorization | Reads check only that the subject is provisioned (every role reads the audit journal and registry); `search` passes `%`/`_` wildcards through to `ILIKE` | 7.5 §3, §10 |
| ADIS-P7-013 | LOW | Dependencies | Frontend development toolchain: 7 high and 2 moderate advisories (braces/micromatch via Tailwind and eslint-config-next; Vitest mocker); production dependencies: 0 | `npm audit` |
| ADIS-P7-014 | LOW | Configuration | The deployed threat cut-off and the response bands are independent settings: anomalies between the alert band (0.5) and the cut-off (0.5378) create `alert` responses without a threat | 7.3 §3 |
| ADIS-P7-015 | LOW | Realtime (latent) | The live WebSocket cursor orders by `security_events.created_at`, which is the inserting transaction's start time; with concurrent writers a slower transaction's rows can fall behind the cursor and never be streamed live (REST history is complete). Today one normalizer writes serially | `apps/operator_api/app.py` |
| ADIS-P7-016 | LOW | Evaluation process | Freeze manifests were not committed before the test reads (order shown by ledger and file times only); test partitions were profiled (counts, duplicates) before the freeze | ledger, 7.1 |
| ADIS-P7-017 | LOW | Models | Every autoencoder reached the 100-epoch cap without early stopping (lab best epoch 100): training may be under-converged | `validation.json` |
| ADIS-P7-018 | MEDIUM | Immune memory | `behavior/v1` is taken at the opening anomaly, whose activity levels depend on when the detectors cross the cut-off; after an incident enters the host's 24-hour statistical baseline, an identical burst crosses later (failed logins ≥ 10 instead of 1) and gets another fingerprint, so recognition restarts. Observed in a 7.6 run (incident 1 differed from incidents 2 and 3) | 7.6 §4; `adis.threat_fingerprints.normalized_input` |
| ADIS-P7-019 | LOW | Static checks | Strict mypy: 5 errors in committed Phase 5 integration tests (`text()` results without annotations) under the installed mypy 2.3.1 / SQLAlchemy 2.1.0 | `python -m mypy` |

Resolved during Phase 7 before any locked-test read (recorded for completeness, not
open): the evaluation bootstrap held all resamples in memory, incident counts ignored
strict thresholds, validation scores were not saved, and the locked-test ledger entry was
written before artifacts were loaded. Each was fixed with a regression test; the first
freezes were archived and validation re-run with identical thresholds.

## 5. Gate check

| Gate (plan §11) | Status | Reason |
|---|---|---|
| 7.1 Dataset integrity | PASS | deterministic parses, checksums and splits; UNSW-NB15 unavailable; session control UNVERIFIED on public data |
| 7.2 Detection | PARTIAL | valid, leakage-free, read-once measurements; the statistical detector is measurable only on the synthetic lab; detection quality bar met on the lab only |
| 7.3 Simulation | PARTIAL | 8/8 attack scenarios detected, 0 safety violations, memory isolated; 5/5 benign controls falsely flagged |
| 7.4 Reliability | PASS | no loss, duplicates, double execution or stall under every load, fault and soak |
| 7.5 Security | PARTIAL | every mandatory proof passes, no secret; hardening gaps P7-006, P7-007, P7-012 |
| 7.6 Final E2E | PARTIAL | loop and suites pass, KPIs measured; open HIGH findings |
| Independent audit: no open critical | PASS | 0 critical |
| Independent audit: no open high | **FAIL** | P7-001, P7-002, P7-003 |
| No claim beyond the evidence | PASS | every report lists its UNVERIFIED claims |

**Phase 7: PARTIAL. Ready for Phase 8: NO.**
