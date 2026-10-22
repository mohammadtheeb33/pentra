# Phase 2 aligned with the specification (pentra.pdf §3)

Date: 2026-10-21. Owner's request: make Phase 2 (the anomaly detection engine) match
pentra.pdf §3 exactly. Decisions taken with the owner: one action per level with every
safety gate kept; measure the 150 ms target and optimize; the dynamic-threshold design
was left to the implementer (recorded as OD-40). Work done on top of the uncommitted
working tree, at the owner's choice.

## 1. Requirements before and after

✔ met · ◐ partial · ✘ not met.

| # | pentra.pdf §3 | Before | After | Evidence |
|---|---|---|---|---|
| 1 | Three techniques working together | ✔ | ✔ | Isolation Forest, Autoencoder and statistics fused per vector; now run concurrently |
| 2 | Isolation Forest, unsupervised | ✔ | ✔ | Unchanged (`packages/detection`) |
| 3 | Autoencoder on reconstruction error | ✔ | ✔ | Unchanged (`packages/autoencoder`) |
| 4 | Statistics (`Stat_dev`) | ✔ | ✔ | Unchanged (`packages/statistical`) |
| 5 | `S = 0.4·IF + 0.4·AE + 0.2·Stat` | ✔ | ✔ | Unchanged defaults; statistical warm-up still renormalizes to 0.5/0.5 (ADIS-P2-001: refusing it would stall every new host) |
| 6 | "Calibrated weights" | ◐ | ◐ | The specification's weights are the defaults; learning them is not specified and Phase 7 found the autoencoder alone stronger (ADIS-P7-004) |
| 7 | IF effective against volumetric attacks | ◐ | ◐ | An evaluation claim, not a feature; unchanged evidence (NSL-KDD DoS recall 0.877 fused; on CICIDS-2017 the autoencoder detects DDoS, the forest does not) |
| 8 | AE detects stealthy attacks IF misses | ✔ | ✔ | CICIDS-2017 port scans: IF 0.000, AE 0.999 (Phase 7) |
| 9 | Four levels 0.3 / 0.5 / 0.7 / 0.9 with their actions | ◐ | ✔ | Fusion classifies every result into `none`/`low`/`medium`/`high`/`critical`; `baseline-rules-v2` starts monitor / rate limit / block / isolate from the level; threat severity is the level (critical from 0.9, was 0.8). The specification's combined actions (high: block and isolate; critical: isolation, honeypots, forensics) stay single recommendations (§3) |
| 10 | Dynamic thresholds adapting automatically to context | ✘ | ✔ | `adaptive-quantile-v1`: per host, same UTC hour first, bounded shift, attacks excluded from learning (§2) |
| 11 | F1 = 0.94 | ◐ | ◐ | Unchanged: 0.965 / 0.991 on the synthetic lab only; real-traffic quality remains ADIS-P7-002. Locked test sets were not read again |
| 12 | At most 150 ms | ✘ | ✔ (light load) | Per vector, dequeue to acknowledged final event: p95 95–110 ms, p99 ≤ 140 ms (§4). Queueing under sustained overload is a throughput limit (ADIS-P7-008), not addressed here |

Result: 9 of 12 met (was 6), 3 partial (was 4), none unmet (was 2). The two unmet
items (#10, #12) are met, #12 at light load; #9 moved from partial to met. The three
partial items (#6, #7, #11) are claims about weights and data quality from the
literature the specification cites, not missing functionality.

## 2. Dynamic detection levels (`packages/fusion/levels.py`)

- **Contract.** Fusion `weighted-mean-v3` = the `v2` score plus `detection_level` and
  `level_evidence`; event `detector.anomaly_fused` version 2; column
  `anomaly_results.detection_level` (migration `26057945f6eb`, CHECKed against the
  payload, frozen by the existing trigger). `v1`/`v2` results validate, version and
  serialize exactly as before; `FUSION_ALGORITHM=weighted-mean-v2` keeps the earlier
  fusion version (identical to the frozen Phase 7 manifests).
- **Context.** The host's earlier final scores under the same fusion version, causal
  (observed and received before the current vector), read in one round trip of index
  range scans (`ScoreHistoryRepository`), at most 2,000: the same UTC hour today and on
  each of the 7 earlier days (≥ 30 scores), else the last 24 h (≥ 50 scores), else the
  base starts (warm-up). No network-wide context (OD-40).
- **Shift.** `offset = clamp(q95 + 0.05 − low, −0.05, +0.15)`; each start `t` becomes
  `t + offset·(1 − t)/(1 − low)`. Order is kept, every start stays in (0, 1), the
  critical start moves at most 0.021. Scores ≥ the base high start never enter the
  context.
- **Evidence and failure handling.** Context, hour, sample counts, quantile, offset,
  shifted starts and a SHA-256 of the samples are stored; validation recomputes them and
  refuses a forged level. A history outage is retried before anything is saved; an
  invalid stored score quarantines the input.
- **Settings.** `DETECTION_LEVEL_*` (14 variables), `FUSION_ALGORITHM`,
  `RESPONSE_POLICY_ALGORITHM`, `IMMUNE_THREAT_MIN_LEVEL`; validated at start-up.

## 3. One action per level (Phase 3)

- `baseline-rules-v2` (default for services): `none` no action, `low` monitor, `medium`
  rate limit, `high` block, `critical` isolate. Escalation, confidence gates, isolation
  corroboration and criticality limits, and the deception opt-in are unchanged; `alert`
  is reached by escalation or the containment cap. `baseline-rules-v1` is unchanged and
  keeps its pinned version; `ResponsePolicy()` still means v1, so recorded research
  evaluations reproduce.
- The immune engine opens a threat from `IMMUNE_THREAT_MIN_LEVEL` (`medium`), sets its
  severity to the level, records the level and its source in each decision
  (`rule-input-v3`).
- **Not changed (Phase 4).** DRY_RUN, lab mode and allowlist, human approval and the
  calibrated execution interlock still decide execution. A `rate_limit` recommended at
  0.55 is not eligible while the approved `rate_limit` calibration is higher (0.7124 in
  Phase 7). Combined actions are not made: every Phase 4 plan has at most one gated
  external effect (`packages/execution/plans.py`).

## 4. Latency (pentra.pdf §3: 150 ms)

`tests/e2e/test_phase2_latency.py`: real feature generator and fusion worker
(registry-loaded IF and AE, statistical history and score history from PostgreSQL 17,
Kafka 3.9.1), one established host, 90 events at 2 per second, first 10 excluded as
warm-up; Docker Desktop on the Windows development machine.

| Version | Fusion processing p50 / p95 / p99 (ms) | Vector → final anomaly p50 / p95 / p99 (ms) |
|---|---|---|
| Detectors in sequence (before) | 86.5 / 133.5 / 289.2 | 90.7 / 140.4 / 289.1 |
| Detectors and score history concurrent, run 1 | 67.8 / 110.1 / 131.6 | 67.7 / 110.9 / 135.4 |
| Concurrent, run 2 | 59.6 / 95.2 / 140.2 | 62.1 / 100.7 / 130.2 |

The test asserts p95 ≤ 150 ms. New metric `adis_fusion_stage_seconds{stage}`; the
delivery histogram has buckets around 150 ms; each delivery log line carries
`latency_ms`; the Grafana detection-latency panel adds the per-stage p95 and a 150 ms
threshold line. Not covered: sustained overload (queueing, ADIS-P7-008), the hosted
database (more round trips), production hardware.

## 5. Verification

Final runs on 2026-10-21, after the last change (§6 lists what was not run).

| Check | Result |
|---|---|
| Unit tests | ✅ 4,907 passed, 2 skipped (POSIX-only permission checks on Windows) |
| Integration (PostgreSQL 17, Kafka 3.9.1, Redis 7.4; Storage excluded) | ✅ 424 passed, 3 skipped (Supabase `anon`/`authenticated` roles absent on plain PostgreSQL), 10 Storage tests deselected (they need the Storage harness) |
| End-to-end (`TEST_E2E=1`, MEDIUM and LARGE deselected) | ✅ 25 passed, 3 skipped, 2 deselected in 25 min: Phases 1–5, Phase 2 outages, full chain, full system, Phase 7 final loop, reliability (SMALL), faults and soak, 7.3 simulation, and the new latency test. The 3 skips are the Phase 7r simulation runs: its pre-registered read is recorded as complete and is not repeated |
| `ruff check`, `ruff format --check`, `mypy --strict` (changed areas) | ✅ strict mypy: 0 errors in 641 files; ruff check and format clean except two pre-existing Phase 1 files (§6) |
| Frontend typecheck and lint | ✅ |

New tests: `tests/unit/fusion/test_levels.py` (specification bands, warm-up, host and
hour contexts, bounded raise and lower, attacks excluded, future samples ignored, 25
random histories for every invariant, evidence tampering, settings, v2 compatibility),
`tests/unit/response/test_levels.py` (one action per level, gates kept, level over
score, v1 unchanged, severity and threat opening), concurrency and error-order tests in
`tests/unit/fusion/test_runtime.py`, `tests/integration/detector/test_score_history.py`
(causality per host and version, bounded spread over the hour context, stored level),
the level in `tests/integration/detector/test_fusion.py`, v2 processor tests in
`tests/integration/immune_engine/test_processor.py`, `tests/e2e/test_phase2_latency.py`.
End-to-end tests that reproduce earlier conditions now pin them explicitly (v1 score
bands; the Phase 7 tests also the frozen `weighted-mean-v2` fusion version).

## 6. Limits

- **Calibration of the new fusion version.** Approved detection calibrations are per
  fusion version, and `weighted-mean-v3` is a new one. Until an operator approves a
  calibration for it (`python -m ml.evaluation.calibration`,
  [EXECUTION_ELIGIBILITY.md](EXECUTION_ELIGIBILITY.md)), every active response is
  `DETECTION_NOT_CALIBRATED` and nothing executes (the safe direction). Recommendations,
  threats and levels are unaffected; `FUSION_ALGORITHM=weighted-mean-v2` keeps the
  previously calibrated version.
- Adaptation needs the deployment's own history: a new host uses the base starts until
  it has 50 results (or 30 in the same hour), so the Phase 7 benign-operation findings
  on fresh hosts (ADIS-P7-002) are not changed by this work.
- An attacker who stays below the base high start for hours can raise a host's low and
  medium starts by at most 0.15 and 0.107; high and critical move by at most 0.064 and
  0.021.
- F1 0.94 and "IF for volumetric attacks" are claims about data; they were not
  re-measured (the locked tests are read once).
- Not run: the Supabase Storage harness, the hosted Supabase project, the Phase 7
  MEDIUM and LARGE load profiles.
- Pre-existing, outside this work: `ruff check` reports two line-length errors in Phase 1
  agent files (`apps/agent/batcher.py`, `tests/unit/agent/test_syscall_collectors.py`).
