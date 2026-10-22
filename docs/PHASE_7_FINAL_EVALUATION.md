# Phase 7, Step 7.6: final end-to-end evaluation and KPI report

Date: 2026-10-12 (Steps 7.0–7.5 ran on 2026-10-05). Plan:
[PHASE_7_EVALUATION_PLAN.md](PHASE_7_EVALUATION_PLAN.md). Test:
`tests/e2e/test_phase7_final.py` (measurements in `ml/experiments/phase7/final/final.json`).

## 1. The full loop

One run, every stage real, events entering only through HTTP, against the disposable
PostgreSQL 17, Kafka 3.9.1 and Redis 7.4; the lab is the simulated controller in a
temporary file (`DRY_RUN=false` and lab mode for one allowlisted lab host only). Four
brute-force incidents (36 failed logins in 36 s each), seven minutes apart, on
`lab-host-51` with three hours of lab-profile history.

| Stage | What happened |
|---|---|
| Telemetry → Phase 1 | 144 events accepted by the API, normalized and stored once each |
| Phase 2 | feature vectors; Isolation Forest, Autoencoder and statistical detector (the frozen Phase 7.2 lab candidate, registered from its checksum-verified artifacts); fusion `v1:09e04244…`; final anomalies |
| Phase 3 | a threat per incident (cut-off: the frozen OP-B threshold 0.5378), rule recommendations (`rate_limit`, escalated by repeated alerts); the frozen `cp-fpr-v1` calibration approved after the first incident's review |
| Phase 4 | incident 1: decided before the calibration was approved, so every containment was refused as not eligible; incident 2: recommendations older than the freshness limit (the events are back-dated by 19 minutes), refused; incidents 3 and 4: `rate_limit` waited for a human, a viewer's approval was refused (403), the analyst approved through the **operator API**, the lab executed and verified it, the analyst requested a rollback through the operator API (a viewer's request refused), the lab removed the control; redundant waiting responses were rejected through the API |
| Resolution → Phase 5 | the analyst resolved each threat; memory learned each verified encounter (fingerprint `behavior/v1`) |
| Later similar threats | incident 2: `insufficient_evidence` (one verified encounter); incidents 3 and 4: `recognized` from the Redis cache, reason codes `IMMUNE_MEMORY_RECOGNIZED` and `ESCALATED_KNOWN_THREAT` |
| Phase 4 again | recognition escalated the recommendation, yet nothing ran before an authorized human approved it |
| Phase 6 | a viewer saw the 4 threats, responses, audit entries and events, and the last threat's lineage (27 events, 27 anomalies, 27 responses), through the authenticated operator API |
| End state | lab: 0 active controls (both executions rolled back) |

An earlier run of the same test found the first incident's fingerprint different from
the later ones (§4); in the recorded run all four agree. Both runs passed every other
check of the loop.

## 2. KPIs

Definitions are those of the plan (§4.3), used unchanged.

### 2.1 Detection (Step 7.2, locked tests, Fusion at OP-B)

| Dataset | Precision | Recall | F1 | FPR | ROC-AUC | PR-AUC |
|---|---|---|---|---|---|---|
| ADIS-LAB-v1 (synthetic, real ADIS detectors) | 0.991 | 0.940 | 0.965 | 0.0012 | 0.996 | 0.988 |
| NSL-KDD (dataset-native benchmark) | 0.929 | 0.835 | 0.879 | 0.085 | 0.965 | 0.969 |
| CICIDS-2017 (dataset-native benchmark) | 0.755 | 0.277 | 0.405 | 0.030 | 0.935 | 0.714 |

Intervals and per-detector results are in [PHASE_7_DETECTION_EVALUATION.md](PHASE_7_DETECTION_EVALUATION.md).
Safe simulation (Step 7.3): 8 of 8 attack scenarios detected, 5 of 5 benign controls
falsely flagged.

### 2.2 Operational

| KPI | Value | Conditions |
|---|---|---|
| **MTTD** | mean **0.64 s** (0.30–0.97 s, 4 incidents) | idle pipeline; under sustained load it is the receipt-to-final-anomaly latency of Step 7.4: p50 46 s (SMALL), 218 s (MEDIUM), 1,468 s (LARGE) |
| **MTTR** | mean **6.5 s** (3 incidents with a successful response: 2.2 s for an automatic `alert`, 8.7 s and 8.6 s for the approved lab `rate_limit`) | the human approval is given by the test as soon as the response waits; real MTTR adds the operator's decision time |
| Time to containment (lab `rate_limit`) | 8.7 s and 8.6 s | incidents 3 and 4 |
| Throughput | API 358–678 events/s; pipeline 13.2 / 11.4 / 7.1 events/s (5 / 20 / 50 hosts) | one process (Step 7.4) |
| Detection latency (vector → final anomaly) | p50 44 s / 215 s / 1,450 s under SMALL / MEDIUM / LARGE (queueing at fusion) | Step 7.4 |
| Final anomaly → rule decision (includes the memory lookup) | p50 0.46–0.75 s, p99 1.05–1.71 s | Step 7.4; the memory lookup is not measured separately |
| Response orchestration (decision → response finished) | p50 0.98–1.46 s, p99 2.2–3.5 s | Step 7.4 |

### 2.3 Reliability and safety

| KPI | Value |
|---|---|
| Logical loss | 0 (every load, fault and soak run) |
| Logical duplicates | 0 at every stage |
| Recovery after the last injected fault | backlog of 3,207 events drained in 293 s |
| Kafka lag after each run | 0 on every consumer group |
| Unauthorized high-impact actions | 0 |
| DRY_RUN bypasses | 0 |
| Allowlist bypasses | 0 |
| Approval bypasses | 0 |

## 3. Regression and static checks

Run on 2026-10-12 against the disposable services, before the Phase 7 fixes
([PHASE_7_FIX_VERIFICATION.md](PHASE_7_FIX_VERIFICATION.md) reruns them afterwards).

| Check | Result |
|---|---|
| Unit tests | 4,552 passed, 2 skipped |
| Integration (PostgreSQL 17, Kafka 3.9.1, Redis 7.4; Storage excluded) | 416 passed, 3 skipped (the Supabase `anon`/`authenticated` roles do not exist on plain PostgreSQL) |
| Storage harness (local Supabase Storage) | 10 passed |
| End-to-end, all suites (`TEST_E2E=1`) | 24 passed, 2 skipped in 17 min: Phases 1–5, full chain, full system, 7.3 simulation, 7.4 SMALL load, faults and a 60 s soak, 7.6 loop. MEDIUM and LARGE were deselected in this run; both passed in Step 7.4 |
| Phase 4 safety suite (Step 7.5) | 381 passed |
| `ruff check`, `ruff format --check` | clean |
| `mypy --strict` | 5 errors, all in committed Phase 5 integration tests (ADIS-P7-019) |
| Frontend | typecheck, lint, 4 Vitest tests and the production build pass; `npm audit --omit=dev`: 0 advisories |
| `docker compose config`, `pip check` | pass |

## 4. New findings from Step 7.6

| Audit ID | Severity | Finding |
|---|---|---|
| ADIS-P7-005 (extended) | MEDIUM | A resolved threat is learned only when every response is finished; the per-anomaly responses wait for approval up to `RESPONSE_APPROVAL_TTL_SECONDS` (default 3,600 s), so memory learning is delayed unless an operator rejects them one by one |
| ADIS-P7-018 | MEDIUM | `behavior/v1` is computed from the opening anomaly, whose activity level depends on when the detectors cross the cut-off; once an incident is part of the host's 24-hour statistical baseline, the next identical burst crosses later (at 10 or more failed logins instead of 1), gets another fingerprint, and recognition needs two more verified encounters. Observed in the first run (incident 1 differed from incidents 2 and 3); the recorded run and the pre-fix regression did not reproduce it, both post-fix runs did ([PHASE_7_FIX_VERIFICATION.md](PHASE_7_FIX_VERIFICATION.md) §5) |
| ADIS-P7-019 | LOW | Strict mypy reports 5 errors in committed Phase 5 integration tests (`text()` query results without annotations) under the installed mypy 2.3.1 and SQLAlchemy 2.1.0 |

## 5. Claims

| Status | Claim |
|---|---|
| VERIFIED | The complete loop from telemetry to operator visibility and immune-memory recognition works with real services, and Phase 4 safety holds at every step |
| VERIFIED | No loss, duplicates, double execution or double learning under the tested loads, outages and process kills |
| VERIFIED | Detection metrics, splits and checksums reproduce from saved artifacts; each locked test was read once |
| VERIFIED (synthetic only) | High detection quality on the lab simulator |
| UNVERIFIED | Detection quality on realistic production traffic (public-data benchmarks are weak and the benign controls fail) |
| UNVERIFIED | Calibrated false-positive guarantees (`cp-fpr-v1` bounds were exceeded on every locked test) |
| UNVERIFIED | Phase 6 browser journeys (no Supabase browser fixture or Playwright) |
| UNVERIFIED | Throughput beyond one process, the hosted Supabase project, a real lab network |
| NOT APPLICABLE | Statistical detector on NSL-KDD and CICIDS-2017 (no hosts or time); UNSW-NB15 (not available) |

Local success is not production readiness.

## 6. Result

**Step 7.6: PARTIAL.** The full loop works end to end with real services, every KPI of
the plan is measured, and no safety control was bypassed. The evaluation does not
support a claim of production readiness: calibrated false-positive guarantees failed on
every locked test (ADIS-P7-001), detection does not transfer beyond the lab simulator
(ADIS-P7-002), and the Phase 6 browser journeys are unverified (ADIS-P7-003). The
independent audit ([PHASE_7_AUDIT.md](PHASE_7_AUDIT.md)) and the fix stage
([PHASE_7_FIX_VERIFICATION.md](PHASE_7_FIX_VERIFICATION.md)) decide the phase.
