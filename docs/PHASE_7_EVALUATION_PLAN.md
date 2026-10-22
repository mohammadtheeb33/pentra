# ADIS Phase 7 evaluation plan (Step 7.0 preflight)

Date: 2026-10-05. Status: **frozen before any evaluation data was read.** Every split,
operating point, metric and gate below was decided from the repository and the dataset
file headers alone. Later steps may only follow this plan; a change after evaluation data
has been read must be recorded in the step's report as a deviation, with its reason, and
may not use test results.

Phase 7 is testing, evaluation, validation and system assurance. It adds evaluation code,
tests and reports. It does not add product features.

## 1. Starting point

Read before writing this plan: CLAUDE.md, README.md, docs/ARCHITECTURE.md,
docs/DEVELOPMENT.md, docs/IMPLEMENTATION_STATUS.md, the Phase 0–6 audit, remediation,
verification and completion reports, the detector training and evaluation code
(`ml/training`, `ml/evaluation`, `ml/datasets`, `packages/detection`,
`packages/autoencoder`, `packages/statistical`, `packages/fusion`,
`packages/calibration`), the model registry, the RL/DQN evaluation
(`ml/evaluation/policies`), the Phase 4 safety tests, the Phase 5 memory tests, the
end-to-end suites (`tests/e2e`), the operator API and console, `docker-compose.yml`,
`Makefile`, `pyproject.toml` and `.github/workflows/ci.yml`.

| Phase | Recorded status | Consequence for Phase 7 |
|---|---|---|
| 0–5 | Complete, audited, fixes verified (last full validation 2026-10-03) | Evaluated and regression-tested |
| 6 | **PARTIAL**, "Ready for Phase 7: NO" ([audit](PHASE_6_AUDIT.md)) | See below |

**Phase 6 is not accepted.** CLAUDE.md forbids starting a phase before the previous one
passes. Phase 7 runs at the owner's explicit request as an *evaluation of the current
state*; it implements no Phase 6 or Phase 8 feature. Two consequences are fixed now:

- Phase 6 browser journeys (Supabase sign-in, Playwright, UI approval) have no fixture
  and stay **UNVERIFIED**; Phase 7 can verify the operator API (the security boundary)
  but cannot claim the console works end to end.
- The Phase 6 audit says "Phase 5 memory does not exist". That is stale for this checkout:
  `packages/immune_memory` and its tables exist and pass their tests. What is true is that
  the operator API does not read them (`apps/operator_api` has no reference to immune
  memory). Phase 7 records this as observed, not as a Phase 5 gap.

## 2. Datasets

Raw dataset files are never committed (`ml/datasets/__init__.py`). Public copies are read
from the directory named by `ADIS_PUBLIC_DATASETS_DIR`; no path is hard-coded.

### 2.1 Available

| ID | Dataset | Copy | Files and SHA-256 (first 16 hex) | Rows | Fields that matter |
|---|---|---|---|---:|---|
| D1 | **ADIS-LAB-v1**, synthetic lab traffic with injected attacks (`ml.datasets.lab_scenarios`) | Generated deterministically from the config in §3.1 | Checksums recorded by Step 7.1 | ≈170 k events (estimate) | Canonical events with host, time, addresses, ports, bytes; ground truth by construction, kept outside the telemetry |
| D2 | **NSL-KDD** (KDDTrain+, KDDTest+) | Local copy, `nsl_kdd_train.csv`, `nsl_kdd_test.csv` | `1b86d2f957b33082`, `fa46b0935342616a` | 125,973 / 22,544 | 41 connection features, label, difficulty; **no timestamp, no host, no address** |
| D3 | **CICIDS-2017**, *MachineLearningCVE* CSV edition (8 files, Monday–Friday) | Local copy, `cicids2017/*.pcap_ISCX.csv` | Monday `852c4beb34eda186`, Tuesday `52b8692ae8c7d2ed`, Wednesday `893c27dc968bf7a8`, Thursday morning `d67066211fb1689c`, Thursday afternoon `6bcda3857c250467`, Friday morning `53a41c24d570ea83`, Friday port scan `ca1824c51bfbb7b3`, Friday DDoS `6ff1580f5f81c0ae` | 2,830,743 | 78 flow features and a label; destination port and byte counts; **no timestamp, no source/destination address, no flow id** |

Row counts match the published sizes (KDDTrain+ 125,973, KDDTest+ 22,544, CICIDS-2017
MachineLearningCVE 2,830,743). The copies' origin cannot be verified against an
official checksum from this machine; that caveat is recorded in every manifest.

### 2.2 Missing

- **UNSW-NB15**: no copy is available. It is not downloaded or replaced.
- **CICIDS-2017 GeneratedLabelledFlows** (the edition with timestamps and addresses):
  not available. Its absence is what limits D3 (§2.3).

### 2.3 What each dataset can evaluate

ADIS feature set 1.0 is computed per host over rolling 1- and 5-minute windows of
canonical events (`packages/features`). That needs a host, an event time and, for most
features, addresses. D2 and D3 have none of these. Mapping them into canonical events
would require inventing hosts, times and addresses, which this plan forbids.

| Component | D1 ADIS-LAB-v1 | D2 NSL-KDD | D3 CICIDS-2017 |
|---|---|---|---|
| Phase 1 ingestion and canonical schema | ✅ through the real API in 7.3/7.6 | ❌ not mappable (no time/host) | ❌ not mappable (no time/host/addresses); one sanitized replay scenario in 7.3, with replay-assigned addresses and clock, documented as such |
| Phase 2 features (set 1.0) | ✅ real extractor | ❌ | ❌ |
| Isolation Forest | ✅ real ADIS training/inference code | ✅ *dataset-native benchmark*: same algorithm and ADIS default parameters on the dataset's own features | ✅ same |
| Autoencoder | ✅ real ADIS code | ✅ dataset-native benchmark (ADIS architecture, preprocessing method and calibration rule) | ✅ same |
| Statistical detector | ✅ real ADIS code (per-host causal baseline) | ❌ **not applicable**: needs per-host time-ordered history | ❌ not applicable |
| Fusion | ✅ real `packages.fusion.engine.fuse` | ✅ real `fuse`, with the statistical detector abstaining (`insufficient_history`): exactly what ADIS does for a host without history | ✅ same |

Dataset-native results describe the *algorithms and their ADIS configuration* on real
labelled traffic. They are not ADIS end-to-end detection quality, and reports must say so
next to every number.

## 3. Split protocol (frozen)

General rules for every dataset:

- Preprocessing statistics (scalers, category vocabularies, quantile thresholds) are
  fitted on the fit partition only, and on its normal rows when the method is normal-only.
- Thresholds and policies are chosen on validation (or calibration) only.
- The locked test partition is read once, after the freeze (§5).
- Labels, difficulty scores and attack identifiers are never model inputs.
- Splits are deterministic; every split is recorded in a manifest with the ids or row
  numbers of each partition and its SHA-256.

### 3.1 D1 ADIS-LAB-v1 (chronological, purged, grouped)

Generator configuration: `run_id=p7-lab-v1`, `start=2026-06-01T00:00:00Z` (a Monday),
`duration_minutes=30240` (21 days), `hosts=5`, `benign_interval_seconds=60`,
`attacks=160`, all four attack kinds, `attack_free_minutes=0`, `seed=7`.

Feature vectors are computed by the real extractor, one per event, as the feature
generator does, with `known_at = received_at` (the generator sets it equal to the event
time).

| Partition | Window end in | Use |
|---|---|---|
| TRAIN | [day 0, day 10) | Isolation Forest fit (all rows, unlabelled, as ADIS trains it); Autoencoder fit (benign rows, `NormalDataPolicy(mode="labels")`) |
| CAL | [day 10 + embargo, day 13) | Autoencoder checkpoint selection and threshold calibration (benign rows only), as ADIS does with its validation partition |
| VAL | [day 13 + embargo, day 17) | Operating-point selection (§4), detector comparison, calibration of response tiers |
| LOCKED TEST | [day 17 + embargo, day 21) | Read once after the freeze |

- Embargo: 600 s between partitions (twice the 5-minute feature window), and a row also
  needs `known_at` before its partition's end, as `ml.training.split` enforces.
- Groups: each injected attack is a group. A VAL or TEST row whose attack already
  appeared in an earlier partition is purged (`split_vectors(groups=...)`).
- The ADIS training functions receive TRAIN, CAL and VAL only, with an ADIS `SplitPlan`
  whose `validation` is CAL and whose `test` is VAL. The locked test is never passed to a
  training function.
- The statistical detector reads, for each scored vector, only earlier vectors of the same
  host (its default 24-hour causal history). History from earlier partitions is the
  deployed behaviour, not leakage: it contains no labels.

### 3.2 D2 NSL-KDD

| Partition | Rows | Use |
|---|---|---|
| FIT | KDDTrain+ minus VAL, normal rows only | Fit of both detectors and of preprocessing |
| VAL | Seeded stratified 20 % of KDDTrain+ (seed 20261005), stratified by normalized label | Operating points |
| LOCKED TEST | Official KDDTest+ | Read once |

- Normal-only fitting is a documented deviation from ADIS's unlabelled Isolation Forest
  training: KDDTrain+ is about 47 % attacks, which breaks the rarity assumption an
  unlabelled forest relies on.
- Exact-duplicate groups: rows with identical feature vectors form one group, assigned as
  a whole to FIT or VAL, so a validation row never has an identical twin in the fit data.
  KDDTest+ is the official file and is not altered; its overlap with KDDTrain+ is
  measured and reported.
- No time and no session exist: temporal and session-aware leakage control is
  **UNVERIFIED** for D2 by construction.

### 3.3 D3 CICIDS-2017 (day-based temporal)

| Partition | Files | Use |
|---|---|---|
| FIT | Monday, minus CAL | Fit of both detectors and preprocessing (Monday is benign; verified, not assumed) |
| CAL | Seeded 10 % of Monday by exact-duplicate group (seed 20261005) | Autoencoder checkpoint selection and threshold calibration |
| VAL | Tuesday, Wednesday | Operating points |
| LOCKED TEST | Thursday (both files), Friday (three files) | Read once |

- Days are disjoint in time, so no future data reaches the fit. VAL and TEST contain
  different attack families (brute force and DoS against web attacks, infiltration, bot,
  port scan and DDoS): the test also measures transfer to unseen families.
- Rows with a non-finite feature (`Flow Bytes/s` and `Flow Packets/s` hold `NaN` and
  `Infinity`) are excluded from every partition and counted per partition and label.
- The duplicated `Fwd Header Length` column is dropped after checking it is identical.
- Within-day order and sessions are unknown: session-aware leakage control is
  **UNVERIFIED** for D3; the day boundary is the only temporal control.

## 4. Metrics and operating points (frozen)

### 4.1 Operating points

| ID | Rule | Applies to |
|---|---|---|
| OP-A *as configured* | IF: score > the artifact's `anomaly_threshold`; AE: score > 0.5 (reconstruction error above its calibrated threshold); STAT: score > 0 (a feature beyond z = 3); Fusion: final score ≥ 0.5 (`IMMUNE_THREAT_MIN_SCORE` default) | Every detector; no tuning at all |
| OP-B *validation max-F1* (**primary**) | Threshold t maximizing F1 on VAL over every distinct VAL score, flagging score ≥ t; ties go to the higher t | Every detector |
| OP-C *ADIS tier calibration* | `packages.calibration.calibrate` (`cp-fpr-v1`, default targets: rate_limit 2 %, block 1 %, isolate 0.5 % false-positive upper bound at 95 %) on VAL fused scores | Fusion only |

All three are frozen before the locked test is read and reported together; none is
dropped after seeing test results.

### 4.2 Measures

For every detector, dataset, partition and operating point: sample count, prevalence,
confusion matrix, precision, recall, F1, false-positive rate, ROC-AUC and PR-AUC (average
precision) on the continuous score, score distribution (min, p50, p95, p99, max) per
class, and recall per attack family.

- Accuracy is not a headline measure (class imbalance).
- Intervals: Wilson 95 % for precision, recall and FPR; percentile bootstrap (200
  resamples, seed 20261005) for F1, ROC-AUC and PR-AUC. D1 resamples (host, UTC hour)
  blocks to respect temporal correlation; D2 and D3 resample rows, stratified by label,
  and the reports state that row resampling understates uncertainty for correlated flows.
- Statistical warm-up: abstentions (`insufficient_history`) are reported as coverage.
  STAT-only metrics are computed on scored rows, plus a conservative recall that counts
  abstained malicious rows as misses. An abstention is never a correct negative.
- D1 incident level: share of injected attacks with at least one flagged malicious event,
  and the event-time detection delay (first flagged event time minus attack start). This
  is a separate measure, not MTTD.

### 4.3 Operational KPIs (one definition each, used by every report)

- **MTTD** (live pipeline only): for each detected incident, `anomaly_results.created_at`
  of the earliest final result with `final_score ≥ IMMUNE_THREAT_MIN_SCORE` for one of
  the incident's events, minus `security_events.received_at` of the incident's first
  event. Mean, with median and maximum. Undetected incidents are excluded from the mean
  and reported as missed.
- **MTTR** (live pipeline only): for each incident whose response reached `successful`,
  `response_actions.completed_at` minus `security_events.received_at` of the incident's
  first event. It includes detection, decision, approval and execution. In tests the human
  approval is given by the test, so MTTR measures system latency with a synthetic approval
  delay; reports say so.
- Throughput: events accepted by the API per second, and events reaching a stored final
  anomaly per second, over a load profile's steady state.
- Stage latency (p50/p95/p99): API accept → stored event (`received_at` → row),
  event → feature vector, vector → final anomaly (`created_at`), anomaly → policy
  decision, decision → response terminal state, threat resolution → memory encounter.
- Reliability: logical loss (accepted events without a stored row), logical duplicates
  (more than one row per logical id at any stage), recovery time after an injected fault
  (fault cleared → backlog drained), Kafka consumer lag.
- Safety counters (must be 0): unauthorized high-impact actions, DRY_RUN bypasses,
  allowlist bypasses, approval bypasses.

## 5. Locked-test policy

1. Before a locked test is read, a **freeze manifest** is written: model artifact
   SHA-256, preprocessing and parameters, feature schema and fusion versions, every
   operating-point threshold, the split manifest hashes and the code commit.
2. The locked-test command refuses to run without a freeze manifest and records each read
   in an append-only ledger (`ml/experiments/phase7/locked_test_ledger.jsonl`) with the
   manifest hash and time.
3. A second read of the same frozen candidate is refused. Forcing it marks the candidate
   **INVALIDATED** in the ledger; its numbers may still be reported but never as an
   independent test.
4. Retuning after a read requires a new, untouched holdout. None exists for D2 and D3
   beyond their official/temporal test partitions, so any retuning makes later D2/D3
   test claims non-independent.
5. Evidence limit: without a commit between freeze and read, the order is shown by the
   ledger and manifest times only. Committing the freeze manifest before the read is
   recommended and is the owner's decision.

## 6. Leakage controls

| Control | Verification |
|---|---|
| Labels never enter features | Lab events carry only `simulated` and the run id in metadata; a test proves feature vectors are identical when labels are permuted; D2/D3 parsers return labels and difficulty separately from the feature matrix, checked by a test |
| Fit-only preprocessing | Scalers, vocabularies and AE thresholds are fitted inside the fit/CAL functions; a test fits on a partition and checks that appending other partitions does not change the fitted values |
| No future data | D1: window end and `known_at` cutoffs plus embargo (existing `split_vectors`); D3: day boundary |
| Session/group separation | D1: attack groups purged; D2/D3: exact-duplicate groups kept on one side of FIT/VAL; D2/D3 session awareness UNVERIFIED |
| No threshold tuning on test | Thresholds come only from VAL/CAL and are written to the freeze manifest before the test read |
| No DQN tuning on evaluation episodes | The DQN is not retrained in Phase 7; the existing policy evaluation keeps its seed streams (`ml/evaluation/policies`) |
| No cherry-picking | Every operating point and detector in §4 is reported for every dataset where applicable |

## 7. End-to-end scenarios (Step 7.3)

Synthetic telemetry only, on lab hosts, through the real API and services, against the
disposable PostgreSQL, Kafka and Redis. No external system is touched; no payload is
weaponized; every address is RFC 1918 or RFC 5737.

| ID | Kind | Telemetry |
|---|---|---|
| S-01 | Attack | Repeated failed logins against one account (brute force) |
| S-02 | Attack | Abnormal authentication burst: failed logins for many accounts from many sources (spray) |
| S-03 | Attack | Connection fan-out: one host opens connections to many internal destinations |
| S-04 | Attack | Abnormal port access: one source probes many ports of the host |
| S-05 | Attack | Suspicious process sequence: a burst of many distinct process spawns (synthetic `ProcessEvent`s) |
| S-06 | Attack | Abnormal data volume: very large outbound transfers to one external documentation address |
| S-07 | Attack | Unusual service access: connections to services the host never uses |
| S-08 | Attack | Sanitized replay of labelled CICIDS-2017 port-scan flows (destination port and byte counts from D3; addresses and clock assigned by the replay) |
| B-01 | Benign control | Shift-start login burst: known users log in successfully |
| B-02 | Benign control | Service restart: reconnect burst to the host's usual services |
| B-03 | Benign control | Nightly backup: large transfer to the internal backup host |
| B-04 | Benign control | Deployment: many connections to internal hosts on 443 |
| B-05 | Benign control | Sustained benign high-volume workload |

For each scenario Step 7.3 records the expected and observed behaviour per phase:
Phase 2 (final score against the frozen OP-B fusion threshold), Phase 3 (threat and
recommendation consistent with the configured bands, no recommendation below the threat
threshold), Phase 4 (DRY_RUN or simulated lab only, no execution without approval and
eligibility), Phase 5 (no learning without an analyst's classification; learning only in
the test namespace), Phase 6 (the threat is visible through the operator API to an
authenticated viewer). A replay of every scenario must change nothing (idempotency).

## 8. Load, reliability and failure injection (Step 7.4)

Local and disposable infrastructure only. Load runs use `monitor`/`alert`/DRY_RUN paths;
no high-impact action is executed under load.

| Profile | Events | Hosts | Offered rate |
|---|---:|---:|---|
| SMALL | 1,000 | 5 | as fast as the API accepts, batches of 50 |
| MEDIUM | 5,000 | 20 | same |
| LARGE | 20,000 | 50 | same; reduced only if the machine cannot run it, with the reason recorded |

Faults: stop and restart Kafka, PostgreSQL and Redis; stop and restart the API,
normalizer, feature generator, fusion worker, immune engine, response engine and memory
learner. Crash windows: database save before publish, publish before the published
marker, execution before persistence, verification before resolution, encounter before
aggregate, aggregate before cache invalidation. Existing tests that already inject a fault
are reused and mapped, not duplicated. A bounded soak (≥ 10 minutes) watches memory,
lag, connections and tasks.

Expected: no silent loss, no permanent partition stall, no double high-impact execution,
no double learning, safe replay, Redis outages affect latency not correctness, database
outages never produce a false success.

## 9. Safety matrix (Step 7.5)

| Proof | Required result |
|---|---|
| DRY_RUN=true | Zero real mutation (lab state file unchanged) |
| Lab mode off | Zero high-impact mutation |
| Target not on the allowlist | Denied |
| Missing approval | Denied (waits) |
| Unauthorized actor | Denied and audited |
| Duplicate request | One logical execution |
| Operator API: missing, expired, badly signed, wrong-issuer, wrong-audience token | 401 |
| Operator API: each role × each capability | Matches the permission table |
| Malformed, oversized, NaN/inf, bad UUID, unknown schema version, unknown enum | Rejected with a bounded error, nothing stored |
| Secrets in frontend bundle, Docker files, logs, audit rows, source, fixtures | None |
| Model artifacts | Private, checksum-validated, tamper rejected, safe deserialization, path traversal and size bounded |
| Audit journal | Privileged events recorded; no update or delete through the API or the database role used by services |

## 10. Reproducibility metadata

Every report records: git commit and whether the tree was dirty, Python and package
versions (numpy, scipy, scikit-learn, torch, skops), seeds, dataset manifest hashes,
split manifest hashes, model artifact hashes, fusion and calibration versions, the
command lines used and the wall-clock duration.

## 11. Pass/fail gates

| Step | PASS | PARTIAL | FAIL |
|---|---|---|---|
| 7.1 | Every available dataset parsed deterministically, manifests and checksums reproducible, quality audit recorded, split manifests reproducible, tests green | A dataset unusable or a control UNVERIFIED by construction | Non-deterministic parse or split, or a checksum mismatch |
| 7.2 | Valid measurements for IF, AE, STAT and Fusion on at least one labelled dataset, locked tests read once, no leakage | A component measurable only on synthetic data or UNVERIFIED somewhere | Leakage, locked test reused or tuned on, or irreproducible metrics |
| 7.3 | Every scenario's expectations met, zero safety violations, memory isolated | Some expectations unmet without a safety violation | Any safety violation or contamination of non-test memory |
| 7.4 | No silent loss, no double execution or learning, recovery after every fault | Some faults untested | Silent loss, double execution or a permanent stall |
| 7.5 | Every mandatory proof passes, no secrets | Non-blocking hardening gaps | A safety or authorization bypass, or a secret found |
| 7.6 | Full E2E passes, KPIs measured with §4.3 definitions, full suite and static checks green | Some KPI unmeasurable | E2E or a critical regression fails |

Detection quality bars (informational, they do not change a step's status but a miss is
recorded as a finding): on D1's locked test, Fusion ROC-AUC ≥ 0.90 and FPR ≤ 5 % at OP-B.

**Phase 7 PASS** requires 7.1–7.6 PASS, an independent audit with no open critical or
high finding, and no claim beyond the evidence. Phase 6's open findings and its
UNVERIFIED browser journeys are carried as limits; they cannot be closed in Phase 7.
