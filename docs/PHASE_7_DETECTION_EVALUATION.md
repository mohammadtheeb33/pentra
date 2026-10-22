# Phase 7, Step 7.2: detection quality evaluation

Date: 2026-10-05. Plan: [PHASE_7_EVALUATION_PLAN.md](PHASE_7_EVALUATION_PLAN.md) §3–§5.
Data: [PHASE_7_DATASET_INTEGRITY.md](PHASE_7_DATASET_INTEGRITY.md). Status: **PARTIAL**:
the measurement is valid (no leakage found, every locked test read once, every number
reproducible from saved scores), but the statistical detector is measurable only on
synthetic data, and the results expose real quality gaps on public traffic (§7).

Every number below is a measurement of this repository's detectors on the named data.
ADIS-LAB-v1 results describe the lab simulator, not production. NSL-KDD and CICIDS-2017
results describe the detectors' algorithms with ADIS defaults on the datasets' own
features (plan §2.3), not ADIS end to end.

## 1. What was run

`ml/evaluation/detection` (CLI `python -m ml.evaluation.detection {validate,test,recompute}`):

| Stage | Reads | Writes |
|---|---|---|
| `validate` | fit and validation partitions only | artifacts (cache), `validation_scores.npz`, `validation.json`, `freeze.json` (write-once) |
| `test` | the locked test, after recording the read in the ledger | `test_scores.npz`, `test.json` |
| `recompute` | saved scores, freeze, report (no dataset) | a comparison |

| Dataset | Detectors | Code path |
|---|---|---|
| ADIS-LAB-v1 | IF, AE, STAT, Fusion | the real ADIS code: `ml.training.isolation_forest.train`, `ml.training.autoencoder.train` (`NormalDataPolicy(mode="labels")`), `IsolationForestModel` and `AutoencoderModel` inference, `StatisticalDetector` over each host's earlier vectors, `packages.fusion.engine.fuse` |
| NSL-KDD, CICIDS-2017 | IF, AE, Fusion (STAT not applicable) | dataset-native: scikit-learn `IsolationForest(**ForestParameters())`, an autoencoder with the ADIS architecture and calibration rule, ADIS fusion with the statistical detector abstaining (`insufficient_history`), vectorized and proven equal to `fuse` |

## 2. Order of decisions and locked-test integrity

1. Splits from Step 7.1 (hashes re-verified by every stage).
2. Training and calibration on the permitted partitions.
3. Operating points from validation only: OP-A (as configured), OP-B (validation
   max-F1, primary), OP-C (`cp-fpr-v1` tiers, fusion only).
4. Freeze: artifacts, thresholds, fusion and statistical policy hashes, validation report.
5. Locked test read once.

**A first freeze was discarded before any test read.** Reviewing the test-stage code
before the read found three defects in the evaluation code (not in ADIS): the
bootstrap kept every resample in memory (about 1.9 GB for CICIDS-2017), incident counts
ignored a strict threshold (`score > 0` counted as `score ≥ 0`), and validation scores
were not saved for recomputation. They were fixed with regression tests, the three
first freezes were archived as `freeze.discarded-1.json` (SHA-256 `c1f5e22f…`,
`7b8e5848…`, `6c97e517…`) and validation was run again. The re-run produced identical
thresholds for every detector and operating point; autoencoder artifacts were
byte-identical for the native benchmarks (other artifacts differ only by serialized
timestamps). The ledger was empty until the first test read.

Ledger (`ml/experiments/phase7/locked_test_ledger.jsonl`): one `read_started` and one
`evaluated` entry per dataset, nothing else.

| Dataset | Freeze SHA-256 | Frozen (UTC) | Test read (UTC) | Status |
|---|---|---|---|---|
| ADIS-LAB-v1 | `c48c3cb6ac7f320d…` | 22:58:12 | 23:16:29 → 23:24:38 | **EVALUATED ONCE** |
| NSL-KDD | `548a1075e3190ad4…` | 22:36:20 | 23:13:17 → 23:13:23 | **EVALUATED ONCE** |
| CICIDS-2017 | `69b7bf2532bdde1c…` | 22:45:05 | 23:13:51 → 23:16:22 | **EVALUATED ONCE** |

Limit: nothing was committed between freeze and read (the owner decides commits), so
the order is shown by the ledger, the manifests and the file times only.

`recompute` regenerated every validation and test report's measures from the saved
score arrays and the freezes: **identical** for every detector of every dataset.

## 3. Versions

| Item | Value |
|---|---|
| Lab models | IF `p7-lab-if-v1` (`forest.adis` `ff66e64556e5…`), AE `p7-lab-ae-v1` (`autoencoder.adis` `a63204d35013…`), ADIS defaults (`ForestParameters()`, `AEParameters()`) |
| Statistical policy | `host-zscore-v1`, fingerprint `671e9936c32e…` (defaults: 24 h history, 20 samples, z 3 to 10) |
| Fusion | `v1:09e04244f44a…` (`weighted-mean-v2`, strict, weights 0.4/0.4/0.2, high score 0.7) |
| Feature set | 1.0 (lab only) |
| Native AE | ADIS architecture (32, 16, latent 4), Adam 1e-3, patience 10, 0.99 quantile, batch 256 (run-time deviation decided before training) |
| Runtime | Python 3.12.0, numpy 2.5.3, scipy 1.18.1, scikit-learn 1.9.1, torch 2.14.0+cpu, skops 0.15.0 |
| Code | commit `33212e8` with the Phase 6 and Phase 7 working-tree changes (uncommitted) |

Frozen thresholds (score ≥ t unless marked >):

| Dataset | IF OP-A / OP-B | AE OP-A / OP-B | STAT OP-A / OP-B | Fusion OP-A / OP-B | Fusion OP-C rate_limit / block / isolate |
|---|---|---|---|---|---|
| ADIS-LAB-v1 | >0.5000 / 0.4879 | >0.5 / 0.5587 | >0 / 0.5363 | 0.5 / 0.5378 | 0.3646 / 0.3976 / 0.4488 |
| NSL-KDD | >0.5000 / 0.4701 | >0.5 / 0.2175 | n/a | 0.5 / 0.3523 | 0.4364 / 0.4892 / 0.5476 |
| CICIDS-2017 | >0.5000 / 0.6088 | >0.5 / 0.4841 | n/a | 0.5 / 0.5876 | 0.5345 / 0.5851 / 0.6428 |

## 4. ADIS-LAB-v1 (real ADIS detectors), locked test

32,357 vectors, prevalence 12.9 %, 35 attacks. Intervals: Wilson 95 % for precision,
recall and FPR; block bootstrap over (host, hour), 200 resamples, for F1 and AUCs.

| Detector | ROC-AUC | PR-AUC |
|---|---|---|
| Isolation Forest | 0.988 [0.984, 0.991] | 0.956 [0.935, 0.971] |
| Autoencoder | 0.995 [0.993, 0.997] | 0.988 [0.983, 0.991] |
| Statistical | 0.981 [0.976, 0.986] | 0.953 [0.934, 0.967] |
| **Fusion** | **0.996 [0.994, 0.997]** | **0.988 [0.984, 0.991]** |

| Detector | Point | Precision | Recall | F1 | FPR | TP / FP / TN / FN |
|---|---|---|---|---|---|---|
| IF | OP-A | 0.935 [0.927, 0.943] | 0.861 [0.850, 0.871] | 0.896 [0.870, 0.916] | 0.0088 [0.0078, 0.0100] | 3591 / 249 / 27936 / 581 |
| IF | OP-B | 0.885 [0.875, 0.895] | 0.897 [0.888, 0.906] | 0.891 [0.861, 0.914] | 0.0172 [0.0158, 0.0188] | 3744 / 485 / 27700 / 428 |
| AE | OP-A | 0.955 [0.949, 0.961] | 0.966 [0.960, 0.971] | 0.961 [0.948, 0.969] | 0.0067 [0.0058, 0.0077] | 4031 / 188 / 27997 / 141 |
| AE | OP-B | 0.994 [0.991, 0.996] | 0.956 [0.949, 0.961] | 0.974 [0.969, 0.979] | 0.0009 [0.0006, 0.0013] | 3987 / 24 / 28161 / 185 |
| STAT | OP-A | 0.716 [0.704, 0.728] | 0.968 [0.963, 0.973] | 0.823 [0.757, 0.864] | 0.0568 [0.0542, 0.0596] | 4040 / 1601 / 26584 / 132 |
| STAT | OP-B | 0.950 [0.942, 0.956] | 0.909 [0.900, 0.917] | 0.929 [0.905, 0.950] | 0.0071 [0.0062, 0.0082] | 3791 / 201 / 27984 / 381 |
| Fusion | OP-A | 0.980 [0.975, 0.984] | 0.950 [0.943, 0.956] | 0.964 [0.953, 0.972] | 0.0029 [0.0023, 0.0036] | 3962 / 82 / 28103 / 210 |
| **Fusion** | **OP-B** | **0.991 [0.988, 0.994]** | **0.940 [0.932, 0.946]** | **0.965 [0.958, 0.971]** | **0.0012 [0.0009, 0.0017]** | 3920 / 35 / 28150 / 252 |
| Fusion | OP-C rate_limit | 0.826 [0.815, 0.836] | 0.977 [0.973, 0.982] | 0.895 [0.849, 0.924] | 0.0304 [0.0285, 0.0325] | 4078 / 858 / 27327 / 94 |
| Fusion | OP-C block | 0.910 [0.901, 0.918] | 0.971 [0.966, 0.976] | 0.940 [0.910, 0.954] | 0.0142 [0.0129, 0.0156] | 4052 / 400 / 27785 / 120 |
| Fusion | OP-C isolate | 0.953 [0.946, 0.959] | 0.961 [0.955, 0.967] | 0.957 [0.937, 0.967] | 0.0070 [0.0061, 0.0080] | 4010 / 197 / 27988 / 162 |

Per family, recall at OP-B (Fusion / AE / IF / STAT): brute force 0.960 / 0.971 / 0.896 /
0.953; password spray 0.916 / 0.944 / 0.875 / 0.851; port scan 0.960 / 0.954 / 0.959 /
0.967; exfiltration 0.895 / 1.000 / 0.737 / 0.895 (19 events only).

Incidents: every one of the 35 test attacks has at least one flagged event for Fusion at
every operating point; median event-time delay from attack start to the first flagged
event 12.1 s at OP-B (4.4 s at OP-C rate_limit). The statistical detector at OP-B misses
one attack. This is event time, not MTTD (plan §4.3).

Warm-up: the statistical detector abstained on 0 test rows (every host had history);
the conservative recall therefore equals the recall.

Validation (VAL, same models): Fusion ROC-AUC 0.997, OP-B F1 0.972, FPR 0.0009.
Validation and test agree within their intervals.

Quality bars of the plan (informational): Fusion ROC-AUC ≥ 0.90 and FPR ≤ 5 % at OP-B:
**met** (0.996, 0.12 %).

## 5. NSL-KDD (dataset-native benchmark), locked test

KDDTest+, 22,544 rows, prevalence 56.9 %. Row bootstrap (stratified, 200 resamples).

| Detector | ROC-AUC | PR-AUC | OP-B Precision | OP-B Recall | OP-B F1 | OP-B FPR |
|---|---|---|---|---|---|---|
| IF | 0.946 [0.943, 0.948] | 0.957 | 0.964 | 0.699 | 0.810 [0.804, 0.817] | 0.0349 |
| AE | 0.964 [0.962, 0.966] | 0.967 | 0.924 | 0.873 | 0.898 [0.893, 0.901] | 0.0955 |
| **Fusion (IF+AE)** | **0.965 [0.963, 0.967]** | **0.969** | **0.929** | **0.835** | **0.879 [0.874, 0.883]** | **0.0849** |

At OP-A (no tuning) Fusion has precision 0.982, recall 0.536, FPR 0.013. Per family at
Fusion OP-B: dos 0.877, probe 0.983, r2l 0.603, u2r 0.746. Rows without an exact twin in
the fit data (22,442): Fusion OP-B F1 0.880, unchanged. Validation → test: Fusion FPR
at OP-B rose from 0.043 to 0.085 (KDDTest+ contains 17 attack names absent from
training and is known to be harder).

## 6. CICIDS-2017 (dataset-native benchmark), locked test

Thursday and Friday, 1,161,344 rows, prevalence 25.1 %; validation was Tuesday and
Wednesday (different attack families).

| Detector | ROC-AUC | PR-AUC | OP-B Precision | OP-B Recall | OP-B F1 | OP-B FPR |
|---|---|---|---|---|---|---|
| IF | 0.676 [0.675, 0.677] | 0.351 | 0.464 | 0.076 | 0.130 | 0.0293 |
| AE | 0.940 [0.940, 0.941] | 0.712 | 0.725 | 0.950 | 0.822 [0.821, 0.823] | 0.1208 |
| **Fusion (IF+AE)** | **0.935 [0.935, 0.935]** | **0.714** | **0.755** | **0.277** | **0.405 [0.403, 0.407]** | **0.0301** |

Per family at Fusion OP-B: ddos 0.628, infiltration 0.444, port scan **0.000**, web
attack 0.003, bot 0.021. The autoencoder alone detects port scans (0.999) and DDoS
(0.920); the forest scores port scans as normal, and averaging them pulls the fused
score below a threshold chosen on DoS-heavy validation days. Rows without a fit twin
(1,157,698): unchanged. CIs from row resampling understate uncertainty for correlated
flows.

## 7. Comparisons and error analysis

**Fusion is not uniformly better.** ROC-AUC: Fusion ≥ best single detector on the lab
(0.996 vs 0.995) and NSL-KDD (0.965 vs 0.964), but below the autoencoder on CICIDS-2017
(0.935 vs 0.940). At OP-B the autoencoder alone has a higher F1 on all three datasets
(lab 0.974 vs 0.965; NSL-KDD 0.898 vs 0.879; CICIDS-2017 0.822 vs 0.405). The fixed
weights (0.4/0.4/0.2) are not learned and let a weak forest drag down a strong
autoencoder.

**Calibration (OP-C, `cp-fpr-v1`) does not hold its false-positive bound on any locked
test.** The tiers were calibrated so that the 95 % upper bound of the FPR on validation
benign rows stays below 2 %, 1 % and 0.5 %. On the test partitions:

| Dataset | rate_limit (target 2 %) | block (1 %) | isolate (0.5 %) |
|---|---|---|---|
| ADIS-LAB-v1 | 3.04 % | 1.42 % | 0.70 % |
| NSL-KDD | 2.54 % | 1.44 % | 0.73 % |
| CICIDS-2017 | 4.13 % | 3.05 % | 1.56 % |

Causes: the bound assumes independent samples, but consecutive vectors of one host are
strongly correlated (the effective sample size is far smaller than the row count), and
the benign distribution shifts between validation and test periods. Phase 4 still
requires human approval for `block` and `isolate`, but a calibration that authorizes
automatic `rate_limit` overstates its guarantee.

*Update after the fix stage (2026-10-12):* these measurements remain valid for
`cp-fpr-v1`, which is superseded by `cp-fpr-v2` (bound over host-hours). Judged on a
fresh, untouched lab holdout, `cp-fpr-v2` meets every target; see
[PHASE_7_FIX_VERIFICATION.md](PHASE_7_FIX_VERIFICATION.md) (ADIS-P7-001). The other
measures of this report are unaffected.

**False negatives (lab).** The lowest-scoring missed malicious events are benign host
activity inside the 5-minute tail the labelling rule marks malicious after an attack
(failed logins 1, ordinary flows): event-level recall is understated by the rule;
incident-level detection is 35 of 35.

**False positives (lab).** The highest-scoring benign events are hosts receiving 4–6 MB
in five minutes (the simulator's heavy-tailed transfers) with a few logins: volume-only
deviations.

**NSL-KDD.** r2l (password guessing, warezmaster and similar content attacks) has low
recall: their connection features look normal, a known limitation of flow-level
anomaly detection.

**CICIDS-2017.** Web attacks (0.3 %) and bot traffic (2 %) are essentially undetected;
port scans are lost by fusion (§6). No payloads exist in these datasets; nothing harmful
is reproduced here.

## 8. Leakage

| Check | Result |
|---|---|
| Labels in features | none: lab vectors are computed before labels attach (test), parsers keep labels apart (test) |
| Fit-only preprocessing | scalers, vocabularies and thresholds are fitted on FIT/CAL (tests prove fitted values do not change when other partitions are transformed) |
| Future data | lab: window/known-at cut-offs and 600 s embargo; CICIDS-2017: day boundary; NSL-KDD: not applicable |
| Group separation | lab attacks purged across partitions (none crossed a boundary); exact-duplicate groups never span FIT and VAL/CAL |
| Threshold tuning on test | none: thresholds were frozen before the first read (ledger) |
| Training saw the test | no: the lab forest's recorded training fingerprint equals TRAIN's; training functions received TRAIN/CAL/VAL only |

Result: **NONE FOUND**. Session-aware control is UNVERIFIED for NSL-KDD and CICIDS-2017
(no session identifiers exist).

## 9. Limitations

- The ADIS feature pipeline and statistical detector are evaluated on synthetic lab data
  only; no public dataset carries host and time.
- Dataset-native benchmarks use the ADIS algorithms and defaults, not the ADIS models.
- The autoencoder reached its 100-epoch cap without early stopping on every dataset.
- Event-level labels of the lab include post-attack tails; CICIDS-2017 labels have known
  errors; NSL-KDD is old and synthetic.
- Intervals assume the resampling unit is independent: host-hour blocks for the lab,
  rows for public data (optimistic).
- No GPU, no MLflow tracking; one seed per model.

## 10. Result

```text
STEP 7.2 STATUS: PARTIAL
Isolation Forest: lab ROC-AUC 0.988, OP-B P 0.885 R 0.897 F1 0.891 FPR 0.017 | NSL-KDD AUC 0.946, F1 0.810 | CICIDS-2017 AUC 0.676, F1 0.130
Autoencoder: lab ROC-AUC 0.995, OP-B P 0.994 R 0.956 F1 0.974 FPR 0.0009 | NSL-KDD AUC 0.964, F1 0.898 | CICIDS-2017 AUC 0.940, F1 0.822
Statistical Detector: lab ROC-AUC 0.981, OP-B P 0.950 R 0.909 F1 0.929 FPR 0.007 | public datasets NOT APPLICABLE (UNVERIFIED)
Fusion: lab ROC-AUC 0.996, OP-B P 0.991 R 0.940 F1 0.965 FPR 0.0012 | NSL-KDD AUC 0.965, F1 0.879, FPR 0.085 | CICIDS-2017 AUC 0.935, F1 0.405, FPR 0.030
Leakage: NONE FOUND
Locked Test: EVALUATED ONCE (all three datasets)
Ready for Step 7.3: YES
```
