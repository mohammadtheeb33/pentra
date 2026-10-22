# Phase 7, Step 7.1: dataset ingestion, normalization and integrity

Date: 2026-10-05. Plan: [PHASE_7_EVALUATION_PLAN.md](PHASE_7_EVALUATION_PLAN.md).
Status: **PASS** for what the available data allows, with session-aware leakage control
**UNVERIFIED** for NSL-KDD and CICIDS-2017 by construction (§5).

## 1. What was built

`ml/datasets/benchmarks` (no service imports it; it imports neither scikit-learn nor
PyTorch and calls no `fit`, which a test enforces):

| Module | Stage | Responsibility |
|---|---|---|
| `nsl_kdd.py` | raw ingestion | KDDTrain+/KDDTest+ rows; labels and difficulty kept out of the feature arrays |
| `cicids2017.py` | raw ingestion, cleaning | MachineLearningCVE files exactly as found; a separate `clean` applies the documented policy |
| `lab.py` | raw ingestion | ADIS-LAB-v1: generate, replay on time, extract feature vectors, then attach labels |
| `labels.py` | label normalization | the one closed table per dataset: original label → binary class and family |
| `quality.py` | audit | missing, infinite, negative, constant, duplicate and label-conflicting rows; class counts; rule checks |
| `splits.py` | split assignment | deterministic partitions and split manifests with overlap evidence |
| `prepare.py`, `__main__.py` | orchestration | `python -m ml.datasets.benchmarks prepare --out DIR [--check]` |

Outputs (committed, small): `ml/experiments/phase7/datasets/<dataset>/{manifest,quality,splits}.json`.
Raw files stay outside the repository (`ADIS_PUBLIC_DATASETS_DIR`).

## 2. Manifests

### 2.1 ADIS-LAB-v1 (D1)

| Item | Value |
|---|---|
| Source | `ml.datasets.lab_scenarios`, run `p7-lab-v1`, seed 7, 2026-06-01 to 2026-06-21 (21 days), 5 hosts, 160 injected attacks |
| Builder | `adis-lab-builder-v1`: on-time replay (`received_at = timestamp`, `trace_id` derived from the event id), reference extractor `extract_feature_vector`, one vector per event |
| Rows | 169,192 events and vectors; benign 149,301, malicious 19,891 (11.8 %) |
| Families | brute_force 9,107; password_spray 5,368; port_scan 5,018; exfiltration 398 |
| Events SHA-256 | `2dacc5ec5295b0650f8c29278919778ee554ef7324340fedfdf1fdb845c60c6b` |
| Vectors SHA-256 (ADIS training fingerprint) | `a37a5f5a69fe87d3e5cc78aa6f281977c8a9556cd8f1b1d0275ebaab0d210ea4` |
| Normalized table SHA-256 | `08363fad75612e7d2d476afcfbcb087762b4598e89dcdd1a0430465bd9a38312` |

Caveats: synthetic and stationary (no daily or weekly pattern); the simulator emits no
process events, so `process_spawn_count_5m` and `unique_processes_5m` are constant 0;
on-time delivery is assumed (no lateness); a malicious label covers the host's events up
to 5 minutes after an attack (the generator's rule).

### 2.2 NSL-KDD (D2)

| File | Bytes | SHA-256 | Rows |
|---|---:|---|---:|
| `nsl_kdd_train.csv` (KDDTrain+) | 19,109,424 | `1b86d2f957b33082081bba410fe129b475efebcc13c9014c3f447c8271aadf95` | 125,973 |
| `nsl_kdd_test.csv` (KDDTest+) | 3,441,513 | `fa46b0935342616aa83b7c2578db355b6a7aaabbc492248172c7a1e8b7ab8f84` | 22,544 |

Parser `nsl-kdd-parser-v1`; 38 numeric and 3 categorical features (protocol 3 values,
service 70, flag 11), label, difficulty (metadata only). 40 original labels; benign
77,054, malicious 71,463 (dos 53,385, probe 14,077, r2l 3,882, u2r 119). 17 attack names
of KDDTest+ never occur in KDDTrain+ (apache2, httptunnel, mailbomb, mscan, named,
processtable, ps, saint, sendmail, snmpgetattack, snmpguess, sqlattack, udpstorm, worm,
xlock, xsnoop, xterm). Normalized SHA-256
`28e40207a9780312fa24e0bf95e97a5893f7b41f346282bd6ba0555997eeb446`. No time span.

### 2.3 CICIDS-2017 (D3)

| File | Bytes | SHA-256 | Rows |
|---|---:|---|---:|
| Monday-WorkingHours | 176,927,918 | `852c4beb34eda186f32561fa79df7a0747e92e1a6535b01270820dd9ffe17f34` | 529,918 |
| Tuesday-WorkingHours | 135,078,995 | `52b8692ae8c7d2ed04671fe2b98335693c0a92c7ab157d8c8b534d6523080851` | 445,909 |
| Wednesday-workingHours | 225,166,395 | `893c27dc968bf7a8adef1689f90be55ca4a4dc3088fb63d6ff247ac56856df2a` | 692,703 |
| Thursday Morning WebAttacks | 52,023,263 | `d67066211fb1689c78406f1506f4c44704ecb92088353d5c96d96d6474eb819d` | 170,366 |
| Thursday Afternoon Infilteration | 83,102,436 | `6bcda3857c2504676034e3ea57762d38393cc734cb377a726bd5cb153961b1b5` | 288,602 |
| Friday Morning | 58,316,725 | `53a41c24d570ea83b7ac55b2e94df94e7a8216aeb80a2af0246b6bc8bb543000` | 191,033 |
| Friday Afternoon PortScan | 76,906,168 | `ca1824c51bfbb7b3c72290a11be04366ba8815878c6a1cc5c44cb1cee269e99b` | 286,467 |
| Friday Afternoon DDos | 77,123,859 | `6ff1580f5f81c0ae28a26f7631721018577f5f7c5e0feac28b795fcfe7b411ee` | 225,745 |

Parser `cicids2017-mlcve-parser-v1`, cleaning `cicids2017-cleaning-v1`. 2,830,743 rows,
15 original labels; benign 2,273,097, malicious 557,646 (dos 252,661, portscan 158,930,
ddos 128,027, brute_force 13,835, web_attack 2,180, bot 1,966, infiltration 36,
heartbleed 11). Normalized SHA-256 (of the per-file hashes in capture order)
`6a7378b39e3b938734d670235b523a98924ed686770dc24c78f2e7f7f72274c4`. No row-level time:
only the capture day of each file.

### 2.4 Not available

UNSW-NB15 (no copy) and the CICIDS-2017 *GeneratedLabelledFlows* edition (with
timestamps and addresses). Neither was downloaded or substituted.

## 3. Schema mapping to ADIS

The canonical `SecurityEvent` (docs/EVENT_SCHEMA.md) requires `timestamp` and, for host
features, `host_id`; flows need `src_ip` and `dst_ip`. Nothing below is invented: a field
without a source stays unmapped, and the dataset is then evaluated natively (plan §2.3).

| ADIS field | D1 lab | D2 NSL-KDD | D3 CICIDS-2017 MLCVE |
|---|---|---|---|
| `timestamp`, `received_at` | generator time; `received_at = timestamp` | **absent** | **absent** (file day only) |
| `host_id` | `lab-host-NN` | **absent** | **absent** |
| `src_ip`, `dst_ip` | RFC 1918 / RFC 5737 | **absent** | **absent** |
| `dst_port` | yes | **absent** (`service` is a name, not a port) | `Destination Port` |
| `protocol` | yes | `protocol_type` (tcp, udp, icmp) | **absent** in this edition |
| `bytes_sent`, `bytes_received` | yes | `src_bytes`, `dst_bytes` | `Total Length of Fwd/Bwd Packets` |
| authentication fields | yes | `num_failed_logins`, `logged_in` (aggregates, not events) | **absent** |
| `category`, `event_type` | `authentication.login`, `network.flow` | not determinable per row | `network.flow` would apply, but without time and host the event is not valid |
| Original label | kept in `labels.jsonl` (outside telemetry) | `label` column, kept as `labels` | `Label` column, kept as `labels` |

Consequence: only D1 can drive feature set 1.0 and the statistical detector. D2 and D3
run the detector algorithms on their own features.

## 4. Label normalization (`label-map-v1`)

One explicit table per dataset in `ml/datasets/benchmarks/labels.py`, fingerprint
`3cc6c6b415ed3273f7e6dc2998f60875f8d16f0cf07c047053d59db5887e13d1`. Unknown labels are
errors. Original labels are kept next to the binary class and family.

- NSL-KDD: `normal` → benign; attack names → dos, probe, r2l, u2r (the 1998 DARPA
  taxonomy, every name of both files covered).
- CICIDS-2017: `BENIGN` → benign; DoS Hulk/GoldenEye/slowloris/Slowhttptest → dos;
  DDoS → ddos; PortScan → portscan; FTP-/SSH-Patator → brute_force; three web attacks →
  web_attack (the files contain U+FFFD where the original had an en dash; both forms are
  accepted); Bot, Infiltration, Heartbleed → their own family.
- ADIS-LAB-v1: the scenario is the family.

## 5. Temporal and session integrity

| Dataset | Chronological order | Group/session separation | Verdict |
|---|---|---|---|
| D1 | window end and `known_at` cut-offs, 600 s embargo (153 vectors fall in gaps) | each attack is a group; later partitions drop seen groups (0 purged: no attack crossed a boundary) | **PASS** |
| D2 | not applicable (no time) | exact-duplicate feature groups never span FIT and VAL (overlap 0, checked) | session control **UNVERIFIED** |
| D3 | day boundary: Monday → Tuesday-Wednesday → Thursday-Friday | exact-duplicate groups never span FIT and CAL (overlap 0); no flow or session id exists | session control **UNVERIFIED** |

## 6. Data-quality audit

| Check | D1 | D2 train / test | D3 (raw, all files) |
|---|---|---|---|
| Missing values | 0 | 0 / 0 | 1,358 rows with NaN (`Flow Bytes/s`) |
| Infinite values | 0 | 0 / 0 | 2,867 rows (`Flow Bytes/s`, `Flow Packets/s`) |
| Rows excluded by cleaning | 0 | 0 | 2,867 (BENIGN 1,777, DoS Hulk 949, PortScan 126, Bot 10, FTP-Patator 3, DDoS 2) |
| Duplicate feature rows | 3,297 | 16 / 57 | 309,079 |
| Label-conflicting duplicate groups | 3 (6 rows) | 7 (14 rows) / 54 (108 rows) | 698 groups (7,020 rows) |
| Constant columns | `process_spawn_count_5m`, `unique_processes_5m` | `num_outbound_cmds` | 8–10 per file (bulk-rate and rare flag columns, all 0) |
| Rule violations | none | `su_attempted` = 2 in 59 / 2 rows (a known KDD quirk) | negative values in non-negative columns in 2,925 cleaned rows (for example negative `Flow Duration` 115, `Flow IAT Min` < 0); `Init_Win_bytes_*` = −1 is a documented sentinel |
| Imbalance (majority/minority) | 7.5 | 1.15 / 1.32 | 4.1 |
| Feature types | integer counts, real `event_rate` | integer and real | integer and real |

Duplicates and label conflicts are kept as found (removing them would change the
datasets' published distribution) and reported; label conflicts put a ceiling on any
detector. Negative and sentinel values are kept and passed to the models unchanged.

## 7. Preprocessing boundaries

| Stage | Where | Fits anything |
|---|---|---|
| Raw ingestion | `nsl_kdd.parse`, `cicids2017.parse_file`, `lab.build` | no |
| Cleaning | `cicids2017.clean` (row-wise) | no |
| Feature mapping | dataset-native columns; D1 feature set 1.0 | no |
| Split assignment | `splits.py`, `lab.partition` | no |
| Training preprocessing | Step 7.2 (`ml/evaluation/detection`): vocabularies, standardization, AE threshold on FIT/CAL only | yes, fit partitions only |
| Evaluation preprocessing | Step 7.2: apply the stored transforms | no |

Dataset-wide statistics never reach training preprocessing: ingestion keeps categories
as strings and values as found (tests prove a row parses identically alone or among
others).

## 8. Splits

| Dataset | Partition | Rows | Benign | Malicious | Use |
|---|---|---:|---:|---:|---|
| D1 | TRAIN | 81,610 | 71,281 | 10,329 | IF fit (all), AE fit (benign) |
| D1 | CAL | 23,021 | 21,472 | 1,549 | AE selection and threshold |
| D1 | VAL | 32,051 | 28,211 | 3,840 | operating points |
| D1 | TEST | 32,357 | 28,185 | 4,172 | locked test |
| D2 | FIT | 53,874 | 53,874 | 0 | fit (normal rows) |
| D2 | VAL | 25,197 | 13,469 | 11,728 | operating points, AE selection/threshold on its normal rows |
| D2 | TEST | 22,544 | 9,711 | 12,833 | locked test (official KDDTest+) |
| D3 | FIT | 476,532 | 476,532 | 0 | fit |
| D3 | CAL | 52,949 | 52,949 | 0 | AE selection and threshold |
| D3 | VAL | 1,137,051 | 871,496 | 265,555 | operating points |
| D3 | TEST | 1,161,344 | 870,343 | 291,001 | locked test |

D2: 46,902 KDDTrain+ attack rows outside VAL are not used. Exact-duplicate overlap:
D2 FIT→TEST 102 rows, KDDTrain+→KDDTest+ 664; D3 FIT→VAL 2,179, FIT→TEST 3,646,
VAL→TEST 58,991. These are future observations identical to past ones, not leakage of
labels; Step 7.2 also reports test metrics without rows that have a twin in the fit data.

The integrity audit counts classes in every partition, including the test partitions,
without applying any model; the locked tests are first *evaluated* in Step 7.2.

## 9. Checksums

| Dataset | Normalized SHA-256 | Split SHA-256 |
|---|---|---|
| D1 | `08363fad75612e7d2d476afcfbcb087762b4598e89dcdd1a0430465bd9a38312` | `c7532d0c6ba24e1626f4ca4cda88a15c576fb9e2d089fe6c8abda125b8cf500c` |
| D2 | `28e40207a9780312fa24e0bf95e97a5893f7b41f346282bd6ba0555997eeb446` | `46d9429031d9cce57b920b14156fc47dc17b46c29745d6b55914485b8d238743` |
| D3 | `6a7378b39e3b938734d670235b523a98924ed686770dc24c78f2e7f7f72274c4` | `a3b28db5a26f3ab6c783022a0427d4816096d4d4a1ad1a57e75c1d9effb8b7ed` |

Every split partition also records the SHA-256 of its row identifiers (D1 also of its
vectors). Reproducibility: `prepare --check` regenerated all nine JSON files from the raw
data and found them byte-identical (3 min 26 s).

## 10. Tests

`tests/unit/benchmarks` (27 tests): parser determinism, schema stability, label-map
determinism and closure, U+FFFD labels, malformed and unknown inputs refused without
echoing values, a row independent of other rows (no fitting), duplicate and conflict
counting, NaN/inf policy, the duplicated column check, grouped sampling reproducibility
and group integrity, NSL-KDD split (normal-only fit, no duplicate across FIT and VAL),
CICIDS day split (malicious Monday refused), lab determinism, on-time replay, vectors
equal to extraction over the whole history, labels unreachable from features, ground
truth equal to the generator's, cut-offs/embargo/group purging, agreement with
`ml.training.split.split_vectors`, calendar coverage, and the structural no-fit guard.
Result: **27 passed, 0 failed, 0 skipped**; ruff and strict mypy clean.

## 11. Result

```text
STEP 7.1 STATUS: PASS
Datasets ready: ADIS-LAB-v1 (synthetic), NSL-KDD, CICIDS-2017 MachineLearningCVE
Integrity: PASS
Split manifests: PASS
Session leakage controls: PARTIAL (PASS for ADIS-LAB-v1; UNVERIFIED for NSL-KDD and CICIDS-2017, which carry no session or host identifiers)
Checksums: PASS
Tests: 27 passed / 0 failed / 0 skipped
Ready for Step 7.2: YES
```
