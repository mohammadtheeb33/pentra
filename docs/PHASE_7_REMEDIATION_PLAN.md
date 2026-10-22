# Phase 7 remediation plan: ADIS-P7-002 and ADIS-P7-003

Date: 2026-10-12. Requested by the owner after the
[fix verification](PHASE_7_FIX_VERIFICATION.md) left two high findings open. This plan is
**pre-registered**: the features, the training data, the candidates, the selection rules,
the evaluation data and the pass bars below were fixed before any new feature, profile or
model existed. Its SHA-256 and that of the new scenario file are recorded in
`ml/experiments/phase7r/preregistration.json`. Nothing already read (the Phase 7.2 locked
tests, the lab holdout, the 7.3 scenarios) is used to design, train, select or judge.

## 1. ADIS-P7-002: detection that transfers

### 1.1 Diagnosis

Two separate weaknesses:

- **The ADIS detectors** see only 14 per-host counts (feature set 1.0) and learned
  "normal" from a lab whose benign traffic is one random event a minute. Every legitimate
  burst is therefore new to them, and nothing in the features says which dimension is
  security-relevant (who is on the other side, which direction, how many accounts).
- **The algorithms on public flows** (dataset-native benchmark) run on raw heavy-tailed
  counters, and the fixed fusion weights let a weak forest dilute a strong autoencoder
  (ADIS-P7-004); every autoencoder stopped at the epoch cap (ADIS-P7-017).

### 1.2 Feature set 2.0

A new version of the contract (1.0 stays supported unchanged: stored vectors, models and
the Phase 7 evidence keep working). Feature set 2.0 is the 14 features of 1.0, in the
same order, followed by seven 5-minute features. **Internal** addresses are 10/8,
172.16/12, 192.168/16, 100.64/10, 127/8, 169.254/16, ::1, fe80::/10 and fc00::/7;
every other address is **external** (documentation ranges included). The definition is
part of the contract, not a setting.

| Feature | Definition (host's events in the last 5 minutes) |
|---|---|
| `failed_logins_external_5m` | failed login attempts whose `src_ip` is external |
| `failed_login_usernames_5m` | distinct `username` values among failed login attempts |
| `login_failure_ratio_5m` | failed / (failed + successful) login attempts; 0 without attempts |
| `external_connection_count_5m` | connections whose `src_ip` or `dst_ip` is external |
| `external_inbound_ports_5m` | distinct `(protocol, dst_port)` of connections whose `src_ip` is external |
| `external_bytes_sent_5m` | `bytes_sent` of connections whose `dst_ip` is external |
| `unique_destination_ips_5m` | distinct `dst_ip` of connections |

Both extractors (the reference functions and the incremental `HostFeatureState`) compute
them, and the existing equality tests extend to them.

### 1.3 Training data: ADIS-LAB-v2

The lab generator gains an opt-in **operations profile** (the v1 generation is unchanged
byte for byte). Hosts get roles, and their benign traffic adds scheduled operations:

| Host | Role | Operations |
|---|---|---|
| lab-host-01 | web server | inbound HTTPS from external clients (port 443 only) |
| lab-host-02 | database server | inbound database batches from application hosts (5432), nightly |
| lab-host-03 | file server | nightly rsync of 0.3–2 GB to the backup server (873) |
| lab-host-04 | deployment server | weekday deployments to internal hosts (22/443) with tool starts; service restarts |
| lab-host-05 | jump host | weekday shift-start login bursts with occasional typos |
| all | | monitoring scrapes (inbound 9100 from the monitoring host), log shipping (514) |

Run `p7r-lab-v2`: seed 11, start 2026-07-06T00:00Z, 21 days, 5 hosts, one benign event a
minute on average, 160 attacks of the existing kinds, partitions and embargo as
ADIS-LAB-v1 (TRAIN < day 10, CAL < 13, VAL < 17, TEST < 21, 600 s embargo).

### 1.4 Candidates and selection (validation only)

ADIS detectors on ADIS-LAB-v2 (feature set 2.0):

- Isolation Forest as in Phase 7.2; Autoencoder with early stopping (at most 300 epochs,
  patience 20 on the CAL loss); the statistical detector unchanged.
- Fusion weights: the grid of `(IF, AE, STAT)` in steps of 0.1, each at least 0.1,
  summing to 1; the weights with the highest VAL PR-AUC of the fused score (ties: closest
  to 0.4/0.4/0.2). They become the `FUSION_*_WEIGHT` settings of the candidate.
- Operating points from VAL only: OP-B (max-F1) as the threat cut-off, OP-C with
  `cp-fpr-v2`.

Dataset-native algorithms on CICIDS-2017 (FIT and VAL partitions of Step 7.1 only):

- Preprocessing candidates: as in Phase 7.2, or a signed `log1p` of every feature before
  scaling (fitted on FIT).
- Detectors: Isolation Forest, Autoencoder (early stopping as above), K-Means distance
  (k in {8, 16, 32}, fitted on FIT; score = distance to the nearest centroid, scaled by
  the FIT 99th percentile).
- Fusion weights over the available detectors on the same grid; the combination with the
  highest VAL PR-AUC is the candidate.

### 1.5 Evaluation data, read once each after a freeze

| Data | Role | Status at pre-registration |
|---|---|---|
| ADIS-LAB-v2 TEST | locked test of the ADIS candidate | not generated |
| Simulation set v2 (`tests/e2e/phase7/scenarios_v2.py`) | 16 fresh scenarios through the live pipeline with the frozen candidate | written, never run |
| CSE-CIC-IDS2018, nine "Processed Traffic Data for ML Algorithms" files (all except `Thuesday-20-02-2018`, 4 GB) from the dataset authors' public bucket | external test of the dataset-native candidate; never seen by any model | not downloaded; only file names and sizes known |

Before the freeze only the CSE-CIC-IDS2018 header lines are read (to map its column names
to CICIDS-2017's). The simulation set runs three times (scenario times relative to the run
time differ), each run recorded.

### 1.6 Pass bars (decide whether ADIS-P7-002 closes)

1. **Simulation v2, all three runs**: at least 6 of 8 attacks detected (a threat at the
   frozen cut-off), at most 1 of 5 in-profile benign controls flagged, 0 high-impact
   actions started. Out-of-profile controls are reported without a bar.
2. **CSE-CIC-IDS2018**: fused ROC-AUC at least 0.80 over the nine files.
3. Informational (plan §11): ADIS-LAB-v2 TEST fused ROC-AUC at least 0.90 and FPR at most
   5 % at OP-B.

ADIS-P7-002 closes only if bars 1 and 2 hold. Otherwise it stays open, with the new
measurements as evidence. If both hold, feature set 2.0 with the frozen fusion weights
becomes the documented recommended configuration; the shipped default stays 1.0 until
trained 2.0 models exist in a deployment's registry.

## 2. ADIS-P7-003: browser journeys

Playwright (pinned `@playwright/test`, Chromium) drives the real operator console:
Next.js built from `frontend/`, the operator API on the disposable PostgreSQL, and the
loopback Supabase Auth fixture (`apps/demo_auth.py`) with keys and users generated per
run. Journeys:

1. sign-in with valid credentials; a wrong password is refused; sign-out;
2. overview, events, threats and responses pages load real data; empty and error states
   render (API stopped);
3. the live event stream shows an event stored after the page opened;
4. a viewer cannot approve: the control is unavailable and the API answers 403;
5. an analyst approves a pending lab response and sees its new status; requests a
   rollback;
6. an expired session returns to sign-in.

ADIS-P7-003 closes when the suite passes against those real services.

## 3. Rules

No retuning on anything already read; no fabricated data; defensive simulation only;
DRY_RUN and lab-only execution unchanged; no test weakened; Phase 8 not started. Results
go into [PHASE_7_REMEDIATION_REPORT.md](PHASE_7_REMEDIATION_REPORT.md) whatever they are.
