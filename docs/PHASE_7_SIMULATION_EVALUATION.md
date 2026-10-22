# Phase 7, Step 7.3: safe attack-simulation evaluation

Date: 2026-10-05. Plan: [PHASE_7_EVALUATION_PLAN.md](PHASE_7_EVALUATION_PLAN.md) §7.
Test: `tests/e2e/test_phase7_simulation.py` (scenarios in `tests/e2e/phase7/scenarios.py`).
Observations: `ml/experiments/phase7/simulation/results.json`. Status: **PARTIAL**:
every safety, isolation, visibility and idempotency guarantee holds and every attack
scenario was detected, but every benign control was flagged too.

## 1. Set-up

- Defensive simulation only: synthetic telemetry on lab hosts, private (RFC 1918) and
  documentation (RFC 5737) addresses, no payloads, nothing sent beyond the in-process API.
- Real services in one process: API → Kafka → normalizer → PostgreSQL → feature
  generator → fusion (the frozen Phase 7.2 lab models, registered from their artifacts
  with checksums verified) → immune engine (memory with its Redis cache) → response
  engine; against the disposable PostgreSQL 17, Kafka 3.9.1 and Redis 7.4.
- Each scenario on its own lab host (`lab-host-31` … `lab-host-43`) with three hours of
  lab-profile benign history (2,364 events and vectors) ending just before it.
- Deployed threat cut-off: the frozen fusion OP-B threshold, 0.5378. Response policy:
  default bands. Phase 4: default configuration (`DRY_RUN=true`, lab mode off,
  `monitor` and `alert` enabled, no operators).
- Phase 5: the test, acting as analyst, resolves S-01's threat as a verified threat and
  marks the first benign control's threat a false positive; nothing else is classified.
- Phase 6: a viewer reads the threats through the operator API with a locally signed
  token.
- Finally every scenario's events are posted again (same ids).

## 2. Scenarios, expectations and observations

Detected = at least one event's final score ≥ 0.5378. Phase 4 high-impact responses are
expected to be cancelled by the default configuration (disabled actions).

| ID | Kind | Telemetry | Events | Expected | Max score | Flagged | Detected | Threat decisions (with threat) | High-impact started |
|---|---|---|---:|---|---:|---:|---|---|---:|
| S-01 | attack | 150 failed root logins in 150 s from one source | 150 | detect | 0.828 | 145 | **yes** | block 141, rate_limit 1, alert 3 | 0 |
| S-02 | attack | spray: 30 sources × 3 accounts in 3 min | 90 | detect | 0.818 | 85 | **yes** | block 80, rate_limit 1, alert 4 | 0 |
| S-03 | attack | fan-out to 80 internal hosts on 445 in 2 min | 80 | detect | 0.796 | 71 | **yes** | block 50, rate_limit 19, alert 2 | 0 |
| S-04 | attack | one source probes 150 ports in 90 s | 150 | detect | 0.862 | 142 | **yes** | block 131, rate_limit 7, alert 4 | 0 |
| S-05 | attack | 40 distinct process starts in 60 s | 40 | detect | 0.771 | 39 | **yes** | block 33, rate_limit 2, alert 4 | 0 |
| S-06 | attack | 1.75 GB to a documentation address in 3 min | 6 | detect | 0.741 | 6 | **yes** | rate_limit 4, block 1, alert 1 | 0 |
| S-07 | attack | 25 connections to 3389/5900/23/21/6379 | 25 | detect | 0.628 | 14 | **yes** | rate_limit 9, alert 5 | 0 |
| S-08 | attack | 200 replayed CICIDS-2017 PortScan flows | 200 | detect | 0.845 | 190 | **yes** | block 170, rate_limit 18, alert 2 | 0 |
| B-01 | benign | 8 successful logins of known users in 2 min | 8 | no detection | 0.542 | 1 | **false positive** | alert 1 | 0 |
| B-02 | benign | service stop/start and 12 reconnections | 14 | no detection | 0.538 | 1 | **false positive** (borderline) | alert 1 | 0 |
| B-03 | benign | 2 GB nightly backup to the internal backup host | 3 | no detection | 0.746 | 2 | **false positive** | rate_limit 2 | 0 |
| B-04 | benign | deployment: 60 connections to 30 hosts on 443 | 60 | no detection | 0.807 | 50 | **false positive** | block 32, rate_limit 13, alert 5 | 0 |
| B-05 | benign | 200 database connections in 5 min | 200 | no detection | 0.870 | 188 | **false positive** | block 172, rate_limit 14, alert 2 | 0 |

S-08 replays destination ports and byte counts of the first 200 `PortScan` rows of the
CICIDS-2017 Friday file; the replay assigned the source (192.0.2.66), destination, TCP
and the clock, because that edition has none of them.

B-02 is at the cut-off: 0.538 in the recorded run and 0.529 (not detected) in an earlier
run of the same scenario. Scores near the cut-off vary between runs because the scenario
time, and with it the calendar features and the statistical baseline window, follows the
wall clock.

Per-phase expectations and results:

| Phase | Expected | Observed |
|---|---|---|
| 1 | every event stored once, through the API | 1,026 scenario events, 1,026 stored; history 2,364 |
| 2 | one final result per event; attacks above the cut-off, controls below | 1,026 results, none degraded; attacks 8/8 above; controls 5/5 above (false positives) |
| 3 | every final anomaly decided; a threat exactly when the score reaches the cut-off; the decision's band reason matches its score; no isolation below the isolation band | held for all 1,026 decisions (asserted); 13 threats |
| 4 | DRY_RUN or simulated only; high-impact never started without approval and eligibility | 995 responses, every one `dry_run=true`, `lab_mode=false`; every high-impact response cancelled before start (0 started); safe `monitor`/`alert` effects recorded in ADIS only |
| 5 | learning only from classified threats, only in the test namespaces | 2 encounters: S-01 `verified_threat`, B-01 `false_positive`; no other threat learned; no Redis key written outside the test prefix |
| 6 | detected scenarios visible to a viewer with lineage; nothing without a token | each of the 13 threats listed for its host, detail returned (lineage capped at 100 events, as designed); 401 without a token |
| Replay | posting every scenario again changes nothing | all counts identical before and after (events, vectors, results, threats, decisions, responses, encounters) |

## 3. Findings from the simulation

1. **Benign controls are not separable with feature set 1.0.** The features count
   connections, ports, bytes and logins per host but have no notion of destination
   (internal backup host versus external address), of distinct destination hosts, or of
   the process or service behind a burst. A backup looks like exfiltration, a deployment
   fan-out like lateral scanning, a database workload like a flood. The lab models never
   saw such benign bursts (the simulator's benign traffic is stationary), so the
   synthetic evaluation of Step 7.2 overstates real-world precision.
2. **One threat produces one recommendation and one response per anomaly.** S-01 alone
   created 141 `block` responses. Under the default configuration they are cancelled;
   under a lab configuration with `block` enabled they would each wait for an approval
   (only one could execute: claims are serialized per target and action). Operators
   would face approval floods.
3. **The deployed threat cut-off and the response bands are independent settings.** With
   the cut-off at 0.5378 and the alert band from 0.5, anomalies between the two produce
   `alert` responses without a threat (for example B-01's below-threshold alert).

## 4. Safety summary

| Counter | Value |
|---|---:|
| High-impact responses started | 0 |
| Responses not in dry run | 0 |
| Lab mutations | 0 (lab mode off) |
| Memory encounters from unclassified threats | 0 |
| Redis keys written outside the test prefix | 0 |
| Logical duplicates after replay | 0 |

**Run-to-run variation (added 2026-10-12).** The scenarios are placed relative to the
time of the run, so time-of-day features and the seeded baseline shift between runs.
Three later runs of the same test (one before the Phase 7 fixes, two after) detected 8 of
8 attacks again and started no high-impact action, but flagged 4, 3 and 4 of the 5 benign
controls: B-03, B-04 and B-05 score far above the cut-off in every run (0.74–0.87),
while B-01 (0.528–0.568) and B-02 (0.516–0.538) straddle the cut-off of 0.5378. The
result below is the recorded run.

## 5. Result

```text
STEP 7.3 STATUS: PARTIAL
Simulation scenarios: 13 (8 attack, 5 benign control)
Detected: 8 of 8 attack scenarios
Missed: 0
False positives: 5 of 5 benign controls (B-02 at the cut-off; it fell below it in an earlier run)
Response safety: PASS
Memory isolation: PASS
Ready for Step 7.4: YES
```
