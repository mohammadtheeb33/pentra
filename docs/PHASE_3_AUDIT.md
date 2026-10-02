# ADIS Phase 3 Audit

Audit date: 2026-09-27. Scope: Phase 3, "Immune Learning Core", steps 3.1–3.6. The
repository's status document files some of these steps under "Phase 4 (early)"; this
audit follows the requested scope.

This document is **historical evidence of the state before remediation**. No production
code was changed while collecting it. The fixes are reported separately in
[PHASE_3_REMEDIATION_REPORT.md](PHASE_3_REMEDIATION_REPORT.md).

> **Status update (2026-09-30).** All fourteen findings were fixed in the
> [remediation](PHASE_3_REMEDIATION_REPORT.md), including the one this audit called the
> critical gap: Phase 3 now exists as a running stage (`python -m apps.immune_engine run`).
> The failing path named in §2 (Security Event → … → persisted recommendation) now runs as
> one chain in a new end-to-end test, `tests/e2e/test_full_chain.py`, which sends events
> over HTTP through the real API, normalizer, feature generator, fusion worker and immune
> engine ([AUDIT_FOLLOW_UP_REPORT.md](AUDIT_FOLLOW_UP_REPORT.md)): one row per event at
> every stage, one threat, one recommendation per anomaly, the request's trace id intact,
> and nothing executed or published to `adis.responses`. A new host arrives in statistical
> warm-up with confidence 0.8 (fusion evidence coverage), so `isolate`, which needs 0.85,
> cannot be recommended for it until the baseline exists. The follow-up also closed a gap
> this audit did not cover: an agent-bound token could write any host's telemetry, the key
> every recommendation is built on (ARCHITECTURE.md OD-34).
>
> The verdict below (**FAIL, not ready for Phase 4**) is the verdict at audit time.

## 1. Executive Summary

**Overall: FAIL. Ready for Phase 4: NO.**

The individual Phase 3 building blocks are solid and well tested in isolation:

- the deterministic rule policy;
- the threat tables and repository;
- DBSCAN clustering;
- the offline RL environment;
- the DQN and its registry integration;
- the rule-versus-DQN evaluation.

However, **Phase 3 does not exist as a running stage.** Nothing consumes the Phase 2
output `adis.anomalies`. No final anomaly ever becomes or joins a threat, no policy is
invoked at runtime, and no recommendation is persisted. The system therefore cannot yet
answer "what defensive action should be recommended for this threat context?" for real
telemetry. The end-to-end path Security Event → … → persisted recommendation fails.

The audit also found three correctness defects inside otherwise complete components:

- **Episode semantics (RL environment).** The environment reports a time limit (the
  simulator horizon, or the end of a recording) as `terminated`. Its observation has no
  time index, so this corrupts Q-learning targets. A toy task the DQN should solve fails
  at γ = 0.95 and passes once the episode end is reported as `truncated` (§11).
- **Label proxy (RL simulator).** `known_threat` is a perfect proxy for the hidden
  attack label: it was 1 on 728 attack steps and 0 benign steps (§17).
- **Idempotency (threats).** Threat creation is not idempotent and records no link from
  a threat to the anomaly result that caused it (§6).

No code anywhere can execute a response. The DQN cannot emit an action outside the
shared domain. Phase 1 and Phase 2 regressions pass.

## 2. Final Phase 3 Objective

> Does the system reliably answer "What defensive action should be recommended for this
> threat context?" without executing it?

**No.**

- *Without executing it:* yes. Nothing executes, and every recommendation type is
  recommendation-only by construction (§18).
- *For real anomalies:* no. There is no runtime that turns a final anomaly into a
  threat context and a recommendation (ADIS-P3-001).
- *Policy inputs:* the policy inputs have no production source (ADIS-P3-005).
- *Traceability:* recommendations are not stored (ADIS-P3-002).

## 3. Step Status

| Step | Component | Status | Evidence | Issues |
|------|-----------|--------|----------|--------|
| 3.1 | Rule Policy | PARTIAL | 241 unit tests; 5,000 random states × 4 calls gave 0 mismatches; every threshold probed at `nextafter` below, at and above, with no gaps; content-addressed version; bounded reason codes | Never invoked at runtime; no production source for `confidence`, `asset_criticality`, `recent_alert_count` or `known_threat` (P3-005) |
| 3.2 | Threat Model | PARTIAL | Tables with CHECKs, guard trigger, RLS; 85 unit and 31 integration tests; deadlock-free locked linking | Creation not idempotent, and no anomaly→threat relation (P3-003); lifecycle any→any (P3-011) |
| 3.3 | Threat Clustering | PARTIAL | Synthetic A/B/noise separated exactly; order-independent run and cluster ids; parameters persisted; 71 unit, 10 database and 6 CLI tests | Noise anomalies not persisted individually (P3-008); batch only, no runtime context |
| 3.4 | RL Environment | PARTIAL | Gym-like API, explicit 16-float state, 7 fixed actions, fingerprinted reward; no constant policy dominates (§10) | Time limits reported as terminal (P3-004); `known_threat` label proxy (P3-006); runtime state sources undefined (P3-005) |
| 3.5 | DQN | PARTIAL | Correct dimensions, target network, bounded replay, ε schedule, TD/terminal targets, registry integration, recommendation-only, 20/20 mutations | Toy task fails at γ = 0.95 because of P3-004; no toy test in the suite (P3-007); artifact lacks observation-encoding parameters (P3-005) |
| 3.6 | Policy Evaluation | PASS (framework) | Identical scenarios, disjoint seed streams, strict gates, no promotion, 18/18 mutations | Its reference DQN evidence came from a DQN trained under P3-004 and P3-006 (P3-014) |

## 4. Phase 2 → Phase 3 Contract

| Question | Finding (from code) |
|---|---|
| Authoritative topic | `adis.anomalies` (`FINAL_ANOMALIES_TOPIC`, `packages/kafka/topics.py`) |
| Event type / version | `detector.anomaly_fused`, `event_version` 1 (`FusionResult.to_envelope`) |
| Payload | `FusionResult` plus `id`: `feature_vector_id`, `event_id`, `host_id`, `input_sha256`, `fusion_version`, policy, `if_score`, `ae_score`, `stat_score`, `final_anomaly_score` ∈ [0, 1], `degraded`, `missing_detectors`, `effective_weights`, `reason_codes`, `model_versions`, `detector_results`, `created_at`; `trace_id` in the envelope |
| Identity | `id = uuid5(feature_vector_id / fusion_version)`, also the durable `adis.anomaly_results` row id |
| Confidence | Omitted as scientifically unsupported. The database enforces `CHECK (confidence IS NULL)` on `anomaly_results` |
| Component scores | `adis.detector.scores` (`detector.isolation_forest_scored`, `detector.autoencoder_scored`, `detector.statistical_scored`); described as diagnostic only |
| **Phase 3 consumer** | **None.** `grep` finds no consumer of `adis.anomalies`, `adis.threats` or `adis.responses`. `apps/immune_engine` contains only the batch clustering CLI; `apps/response_engine` is a placeholder |

**Authoritative input test: not executable.** There is no Phase 3 threat processing to
publish into, so it cannot be shown that a valid final anomaly is accepted and component
scores are refused. The only Phase 3 code reading Phase 2 output is the clustering job.
It reads `adis.anomaly_results`, which only the fusion worker writes, so clustering does
use final results.

**Contract status: FAIL** (ADIS-P3-001).

## 5. Rule Policy Findings

- **Inputs** (`PolicyInput`): `anomaly_score`, `confidence`, `known_threat`,
  `asset_criticality` and `recent_alert_count`, all strict and required.
- **Input sources.** None has a production source today:
  - the final score exists, but nothing calls the policy;
  - Phase 2 deliberately provides no confidence;
  - there is no asset inventory;
  - there is no alert history;
  - there is no immune-memory recognition.

  No default is invented anywhere: the absence is total (P3-005).
- **Action domain.** One definition in `packages.response.Decision`. `ml.rl.ACTIONS`,
  `packages.dqn.contract.ACTIONS` and the evaluation reuse it; parity is tested. Indices
  0–6 are `no_action`, `monitor`, `alert`, `rate_limit`, `block`, `isolate`,
  `deploy_honeypot`.
- **Determinism.** 5,000 random states × 4 calls through the engine and the pure
  function gave **0 mismatches**.
- **Boundaries.** Every band start (0.3, 0.5, 0.7, 0.8, 0.9) × every criticality was
  probed at `nextafter(b, 0)`, `b` and `nextafter(b, 1)` with confidence 0.9. There are
  no gaps or overlaps. The only flips are at band starts, plus the intended one-step
  escalation for high and critical assets. 0.9 yields `block` for unknown threats, since
  isolation needs corroboration (by design).
- **Configuration.** `ResponsePolicySettings` (`RESPONSE_POLICY_*`), validated ordering,
  `ResponsePolicy.version` = revision plus SHA-256.
- **Explainability.** A bounded reason-code vocabulary: exactly one band code, then
  escalations, gates and corroboration. The 241 tests include a golden table.
- **Execution.** The result is `Recommendation.execution = "recommendation_only"`, and
  an import-allowlist test covers it.

## 6. Threat Model Findings

- **Schema.** `threats` has id, `first_event_id` (FK), host, type, status, severity,
  `anomaly_score`, `confidence`, `first_seen`/`last_seen`, `event_count`, `cluster_id`
  (FK), `known_threat`, metadata and timestamps. `threat_events` has PK
  `(threat_id, event_id)`. CHECKs, the guard trigger and RLS are verified by tests.
- **Lifecycle.** Five statuses; any transition, including reopening, is allowed on
  purpose (OD-29). It is intentional but has no policy or journal (P3-011).
- **Idempotency: FAIL.** `ThreatRepository.create` inserts a new threat (UUIDv7) on
  every call. Calling it twice with the same first event creates two threats. Neither
  table has a relation to `anomaly_results`, so "one logical threat per anomaly" cannot
  even be expressed (P3-003).
- **Multiple anomalies.** There is no rule for joining related anomalies to a threat,
  because no code creates threats from anomalies.
- **Lineage: PARTIAL.** Threat → `threat_events` → `security_events` → (by `event_id`)
  `feature_vectors` → `anomaly_results` is reachable through joins. But nothing records
  *which* anomaly result opened or joined a threat. A vector can have several results
  (one per fusion version), and `trace_id` is not preserved on the relation.
- **Concurrency.** Linking events is serialized by the threat's row lock (a
  deterministic deadlock test exists). Concurrent *creation* for the same anomaly is not
  guarded.

## 7. Clustering Findings

- **Input: PASS.** 12 windowed behavioral features of final anomalies
  (`anomaly_results` joined with `feature_vectors`). No identifiers, calendar fields,
  payloads or secrets.
- **Scaling: PASS (intentional).** `log10(1 + x)`, so distances count orders of
  magnitude and no scaler is fitted. Byte counts span more decades than counts, which is
  documented as intended semantics.
- **Determinism: PASS.** A reversed input gave an identical run id and identical cluster
  ids. The run id is a UUIDv5 of parameters, window and input ids; a cluster id is a
  UUIDv5 of run and members. DBSCAN labels are never used as identities.
- **Noise: PARTIAL.** `ClusteringRun.noise_ids` exists in memory, but only
  `cluster_runs.noise_count` is persisted. Which anomalies were noise in a run cannot be
  queried (P3-008).
- **Parameters: PASS.** `eps`, `min_samples` and the metric come from `CLUSTER_*`
  settings, persisted per run and part of the run id.
- **No response: PASS.** An import-restriction test enforces it.
- **Synthetic check.** Two tight clusters of 30 plus 2 outliers gave 2 clusters of 30 and
  exactly the 2 outliers as noise.
- **Latency.** 500 points in 0.08 s and 2,000 points in 0.60 s, each including 10
  bootstrap refits.

## 8. RL State Findings

The state is 16 float32 components, from `ml/rl/environment.py::OBSERVATION_FIELDS`:

| Component | Source in the environment | Production source |
|---|---|---|
| anomaly_score, confidence | Simulator or labelled record | Final score exists; confidence none |
| known_threat | Simulator: 1 exactly when a "known" attack is active | None (no immune memory) |
| asset_criticality (rank / 3) | Simulator or record | None (no asset inventory) |
| failed_login / connection / event rates (log-scaled, capped) | Simulator or record | Derivable from Phase 2 features, but not implemented |
| response_success_rate (Laplace) | The agent's own containments in the episode | None (no executed responses) |
| resource_pressure | Base load + impacts of the last 5 actions | None |
| previous_response (one-hot) | The agent's previous action | None |

- Normalization: bounded to [0, 1] and tested.
- Ground truth in the observation: none directly (tested). But `known_threat` is a
  deterministic function of the hidden label (P3-006).
- Training and evaluation preprocessing are identical, since both use the environment.
- The trained artifact does **not** record the encoding parameters (rate caps, pressure
  window, capacity and impacts). A runtime could not reproduce the preprocessing
  (P3-005).

## 9. Reward Function Findings

The reward is `ml/rl/rewards.py`, `reward-v1`, with every weight configurable and
fingerprinted. Components: detection (once per attack), missed, appropriateness,
mitigation, exposure, true negative, false positive, high impact and cost. Validation
guarantees three things:

- prolonging an attack never pays;
- an unnecessary block or isolate is the worst benign outcome;
- an insufficient response never wins on cost alone.

The reward uses ground truth only *after* the action, and never places it in the state.
No reward term dominates: the constant-policy table (§10) shows every component
matters.

## 10. Reward-Gaming Tests

300 simulated episodes, seed 7000, default reward and simulator. The rule policy uses
the defaults; the DQN is the default-parameter reference, seed 42, trained 45.2 s.

| Policy | Mean return | Std | Detection rate | FP rate | High-impact FPs | Mitigated / attacked |
|---|---|---|---|---|---|---|
| DQN | **1.86** | 2.61 | 0.845 | 0.0066 | 16 | 140/140 |
| Rule policy | 0.82 | 4.04 | 0.933 | 0.0387 | 8 | 140/140 |
| always monitor | −12.27 | 19.65 | 0 | 0 | 0 | 0/140 |
| always no_action | −16.59 | 25.81 | 0 | 0 | 0 | 0/140 |
| always alert | −31.34 | 9.57 | 1 | 1 | 0 | 0/140 |
| always rate_limit | −40.01 | 5.56 | 1 | 1 | 0 | 140/140 |
| always deploy_honeypot | −46.21 | 7.91 | 1 | 1 | 0 | 140/140 |
| random | −62.35 | 25.29 | 0.682 | 0.714 | 2,506 | 54/54 |
| always block | −161.06 | 70.93 | 1 | 1 | 8,821 | 140/140 |
| always isolate | −166.61 | 73.06 | 1 | 1 | 8,996 | 4/4 |

**No trivial constant policy dominates.** The best constant, always monitor, trails the
rule policy by 13 per episode. The DQN's distribution is not collapsed: `no_action`
89.9%, `monitor` 6.4%, `alert` 0.7%, `rate_limit` 0.5%, `block` 1.6%,
`deploy_honeypot` 1.0%. **PASS.** Caveat: these DQN numbers come from training under
P3-004 and P3-006.

## 11. DQN Findings

- **Architecture: PASS.** MLP 16 → ReLU(64) → ReLU(64) → 7, seeded with a local
  generator.
- **Target network: PASS.** Initialized from the online weights and hard-copied every
  `target_sync_interval` updates. `requires_grad_(False)`, and the optimizer holds only
  online parameters. Targets are computed under `no_grad` (Double DQN by default).
- **Replay: PASS.** Ring buffer with capacity ≤ 1,000,000, validated transitions,
  uniform sampling.
- **ε-greedy: PASS.** Linear decay; evaluation is greedy.
- **Targets: PASS as coded.** `r + γ (1 − terminated) Q_target(s', a')`, and terminal
  transitions do not bootstrap. What is *terminal* is wrong upstream (P3-004).
- **Batch training: PASS.** Huber loss, Adam, gradient-norm clipping, and training stops
  on a non-finite loss.
- **Checkpoints: PASS**, with exact resume. Artifact metadata includes the observation
  version, action order, architecture, hyperparameters, seed, environment fingerprint
  and reward version. It lacks the observation-encoding parameters (P3-005).
- **Determinism: PASS.** Bit-identical results on CPU with a fixed seed (tested).
- **Toy learning: FAIL.** The toy is a deterministic replay of 40 episodes of 5 steps,
  alternating a quiet host and a severe known attack, with mitigation impossible. The
  optimal mean return is −1.6875.

  | Configuration | Test mean | Action distribution |
  |---|---|---|
  | γ = 0.95, 600 episodes | −2.194 | no_action 0.19, monitor 0.285, isolate 0.315, honeypot 0.21 |
  | γ = 0.95, 2,000 episodes | −2.204 | monitor 0.475, isolate 0.315, honeypot 0.21 |
  | γ = 0.5 or 0, 2,000 / 600 episodes | −1.797 | no_action 0.475, isolate 0.525 |
  | γ = 0.95, episode end as **truncation** | **−1.811** | isolate on every attack step |

  More training does not help at γ = 0.95, and reporting the episode end as truncation
  fixes it. The defect is the environment's episode semantics (P3-004), not the DQN
  update. No toy test exists in the suite (P3-007).
- **Inference latency** (policy loaded once): p50 213 µs, p95 328 µs.

## 12. Model Registry Findings

The DQN uses the same generic registry, with no separate DQN registry: a `dqn`
validator in `create_registry`.

- **Lifecycle: training → gates → candidate or failed.** `train_registered` only seals
  the artifact, and only `ml.evaluation.policies.gate_version` calls `mark_candidate`.
  No code under `ml/` calls `activate_version` (tested).
- **Artifact safety.** Tensor-only, weights checksummed before loading, `weights_only`
  loading, pinned runtimes, and `execution` fixed to `recommendation_only`.

**PASS.**

## 13. Rule vs DQN Evaluation

- **Same scenarios, states, action costs, reward and partition.** Yes: per-scenario
  seeds are shared, and the evaluation seed stream is disjoint from the training,
  validation and test streams (tested over 2,000 seeds each).
- **Leakage.** The independence gate fails closed for historical data equal to the
  training records.
- **Metrics.** All requested metrics are present. Action distributions are reported.
- **Baselines.** The random baseline is in the trainer's test comparison; constant
  policies are covered by the RL tests and §10.
- **Gates.** Configurable and fingerprinted. No automatic promotion.
- **Reference result (default gates):** REJECTED on missed attack steps (13.7% against
  2.5%).

**Framework: PASS.** The evidence it produced must be regenerated after P3-004 and
P3-006 (P3-014).

## 14. Database Findings

Present: `threats`, `threat_events`, `cluster_runs`, `clusters`, `cluster_members`,
`model_versions` and `model_version_events`. All have FKs, CHECKs, indexes and RLS, with
no Supabase API privileges.

Missing:

- an anomaly→threat relation (P3-003);
- `policy_decisions` or any recommendation record (P3-002);
- per-anomaly clustering noise (P3-008).

## 15. Kafka / Idempotency Findings

No Phase 3 Kafka processing exists, so offset safety, duplicate delivery (1, 2 and 10
times), stalls and ordering **cannot be tested: FAIL** as a requirement (P3-001). At
repository level, a repeated `create` duplicates threats (P3-003).

## 16. Concurrency Findings

- Event linking under concurrency: PASS (row lock, deadlock test).
- Same anomaly processed by two workers: not applicable (no worker). The data model
  would allow two threats (P3-003).
- Cluster runs are content-addressed and idempotent (tested).

## 17. Data Leakage Findings

| Check | Result |
|---|---|
| Future anomaly information in the RL state | None found |
| Future response outcome in the state | None; the success rate counts only past containments |
| Ground-truth label before the action | **Issue:** `known_threat` is 1 exactly when a known attack is active: 728 attack steps, 0 benign steps over 300 episodes (P3-006) |
| Test scenarios used in training | None (disjoint seed streams; tested) |
| Evaluation scenarios used for reward tuning | None: the reward calibration used a synthetic severity × criticality grid |
| Clustering using future records | Not at decision time: clustering is retrospective and batch, and feeds no decision |
| Threat aggregation using unknown events | Not applicable (no aggregation runtime) |

**Data leakage: ISSUES FOUND** (P3-006).

## 18. Safety Findings

The search for code that could act found none:

- `subprocess`, `socket`, `iptables`, `netsh` and firewall APIs;
- process kills;
- honeypot orchestration;
- any HTTP call outside the registry and Storage.

Phase 3 packages are guarded by import-allowlist tests (`packages/response`,
`packages/dqn`, `ml/rl`, `ml/training/dqn`, `ml/evaluation/policies`). `DRY_RUN`
defaults to `true`, and no service imports `packages.dqn` or `ml`. **Real response
execution: NONE.**

- **Invalid DQN actions: fail safely.** `greedy_actions` returns 0–6, and
  `DQNRecommendation` validates the decision against the `Decision` literal.
- **Operator gates: gap.** DQN recommendations are not checked against operator gates.
  The reference DQN recommends `deploy_honeypot` while deception is disabled, and
  nothing records that (P3-010).

## 19. Observability Findings

- Clustering CLI: structured logs, no metrics.
- DQN training and evaluation: structured logs.
- Phase 3 runtime: no metrics, health or readiness, since there is no service; and no
  compose service or Prometheus target (P3-009).

## 20. Phase 3 End-to-End Verification

| Scenario | Result |
|---|---|
| A. Low anomaly | **FAIL**: no runtime |
| B. High anomaly | **FAIL** |
| C. Duplicate anomaly | **FAIL** (no consumer; repository duplicates) |
| D. Two related anomalies | **FAIL** (no join rule) |
| E. Clear synthetic cluster | PASS (clustering job, §7) |
| F. Noise anomaly | PARTIAL (noise counted, not persisted per anomaly) |
| G. DB outage | **FAIL**: no runtime |
| H. Kafka outage | **FAIL**: no runtime |
| I. Rule policy deterministic | PASS (library, §5) |
| J. DQN unavailable, rule baseline remains | **FAIL**: no runtime |
| K. Invalid DQN model rejected | PASS (validator and loader, 22 artifact tests) |
| L. DQN evaluation executes nothing | PASS |

**Phase 3 E2E: FAIL.**

## 21. Phase 2 Regression

**PASS.** `tests/e2e/test_phase2_resilience.py`: 3 passed:

- a database outage during the history read gives one complete result;
- a Kafka outage during publication gives one logical result;
- a Redis restart falls back to local limits.

The whole integration suite, including Phase 2 detector, fusion and resilience tests,
passes on PostgreSQL 17 and on the Supabase image. `adis.anomalies` carries only
`detector.anomaly_fused` (fusion pipeline and topic tests).

## 22. Phase 1 Regression

**PASS.** `tests/e2e/test_phase1_pipeline.py` passed. It covers real API, normalizer and
agent processes, Kafka and database outages, and no loss or duplication.

## 23. Performance Sanity

CPU, single process:

| Operation | p50 | p95 |
|---|---|---|
| Rule policy recommend | 9.9 µs | 18.8 µs |
| DQN recommend (model loaded once) | 213 µs | 328 µs |
| Clustering, 500 / 2,000 anomalies (10 bootstrap refits) | 0.08 s / 0.60 s | — |
| Threat creation, anomaly-to-recommendation latency | not measurable: no runtime | — |

The DQN is never loaded per event, since no runtime loads it.

## 24. Test Results

All runs were on the unmodified code, 2026-09-27:

| Suite | Command | Passed | Failed | Skipped |
|---|---|---|---|---|
| Static | `ruff check .`, `ruff format --check .`, `mypy` (441 files), `pip check` | clean | 0 | — |
| Unit | `python -m pytest tests/unit -q -p no:cacheprovider -rs` | 3,592 | 0 | 2 |
| Integration, PostgreSQL 17 | `TEST_DATABASE_URL=… ADIS_REQUIRE_SERVICES=1 python -m pytest tests/integration --ignore=tests/integration/storage` | 187 | 0 | 3 |
| Integration, Supabase image | same with `TEST_DATABASE_IS_SUPABASE=1` | 190 | 0 | 0 |
| Private Storage | `python scripts/storage_test.py tests/integration/storage` | 10 | 0 | 0 |
| End to end | `TEST_E2E=1 python -m pytest tests/e2e -v` | 4 | 0 | 0 |
| **Total** | | **3,983** | **0** | **5** |

Skips:

- 2 unit tests are POSIX file-permission checks, which cannot run on Windows;
- 3 PostgreSQL tests check Supabase roles that plain PostgreSQL lacks. They run, and
  pass, in the Supabase-image run.

Passing suites are not a Phase 3 pass: the missing runtime has no tests to fail.

## 25. Technical Debt

- OD-29: threat status workflow.
- OD-31: historical-episode exporter and off-policy evaluation.
- OD-32: serving learned recommendations.
- OD-15: retention.
- The simulator's signal constants are hardcoded (P3-013).
- `IMPLEMENTATION_STATUS.md` files steps 3.1 and 3.4–3.6 under "Phase 4 (early)"
  (P3-012).

## 26. Missing Requirements

1. A Phase 3 runtime consuming `adis.anomalies`, with strict event-type and schema
   validation.
2. Anomaly → threat processing: idempotent, with an explicit join rule and lineage.
3. Production sources for every policy input.
4. Runtime rule and DQN recommendations.
5. Persisted, traceable policy decisions.
6. Kafka offset safety and transient recovery for Phase 3.
7. Phase 3 metrics, health and compose wiring.
8. A Phase 3 end-to-end test.
9. A DQN toy-learning test.
10. Per-anomaly clustering noise records.
11. Operator-gate checks on learned recommendations.

## 27. Findings By Severity

| ID | Severity | Component | Problem | Evidence | Impact | Recommendation |
|---|---|---|---|---|---|---|
| ADIS-P3-001 | CRITICAL | Integration | Nothing consumes `adis.anomalies`: no anomaly → threat → recommendation runtime | `grep` for consumers; `apps/immune_engine` holds only the clustering CLI; `apps/response_engine` is a placeholder | Phase 3 does not operate on real telemetry; contract, E2E, offset safety and recovery are unverifiable | Build an immune-engine worker: strict `detector.anomaly_fused` v1 intake verified against `anomaly_results`, threat processing, rule and DQN recommendations, persistence, at-least-once offsets, retries and quarantine, metrics and health |
| ADIS-P3-002 | HIGH | Data model | Recommendations are never persisted | No decision table in the migrations | No traceability of which policy and version recommended what, and why | Add an append-only `policy_decisions` table: anomaly, threat, policy type and version, model version, decision, reasons, state and state version, recommendation-only CHECK, idempotency key |
| ADIS-P3-003 | HIGH | Threat model | Creation not idempotent; no anomaly → threat relation; no anomaly lineage on threats | `ThreatRepository.create` inserts a UUIDv7 threat on every call; no FK to `anomaly_results` | Redelivery or concurrency would duplicate threats; investigators cannot tell which anomaly opened a threat | Add `threat_anomalies` with a unique anomaly result id and a per-host serialized join-or-open rule |
| ADIS-P3-004 | HIGH | RL environment | The simulator horizon, the end of a recording and counterfactual replay ends are reported as `terminated`; the observation has no time index | `ResponseEnvironment.step`: `terminated = not more`. Toy: γ = 0.95 gives −2.19 against an optimum of −1.69; with truncation −1.81 | Q targets for aliased states disagree, so the DQN learns suboptimal policies; also breaks the Gymnasium contract | Report these ends as `truncated`, and reserve `terminated` for true terminal states (none exist in this environment) |
| ADIS-P3-005 | HIGH | Policy inputs | No production source for confidence, asset criticality, recent alerts, known threat, or the DQN's rates, pressure, success rate and previous response. The DQN artifact lacks its encoding parameters | §5, §8; `anomaly_results.confidence IS NULL` | Policies cannot run on real data without invented context | Define an explicit, documented source for every input and record it with each decision. Carry the observation encoding in the artifact, with a runtime encoder parity-tested against training |
| ADIS-P3-006 | MEDIUM | RL simulator | `known_threat` is 1 exactly when a known attack is active | Probe: 728 attack and 0 benign steps | A perfect label proxy inflates learned and evaluated performance | Add configurable false memory matches on benign activity, and misses; regenerate the evidence |
| ADIS-P3-007 | MEDIUM | DQN tests | No toy-environment learning test | The suite only has the ADIS-simulation sanity check | A broken learner could pass | Add a deterministic toy with a known optimum |
| ADIS-P3-008 | MEDIUM | Clustering | Noise anomalies are not persisted per run, only counted | `cluster_runs.noise_count`; `noise_ids` not stored | "Was this anomaly noise?" is unanswerable | Persist `cluster_noise(run_id, anomaly_result_id)` |
| ADIS-P3-009 | MEDIUM | Observability and runtime | No Phase 3 service, metrics, health, compose entry or Prometheus target | compose, prometheus.yml | Phase 3 cannot be operated or monitored | Part of P3-001 |
| ADIS-P3-010 | MEDIUM | Safety boundary | DQN recommendations are not checked against operator gates (honeypot opt-in, isolation criticality limit, confidence gates) | The reference DQN recommends `deploy_honeypot` about 1% of the time with deception disabled | A future executor could act on a learned recommendation the rules forbid | Record gate violations with each DQN decision; keep the rule decision authoritative and the DQN in shadow mode |
| ADIS-P3-011 | LOW | Threat lifecycle | Any status transition is allowed, with no journal | OD-29 | Status changes are unaudited | Keep as documented (OD-29) until the investigation workflow exists |
| ADIS-P3-012 | LOW | Documentation | The status document files 3.1 and 3.4–3.6 under "Phase 4 (early)" | `IMPLEMENTATION_STATUS.md` | Phase boundaries are ambiguous | Align the status document with the Phase 3 scope |
| ADIS-P3-013 | LOW | RL simulator | Signal magnitudes and severity weights are hardcoded constants | `ml/rl/scenarios.py::_observe` | Simulator assumptions cannot be varied without code changes | Move them into `SimulationConfig` |
| ADIS-P3-014 | LOW | Evidence | Reference DQN and evaluation numbers were produced under P3-004 and P3-006 | `DQN.md` §8, `POLICY_EVALUATION.md` §6 | Stale evidence | Regenerate after the fixes |

Totals: **CRITICAL 1, HIGH 4, MEDIUM 5, LOW 4.**

## 28. Acceptance Criteria

| Criterion | Status |
|---|---|
| 3.1 deterministic | PASS |
| 3.1 versioned/configurable | PASS |
| 3.1 explainable | PASS |
| 3.1 same action domain as RL | PASS |
| 3.1 recommendation-only | PASS |
| 3.2 persistent threat representation | PASS |
| 3.2 valid lifecycle | PASS (intentional any→any, OD-29) |
| 3.2 anomaly lineage | FAIL |
| 3.2 duplicate-safe | FAIL |
| 3.2 concurrent-safe | FAIL (creation) |
| 3.3 valid input representation | PASS |
| 3.3 scaling appropriate | PASS |
| 3.3 no future-data leakage | PASS |
| 3.3 noise handled explicitly | FAIL (per-anomaly) |
| 3.3 policy/version traceability | PASS |
| 3.3 no direct response execution | PASS |
| 3.4 state contract explicit | PASS |
| 3.4 action mapping stable | PASS |
| 3.4 reward function explicit | PASS |
| 3.4 reward gaming sanity tested | PASS |
| 3.4 no label leakage | FAIL (P3-006) |
| 3.4 reset/episode semantics correct | FAIL (P3-004) |
| 3.4 no external response side effects | PASS |
| 3.5 architecture dimensions correct | PASS |
| 3.5 target network works | PASS |
| 3.5 replay buffer bounded | PASS |
| 3.5 epsilon-greedy correct | PASS |
| 3.5 Q target correct | PASS |
| 3.5 terminal target correct | PASS (as coded; the upstream terminal signal is wrong, P3-004) |
| 3.5 checkpoint metadata complete | FAIL (encoding parameters missing) |
| 3.5 Model Registry integration | PASS |
| 3.5 recommendation-only | PASS |
| 3.5 toy learning test passes | FAIL |
| 3.6 same evaluation scenarios | PASS |
| 3.6 no train/test leakage | PASS |
| 3.6 action distribution inspected | PASS |
| 3.6 random/constant baselines checked | PASS |
| 3.6 no automatic DQN promotion | PASS |
| 3.6 claims limited to measured evidence | PASS |
| Integration: consumes only final Phase 2 results | FAIL (no consumer) |
| Integration: threat persistence works | FAIL (no runtime) |
| Integration: policy decisions persist | FAIL |
| Integration: Kafka replay safe | FAIL (no consumer) |
| Integration: transient failures recover | FAIL (no consumer) |
| Integration: traceability works | FAIL |
| Integration: Phase 2 regression passes | PASS |
| Integration: Phase 1 regression passes | PASS |
| Integration: E2E Phase 3 passes | FAIL |
| Safety: no production response execution | PASS |
| Safety: DQN cannot invoke arbitrary actions | PASS |
| Safety: no critical RL leakage | FAIL (P3-006, P3-004) |
| Safety: no critical unsafe model loading | PASS |

## 29. Phase Completion Decision

| Question | Answer |
|---|---|
| Is 3.1 complete? | **NO**: correct library, no runtime and no input sources |
| Is 3.2 complete? | **NO** |
| Is 3.3 complete? | **NO**: per-anomaly noise |
| Is 3.4 complete? | **NO** |
| Is 3.5 complete? | **NO** |
| Is 3.6 complete? | **YES** as a framework; its evidence must be regenerated |
| Is Phase 3 complete? | **NO** |
| Can ADIS move to Phase 4? | **NO** |

**Blockers:**

1. ADIS-P3-001: no Phase 3 runtime consuming final anomalies, and no end-to-end path.
2. ADIS-P3-003 and ADIS-P3-002: no idempotent anomaly → threat relation and no
   persisted recommendations.
3. ADIS-P3-004, ADIS-P3-006 and ADIS-P3-005: episode semantics, the label proxy, and
   policy inputs without production sources.
