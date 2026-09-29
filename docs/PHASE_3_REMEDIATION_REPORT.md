# ADIS Phase 3 Remediation Report

Date: 2026-09-27. Input: [PHASE_3_AUDIT.md](PHASE_3_AUDIT.md), which found **FAIL, not
ready for Phase 4** (1 critical, 4 high, 5 medium, 4 low). The owner asked for every
finding to be fixed so that ADIS can continue to Phase 4.

The audit is kept unchanged as evidence of the state before the fixes. This report
records what changed, and the evidence that it works.

## 1. Result

**Phase 3: PASS. Ready for Phase 4: YES, under the conditions in §9.**

- **The running stage.** Final Phase 2 anomalies now become threat context and
  persisted, traceable recommendations, through a running, observable worker
  (`python -m apps.immune_engine run`).
- **Correctness defects.** The three defects inside components are fixed: the episode
  semantics, the `known_threat` label proxy, and threat idempotency and lineage.
- **Evidence.** The stale evidence was regenerated.
- **Execution.** Nothing executes a response. The rule decision is authoritative. The
  DQN can only run in shadow and remains rejected by the default acceptance gates.
- **Verification.** Every suite passes on local infrastructure (§6). Hosted Supabase
  was **not** used for Phase 3.

## 2. Ground rules kept

- **Tests.** No test was weakened, skipped or deleted, and no assertion was loosened.
  Every change to an existing test is listed in §5.
- **Reward.** The reward is unchanged (`reward-v1:861f44da…`, same fingerprint).
- **DQN.** Nothing was tuned against the evaluation set. The reference DQN was retrained
  only because its environment was fixed, with the same default parameters and seed.
- **Execution.** No response is executed, published or connected to production. The
  DQN never gains authority.
- **Git.** Nothing was committed or pushed.

## 3. Findings and fixes

| ID | Severity | Fix | Evidence |
|---|---|---|---|
| ADIS-P3-001 | CRITICAL | Immune engine worker on `adis.anomalies` (`apps/immune_engine/{processor,pipeline,service}.py`, `run` subcommand) with a strict intake contract (`packages/immune/intake.py`): only `detector.anomaly_fused` v1 whose envelope id, payload id and `uuid5(feature_vector_id / fusion_version)` agree. Every accepted anomaly is verified against its stored `anomaly_results` row, or quarantined. | `test_only_final_fused_anomalies_enter_phase_3`: 3 component scores and 5 malformed records dead-lettered, the partition keeps flowing. `test_phase3_end_to_end_recommends_without_executing` (E2E). 68 unit tests on the intake and context. |
| ADIS-P3-002 | HIGH | Append-only `adis.policy_decisions` (migration `9c4e2b7a1d35`). Its unique key is anomaly, policy type and version. It stores the inputs with their sources, the state and state version, the reason codes, the gate violations and the trace. CHECKs enforce `recommendation_only`, rule = authoritative, a DQN model version, and the disruptive flag. | `test_decisions_are_append_only_and_recommendation_only`, `test_the_database_refuses_invalid_decisions`, `test_an_anomaly_with_decisions_cannot_be_deleted`, `test_a_high_anomaly_opens_a_threat_with_a_traceable_recommendation`. |
| ADIS-P3-003 | HIGH | `adis.threat_anomalies` (primary key: the anomaly result), a transaction-scoped per-host advisory lock, and a deterministic rule: keep the existing link; below `IMMUNE_THREAT_MIN_SCORE` no threat; else join the latest `open`/`investigating` threat overlapping ± `IMMUNE_THREAT_JOIN_WINDOW_SECONDS`; else open one. | `test_redelivery_never_duplicates` (1, 2, 10 deliveries), `test_concurrent_workers_on_one_anomaly_create_one_threat` (6 workers), `test_concurrent_anomalies_of_one_host_share_one_threat`, `test_lineage_runs_from_threat_to_security_event_and_back`, `test_only_open_or_investigating_threats_are_joined`. |
| ADIS-P3-004 | HIGH | `ResponseEnvironment.step` returns `terminated=False` always. Every episode end is `truncated` with `info["truncation"]` (`horizon`, `recording_end`, `counterfactual_mitigation`, `max_episode_steps`), so learners bootstrap (Gymnasium semantics). | RL truncation tests; the new toy test (P3-007) passes for two seeds, where the audit's toy probe had failed (γ = 0.95: −2.19 against an optimum of −1.69). The mutation "terminal again" is caught. |
| ADIS-P3-005 | HIGH | Every policy input has an explicit source, stored with each decision: evidence coverage, the threat's `known_threat`, configured criticality, and earlier authoritative alerts only. The DQN observation is built from feature-vector rates and the DQN's own shadow history (`packages/dqn/observation.py`). The artifact now records its `observation_encoding`; older manifests default to the environment's encoding. | Encoder parity with `ml.rl.encode_observation` on 500 random inputs; `test_the_artifact_carries_the_training_encoding`. Processor tests for known threats, repeated alerts, the preceding-window rule, criticality sources and degraded confidence. |
| ADIS-P3-006 | MEDIUM | The simulator draws false immune-memory matches on benign bursts (`known_threat_false_match_probability`, default 0.1). | Audit probe re-run (300 episodes, `monitor`): before, `known_threat` was set on 728 attack steps and 0 benign steps. After, it is set on 728 of 3,135 attack steps and 27 of 5,865 benign steps (all benign bursts). `test_known_threat_is_not_a_label_proxy`. |
| ADIS-P3-007 | MEDIUM | Deterministic toy task with a known optimum: quiet hosts and unmitigable severe attacks, γ = 0.95. | `test_the_dqn_learns_the_toy_task[3]` and `[5]`: detection rate 1.0 with `isolate` only; no alert, rate limit, block or honeypot; false-positive rate 0. |
| ADIS-P3-008 | MEDIUM | `adis.cluster_noise(run_id, anomaly_result_id)`, written with the run. `ClusterRepository.noise` and `noise_runs`. | `test_clusters.py`: the lone outlier is recorded as the run's noise, and clustered anomalies are never noise. |
| ADIS-P3-009 | MEDIUM | Service lifecycle, `/health`, `/ready` (database, consumer, producer, processor) and `/metrics` on 9108. `ImmuneMetrics`, structured logs, compose `immune-engine`, Prometheus job `adis-immune-engine`, and an "Immune engine" row in Grafana. `ImmuneSettings` (`IMMUNE_*`) in `.env.example` and DEVELOPMENT.md. | `test_health_readiness_and_metrics_are_served` (real Kafka and PostgreSQL: `/health`, `/ready` with versions and database state, `/metrics`, listener closed on stop). `test_monitoring_config.py` (dashboard metrics exported, scrape target on the default port). Worker tests assert the retry, rejection and quarantine metrics. |
| ADIS-P3-010 | MEDIUM | `gate_violations` (`packages/response/gates.py`) checks any decision: confidence minimums, isolation corroboration and criticality, honeypot opt-in and limits, and disruption beyond the rule decision. Each shadow DQN decision stores them. The DQN is loaded only if `IMMUNE_DQN_ENABLED=true` and only the registry's *active* version, and it is never authoritative (CHECK). | Every gate unit-tested; the rule policy never violates its own gates (20,000 random states × 2 policies). `test_a_shadow_dqn_decision_is_stored_beside_the_authoritative_rule`. Rule-only fallback when the DQN is missing or invalid (worker test). |
| ADIS-P3-011 | LOW | Kept as documented (OD-29). The runtime never changes a threat's status; it only opens threats and joins `open` or `investigating` ones. | `test_only_open_or_investigating_threats_are_joined`. |
| ADIS-P3-012 | LOW | IMPLEMENTATION_STATUS.md restructured: Phase 3 = 3.1–3.6 plus the runtime; Phase 4 = response execution. Stale phase labels fixed in ARCHITECTURE and MODEL_REGISTRY. | IMPLEMENTATION_STATUS.md. |
| ADIS-P3-013 | LOW | `SimulationConfig.severity_weights` and `attack_signals`, validated for full coverage and positive severity. | `test_attack_signals_follow_the_configuration`, invalid-configuration cases. |
| ADIS-P3-014 | LOW | Reference DQN, trainer comparison, reward-gaming table, RL sanity table and rule-vs-DQN evaluation regenerated. | §7; DQN.md §8, POLICY_EVALUATION.md §6, REINFORCEMENT_LEARNING.md §7. |

## 4. The Phase 3 runtime in one paragraph

For each record on `adis.anomalies`, the worker parses the intake (refused records are
dead-lettered at once). In one transaction it then:

1. verifies the stored result;
2. locks the host;
3. opens, joins or skips a threat;
4. records the authoritative rule decision;
5. records the optional shadow DQN decision with its gate violations.

Offsets are committed only after the transaction or the dead letter. Unique keys make
redelivery a no-op. Database and broker outages are retried with backoff inside
`IMMUNE_MAX_TRANSIENT_ATTEMPTS`, after which the worker stops uncommitted and a restart
recovers. Full description: [IMMUNE_ENGINE.md](IMMUNE_ENGINE.md).

## 5. Behavior and interface changes (explicit)

| Change | Who is affected | Notes |
|---|---|---|
| `ResponseEnvironment.step` never returns `terminated=True`; `info["truncation"]` names the reason | RL users, the DQN trainer | Old expectation was the defect. The RL tests asserting `terminated` at the horizon were rewritten to assert truncation with its reason. The trainer already bootstraps through truncation. |
| `SimulationConfig` gains `known_threat_false_match_probability`, `severity_weights`, `attack_signals` | Simulator users | The defaults reproduce the old signals and weights exactly. The false-match draw shifts the random draws only within episodes that contain a benign burst (episodes are seeded individually), which is why only the baseline row of the RL sanity table changed. |
| `DQNMetadata.observation_encoding` (defaulted) | DQN artifacts | Manifests without it load with the environment's encoding (tested). |
| `ClusterRepository.store_run` also writes `cluster_noise` | Clustering | Additive. |
| Migration `9c4e2b7a1d35` (`threat_anomalies`, `policy_decisions`, `cluster_noise`, `adis.guard_append_only()`) | Database | Round trip and drift checks pass. RLS on all three. `anon`/`authenticated` have no access (Supabase image). |
| `ImmuneSettings` (`IMMUNE_*`), new settings section | Configuration | All defaults safe; the DQN is off by default. |
| DQN safety test: "no module under `apps/` imports `packages.dqn`" became "only the reviewed shadow wiring (`apps/immune_engine/processor.py`, `service.py`) does" | Safety tests | A deliberate, reviewed change the audit asked for (P3-010). Any other importer still fails the test. A new test keeps every service from importing `ml`. |
| `ImmuneServiceSettings`, `ImmuneService`, `ImmuneProcessor` | New | No existing API changed. |

Tests changed besides additions:

- RL truncation expectations (above).
- The shadow-wiring safety test (above).
- New tables added to existing inventories: the migration table list, the Supabase-role
  table list, the integration `TRUNCATE` list and the monitoring configuration test.
- Clustering noise assertions strengthened.

## 6. Verification

All on the development machine, using the local Docker test infrastructure only:

- Kafka 3.9.1;
- PostgreSQL 17 (`postgres-test`);
- the Supabase Postgres image (`supabase-db-test`);
- Redis 7.4;
- the local Storage harness.

| Suite | Command | Result |
|---|---|---|
| Static | `ruff check .`, `ruff format --check .`, `mypy`, `pip check` | clean (ruff format: 501 files including Markdown code blocks; mypy: no issues in 461 source files) |
| Unit | `python -m pytest tests/unit` | **3,730 passed**, 2 skipped (POSIX permissions on Windows) |
| Integration, PostgreSQL 17 | `TEST_DATABASE_URL=… ADIS_REQUIRE_SERVICES=1 python -m pytest tests/integration --ignore=tests/integration/storage` | **223 passed**, 3 skipped (Supabase roles absent on plain PostgreSQL) |
| Integration, Supabase image | same, `TEST_DATABASE_IS_SUPABASE=1` | **226 passed** |
| Storage | `python scripts/storage_test.py tests/integration/storage` | **10 passed** |
| E2E | `TEST_E2E=1 python -m pytest tests/e2e` | **7 passed**, including the 3 new Phase 3 tests |

Total: **4,196 passed, 0 failed, 5 skipped** (the pre-fix baseline was 3,983 passed). The final run was made after every code and test change in this report.

Phase 1 and Phase 2 regressions are included in these suites and pass: the Phase 1
pipeline E2E, the Phase 2 resilience E2E, and every normalizer, feature, detector and
fusion test.

**Mutation check of the remediation.** 18 deliberate changes, all caught:

- the intake's component, version and identity checks;
- evidence coverage ignoring missing detectors;
- the beyond-rule flag and the honeypot opt-in;
- the host lock and link reuse;
- the threat threshold and the known-threat source;
- the stored-result mismatch check and joining resolved threats;
- DQN history read from the rule policy;
- quarantine skipped and a DQN load failure made fatal;
- a terminal horizon, the label proxy and an unrecorded training encoding.

## 7. Regenerated evidence (simulator only)

These numbers describe the simulator and the designed reward. They are not detection or
response accuracy on real incidents.

**Reference DQN** (default parameters, seed 42; 500 episodes in 47–52 s; weights from
episode 475). Two runs gave identical results. On the 100 held-out test episodes:

| Agent | Mean reward | Detection rate | FP rate | Unsafe actions |
|---|---|---|---|---|
| dqn | 1.53 | 0.87 | 0.011 | 10 |
| baseline | 1.10 | 0.96 | 0.033 | 2 |
| random | −63.29 | 0.72 | 0.714 | 844 |

Before the fixes: dqn 1.95 (detection 0.81, 4 unsafe), baseline 1.18.

**Reward gaming** (300 episodes, seed 7000). Every learned or rule policy beats every
constant policy:

| Policy | Mean return | Detection rate | FP rate | High-impact FPs |
|---|---|---|---|---|
| dqn | 1.48 | 0.928 | 0.0120 | 29 |
| baseline | 0.86 | 0.933 | 0.0389 | 5 |
| always_monitor | −12.27 | 0.000 | 0 | 0 |
| always_no_action | −16.59 | 0.000 | 0 | 0 |
| always_alert | −31.34 | 1.000 | 1 | 0 |
| always_rate_limit | −40.01 | 1.000 | 1 | 0 |
| always_deploy_honeypot | −46.21 | 1.000 | 1 | 0 |
| random | −62.35 | 0.682 | 0.7143 | 2,506 |
| always_block | −161.06 | 1.000 | 1 | 8,821 |
| always_isolate | −166.61 | 1.000 | 1 | 8,996 |

**Rule vs DQN** (200 scenarios, seed 2026, default gates, 3.1 s). **REJECTED** on
`unsafe_action_rate_increase` and `missed_attack_step_rate_increase`:

| Measure | Rule | DQN |
|---|---|---|
| Correct decision rate | 94.18% | 96.13% |
| False-positive actions | 185 | 66 |
| Unsafe actions | 5 | 24 |
| Missed threats | 0 of 86 | 0 of 86 |
| Missed attack steps | 8 (2.52%) | 12 (7.14%) |
| Average reward | 0.948 | 1.436 |

The paired reward difference is +0.488 (95% lower bound +0.257). The DQN is therefore
not a candidate. Nothing was tuned to change this.

**Immune processing latency.** PostgreSQL 17 container on the development machine: 200
stored anomalies over 20 hosts, one transaction each, including verification, lock,
threat and decision writes.

| Path | p50 | p95 | max |
|---|---|---|---|
| Rule decision (first delivery) | 23.5 ms | 28.6 ms | 36.2 ms |
| Rule + shadow DQN (first delivery) | 28.4 ms | 37.5 ms | 43.4 ms |
| Redelivery (no-op) | 9.8 ms | 14.1 ms | 15.9 ms |

This is a sanity figure, not a throughput claim.

## 8. Acceptance criteria after remediation

| Criterion | Before | After |
|---|---|---|
| 3.1 deterministic, versioned, explainable, same action domain, recommendation-only | PASS | PASS |
| 3.1 invoked at runtime with sourced inputs | FAIL | PASS |
| 3.2 persistent threat representation | PASS | PASS |
| 3.2 valid lifecycle | PASS (OD-29) | PASS (OD-29) |
| 3.2 anomaly lineage | FAIL | PASS |
| 3.2 duplicate-safe | FAIL | PASS (through the immune processor; `ThreatRepository.create` is a low-level primitive) |
| 3.2 concurrent-safe | FAIL | PASS |
| 3.3 input, scaling, no leakage, traceability, no execution | PASS | PASS |
| 3.3 noise handled explicitly | FAIL | PASS |
| 3.4 state, actions, reward explicit; reward gaming tested; no side effects | PASS | PASS |
| 3.4 no label leakage | FAIL | PASS: ground truth never in the observation (tested); `known_threat` is an imperfect, configurable signal |
| 3.4 reset/episode semantics | FAIL | PASS |
| 3.5 dimensions, target network, replay, ε, Q and terminal targets, registry, recommendation-only | PASS | PASS |
| 3.5 checkpoint metadata complete | FAIL | PASS |
| 3.5 toy learning test | FAIL | PASS |
| 3.6 all criteria | PASS | PASS (evidence regenerated) |
| Integration: consumes only final Phase 2 results | FAIL | PASS |
| Integration: threat persistence, decision persistence, traceability | FAIL | PASS |
| Integration: Kafka replay safe, transient failures recover | FAIL | PASS |
| Integration: Phase 1 and Phase 2 regressions | PASS | PASS |
| Integration: E2E Phase 3 | FAIL | PASS |
| Safety: no response execution; DQN cannot invoke actions; no unsafe model loading | PASS | PASS |
| Safety: no critical RL leakage | FAIL | PASS |

| Question | Answer |
|---|---|
| Are 3.1–3.6 complete? | **YES** |
| Is Phase 3 complete? | **YES** |
| Can ADIS move to Phase 4? | **YES**, under §9 |

## 9. Conditions for Phase 4 and residual limitations

Phase 4 (response execution) must:

1. act only on **authoritative rule decisions**, never on DQN shadow decisions, and
   never on any decision with gate violations;
2. keep `DRY_RUN=true` until the lab allowlist (OD-6) is designed and verified;
3. decide the recommendation hand-off first (OD-33; recommended: an outbox on
   `policy_decisions` publishing a versioned event).

Known limitations, documented and not blocking:

- **Confidence** is fusion evidence coverage, an availability measure, not a calibrated
  probability. Phase 2 stores no confidence.
- **Asset criticality** comes from configuration; there is no inventory.
- **`known_threat`** is set by analysts only. Automatic immune-memory recognition and
  the Redis lookup are deferred.
- **DQN response success rate** is the training prior of 0.5, because nothing executes.
- **The reference DQN** is rejected by the default gates. The reward's trade-off between
  missed steps and false alarms remains open (OD-32).
- **Data** is simulator data only. There is no labelled dataset, historical exporter or
  off-policy evaluation (OD-31).
- **Threat workflow.** Status transitions are unjournaled (OD-29). Cluster lineage
  across runs is missing (OD-30 remainder).
- **Not verified:** hosted Supabase for Phase 3, production throughput, CUDA
  determinism, and CI (no remote run yet).
