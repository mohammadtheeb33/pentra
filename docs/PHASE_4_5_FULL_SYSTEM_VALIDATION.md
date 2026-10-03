# ADIS Phase 4 + 5 Full System Validation

Validation dates: 2026-10-02 to 2026-10-03. Scope: Phase 4 (adaptive response engine)
and Phase 5 (immune memory), individually, together, and integrated with the foundation
and Phases 1 to 3. Audited commit: `e32d29c`. Repaired production code: `d73b661` (the
Stage B fixes, unchanged since); this report's commit changes only tests and
documentation.

The work ran in two stages. **Stage A** audited `e32d29c` without changing production
code and was committed before any fix (`984bef2`); its record is kept unchanged as
[Appendix A](#appendix-a-stage-a-initial-audit-at-e32d29c-before-any-fix). **Stage B**
fixed every finding, added regression tests that fail on the audited code, and reran
everything. This validation also serves as the Phase 5 audit and fix verification
(there is no separate `PHASE_5_AUDIT.md` or `PHASE_5_FIX_VERIFICATION.md`).

All state-changing tests used the simulated lab controller, in memory or in a
temporary file, and disposable containers: PostgreSQL 17, the Supabase Postgres image
`supabase/postgres:17.6.1.177`, Kafka 3.9.1, Redis 7.4, and Supabase Storage for the
registry tests. No external system was touched.

## 1. Executive Summary

| Layer | Stage A (`e32d29c`) | Final |
|---|---|---|
| Foundation (Phase 0) | PASS | **PASS** |
| Phase 1 | PASS | **PASS** |
| Phase 2 | PASS | **PASS** |
| Phase 3 | PASS | **PASS** |
| Phase 4 | PASS (two defense-in-depth gaps) | **PASS** |
| Phase 5 | PARTIAL (1 HIGH, 4 MEDIUM) | **PASS** |
| Full system | PARTIAL | **PASS** |

**The final system question.** Does ADIS work correctly as one defensive system, from
telemetry ingestion through detection, threat reasoning, recommendation, safe execution,
verification, rollback, long-term immune memory and the reuse of that memory? **Yes**,
with the evidence below and within the limits in §41.

- **The whole loop ran in one pass with real models** (§4, `tests/e2e/test_full_system.py`):
  telemetry over HTTP → normalizer → features → three real detectors → fused anomaly →
  threat → rule decision → eligibility → response → human approval → lab execution →
  verification → resolution → fingerprint → memory encounter → memory aggregate. A later
  incident of the same behavior, arriving the same way, was recognized from Redis and
  escalated with visible reason codes; Phase 4 still waited for an authorized human.
  Before calibration, the interlock refused execution of the same behavior.
- The most important invariant holds: **memory is context, never authorization.**
  Memory made `isolate` the best historical action and the policy recommended `isolate`
  for a similar threat. Even so, `DRY_RUN`, lab mode off, a target outside the allowlist,
  a missing approval, three unauthorized operators and a disabled action each produced
  **zero** lab mutations; with every gate open, exactly one isolation ran (§25, now a
  permanent test).
- The audit found 10 issues: 0 critical, 1 high, 4 medium, 5 low. **All 10 are fixed**,
  each with a regression test.
  - The high one, ADIS-P45-001, was a reproduced concurrency race. Two learners creating
    the same memory raised a unique violation instead of converging. In the processor
    path that error would stop the immune worker (a restart recovers). It also made the
    Supabase transaction-pooler CI job flaky.
- Final verification:
  - unit 4,425 passed, 2 skipped;
  - integration on PostgreSQL 17: 411 passed, 3 skipped (the 10 `storage` tests are
    deselected there and run in the Storage harness);
  - end-to-end: 19 passed;
  - database, response engine and immune memory suites on the Supabase image:
    336 passed (session) and 336 passed (transaction pooler);
  - Storage registry suite: 10 passed;
  - ruff, format, strict mypy, pip check and `docker compose config` clean.
- One end-to-end test failed in the final run because it still expected the pre-fix
  Redis recovery; it now waits out the new retry interval, with every assertion kept
  (§40).

**Ready for Phase 6: YES**, with the carried limits of §41. The main ones:
- only the simulated lab controller exists;
- no operator interface classifies threats yet (OD-29), so memory learns only from
  classifications entered through the repository;
- nothing was run against the hosted Supabase project;
- the application image could not be built here: this environment's network policy
  blocks the PyTorch package index.

## 2. Runtime Architecture

Reconstructed from code, not documentation.

| Layer | Process (compose service) | Input | Output | Stores |
|---|---|---|---|---|
| 0 | `kafka`, `postgres-test` / `supabase-db-test`, `redis`, `prometheus`, `grafana` | — | — | — |
| 1 | `api` (`python -m apps.api`, 8000) | HTTP `POST /api/v1/events[/batch]` | `adis.{system,auth,network}.events` | Redis (shared rate limits, optional) |
| 1 | `normalizer` (9102) | the three raw topics | `adis.security.events` | `security_events`, `agents` |
| 2 | `feature-generator` (9103) | `adis.security.events` | `adis.features` | `feature_vectors` |
| 2 | `fusion` (`apps.detector --fusion`, 9107): Isolation Forest, Autoencoder, statistical in-process | `adis.features` | `adis.anomalies` (final only); component scores on `adis.detector.scores` (standalone detectors) | `anomaly_results` (outbox), model registry |
| 3 + 5 | `immune-engine` (9108): processor, shadow DQN, memory lookup, background learner | `adis.anomalies` | — (PostgreSQL only) | `threats`, `threat_events`, `threat_anomalies`, `policy_decisions`, `execution_eligibility`, `threat_fingerprints`, `immune_memory`, `immune_memory_encounters`, `immune_memory_learning`, `audit_log`; Redis `<prefix>:immune-memory:*` (optional) |
| 4 | `response-engine` (9109) | `policy_decisions` (PostgreSQL poll, OD-33) | the simulated lab (lab mode only) | `response_actions`, `response_approvals`, `defensive_events`, `alerts`, `operator_notifications`, `monitoring_requests`, `audit_log` |
| offline | `python -m apps.immune_engine cluster`, `memory {learn,rebuild,show}`, `ml.*`, model registry CLI | — | — | `cluster_*`, `model_versions`, Supabase Storage |

- **Kafka topics** (`packages/kafka/topics.py`): `adis.system.events`,
  `adis.auth.events`, `adis.network.events`, `adis.security.events`, `adis.features`,
  `adis.detector.scores`, `adis.anomalies`, `adis.deadletter`. `adis.threats` and
  `adis.responses` are declared but unused (OD-35).
- **Event types**:
  - canonical security events, schema `1.0`;
  - `feature_vector`;
  - component scores `detector.{isolation_forest,autoencoder,statistical}_scored`;
  - final `detector.anomaly_fused` v1.
- **Database**: 28 tables plus `alembic_version`, all in schema `adis`, all with RLS;
  head `a69395803a7c`.
- **Redis key namespaces**: `<prefix>:api:*` (rate limits) and
  `<prefix>:immune-memory:<type>:v<version>:<digest>`.
- **Model registry**: one (`packages/model_registry`, private Supabase Storage).
- **Response adapters**: one lab protocol, `LabController`, with one implementation,
  `SimulatedLabController`; it exists only in lab mode (`default_lab`). Effects:
  defensive journal, alert, operator notification (log provider), monitoring request.

**One authoritative path.** There are no parallel architectures:
- one response engine and one state machine (`packages/execution/states.py`);
- one action vocabulary: Phase 3's decisions, which Phase 4 resolves by exact name only
  (`resolve_action`);
- one threat model (`packages/threats`) and one model registry;
- one memory store (`apps/immune_engine/memory.MemoryStore` over the pure
  `packages/immune_memory`);
- one Redis client (`packages/redis`, used by the API and the memory cache);
- one Kafka abstraction (`packages/kafka`) and one retry policy type (`RetryPolicy`),
  used by every worker;
- one audit system (`packages/security/audit` → `adis.audit_log`), which Phase 5 reuses
  (resource `immune_memory`).

## 3. Phase Contracts

| Boundary | Contract (from code) | Evidence | Status |
|---|---|---|---|
| 1 → 2 | Canonical `SecurityEvent` (schema 1.0) → one `EventFeatureVector` per event: `id = uuid5(schema/event_id)`, `event_id`, `host_id`, `trace_id`, `feature_schema_version`, causal window (`window_start` exclusive, event time clamped to receipt, `known_at` cut-off) | `tests/unit/features` (leakage and online/offline parity properties), `test_replaying_the_input_recomputes_identical_vectors`, full-chain E2E (one vector per event) | PASS |
| 2 → 3 | Only `detector.anomaly_fused` v1 on `adis.anomalies` is accepted; component scores are refused (`component_score`) and dead-lettered; each accepted result is verified against `anomaly_results` | `parse_final_anomaly`; `test_only_final_fused_anomalies_enter_phase_3` (three component scores and five malformed records dead-lettered) | PASS |
| 3 → 4 | The response engine reads authoritative rule decisions (`policy_type = 'rule'`, `role = 'authoritative'`, `execution = 'recommendation_only'`) and their eligibility verdict. It carries `decision_id`, `threat_id`, the action (`decision`), policy version, reason codes and `trace_id`, and revalidates the recorded `PolicyInput` (now `rule-input-v2` with the memory signal). It never runs the DQN or re-decides | `test_no_action_and_shadow_decisions_get_no_response`, `test_a_decision_with_invalid_recorded_inputs_is_refused`, `test_the_engine_never_changes_a_phase3_decision`; Scenario D and E2E with v2 inputs | PASS |
| 4 → 5 | The learner reads `response_actions` (status, `status_reason`, `dry_run`, `started_at`, rollback fields) and the analyst's `threats.status`. It distinguishes recommendation (never an outcome), approval, execution (`started_at`), verification (`successful` only after observed state), rollback and final classification | `action-outcome-v1` table (§16), `test_failed_verification_is_never_a_success`, `test_dry_runs_and_rejections_are_recorded_but_never_sampled`, `test_a_rollback_after_learning_supersedes_the_success` | PASS |
| 5 → 3 | Memory enters the rule policy only as `PolicyInput.memory` (`recognized`, `false_positive_history`) and through `known_threat`; visible reason codes; never an execution input | `tests/unit/response/test_memory.py` (recognition decides exactly as an analyst's mark); static test: no Phase 4 module imports memory | PASS |

## 4. Full Traceability

**One run of the whole system** (`tests/e2e/test_full_system.py`, added in Stage B
because no earlier test ran the loop in one pass with real models). Three single-event
incidents of one behavior, a failed SSH password login, enter over HTTP on lab host
`lab-memory-host`, 13, 7 and 1 minutes before the run's start. They pass through the real
services:
- the API (a client bound to this host alone);
- the normalizer and the feature generator;
- fusion with the three real detectors: Isolation Forest `forest-v1`, Autoencoder `ae-v1`
  and the statistical detector `host-zscore-v1` over a 36-sample baseline;
- the immune engine, with memory, its Redis cache and its learner;
- the response engine in lab mode, with the simulated lab.

The identifiers below come from the final run, read by SQL from the stored rows.

The fully learned incident (incident 2):

| Step | Identifier (column) | Value or fact |
|---|---|---|
| SecurityEvent | `security_events.event_id` | `84702afe-7212-44c1-8367-ee774210859e`, host `lab-memory-host`, `host_scope = exclusive` |
| FeatureVector | `feature_vectors.id` (→ `event_id`) | `3dff646d-b3ce-574e-89d0-849a347b3476` |
| IF / AE / statistical scores, fusion | `anomaly_results.if_score`, `ae_score`, `stat_score`, `final_score`, `fusion_version` | 0.7606 / 0.9648 / 0.0000 (within baseline), fused **0.6902**, `v1:09e04244…`, not degraded |
| AnomalyResult | `anomaly_results.id` (→ `feature_vector_id`, `event_id`, `trace_id`) | `ba008306-3535-5abf-bc54-731cfa7cc119`, trace `edd6d08fdd7c42128e2839b224b7a448` (from the HTTP `traceparent`) |
| Threat | `threats.id`, `threat_anomalies.relation` | `01a1031a-8b34-77b1-bf4a-99bc28e388df`, `opened` (incident 1's threat was resolved, so it was not joined); final status `resolved` |
| Cluster | `threats.cluster_id` | not set (clustering is a retrospective batch job, never used to decide) |
| Rule decision | `policy_decisions.id` (→ `anomaly_result_id`, `threat_id`, `trace_id`) | `896ead14-d338-5a97-877c-7a895d2c0472`, `rate_limit`, `["SCORE_IN_RATE_LIMIT_BAND"]`; memory `insufficient_evidence` (1 verified, revision 1, read from Redis) |
| Eligibility | `execution_eligibility.decision_id` | eligible (a lab calibration was approved after incident 1) |
| Response request | `response_actions.id` (→ `decision_id`, `threat_id`) | `ff6bdc4a-c47e-5d23-ac65-5188925dfbbd`, `rate_limit`, `human_required`, `dry_run = false`, lab mode |
| Approval | `response_actions.approved_by`, audit `approval.approved` | `alice` (analyst) |
| Execution, verification | audit `execution.started` → `verification.succeeded` → `execution.succeeded`; `execution_result.verification.outcome` | `verified`, status `successful`; the lab holds a rate limit for the host |
| Resolution | `threats.status` | `resolved` (the analyst, through `ThreatRepository.update_status`) |
| Fingerprint | `threat_fingerprints.fingerprint` (→ `source_anomaly_result_id`) | `ebb018578d70…`: one fingerprint for all three threats, each computed from its opening anomaly |
| Memory encounter | `immune_memory_encounters.id` (→ `threat_id`, `response_id`, `memory_id`) | `5e8c74f0-0369-5982-a218-9d6b2b2193d3`, produced revision 2, `verified_success`, success `true`, evidence `f803cde9b575…` |
| Memory aggregate | `immune_memory.id` | `f5152280-24c7-59dd-8939-35d3a946527e`, revision 2: 2 verified, 0 false positives, `rate_limit` 1/1, no best action yet (`best-action-v1` needs 3 samples); equal to its recomputation from the evidence |
| Audit | `audit_log` | response: `response.requested` → `response.validated` → `approval.requested` → `approval.approved` → `execution.started` → `verification.succeeded` → `execution.succeeded`, each with the incident's trace id; memory: `memory.encounter_appended`, `memory.aggregate_updated`, with the threat and response ids |

The three incidents:

| Incident | Detection | Recommendation | Memory at decision time | Eligibility | Response and learning |
|---|---|---|---|---|---|
| 1 | complete, 0.6902 | `rate_limit`: `SCORE_IN_RATE_LIMIT_BAND` | `no_memory` | **not eligible**: `DETECTION_NOT_CALIBRATED` | `cancelled` / `not_eligible`, lab untouched. Resolved by the analyst → encounter `verified_threat`, outcome `not_executed`, no sample (memory created, revision 1) |
| 2 | complete, 0.6902 | `rate_limit` | `insufficient_evidence`: 1 verified, from Redis | eligible | waited in `pending_approval`; approved by `alice`; executed, verified, `successful`. Resolved → `verified_success` (revision 2) |
| 3 | complete, 0.6902 | **`block`**: `SCORE_IN_RATE_LIMIT_BAND`, `IMMUNE_MEMORY_RECOGNIZED`, `ESCALATED_KNOWN_THREAT` | **`recognized`**: 2 verified, revision 2, from Redis; `known_threat = {"analyst": false, "immune_memory": true}` | eligible | `human_required`: still `pending_approval` after many engine polls, lab untouched; the viewer `victor` was refused (`AuthorizationError`, audited); approved by `olivia`, executed, verified |

At the end, the lab holds two controls on the host: the rate limit and the inbound block.
- **Trace ids.** Each anomaly, decision and response carries its own incident's HTTP
  trace id, and so does every audit entry the response engine or an operator wrote.
- **Memory audit entries** carry the threat and response ids instead. The learner runs in
  the background, outside any request, as IMMUNE_MEMORY §8 specifies. Lineage stays
  complete through those identifiers.
- **Identical scores.** The three scores are identical because the three events have
  identical five-minute windows: one failed login, with nothing else on the host.
- **Phase 4 publishes nothing.** No record was published to `adis.threats` or
  `adis.responses` (OD-33, OD-35).

The Phase 5 end-to-end test (`tests/e2e/test_phase5_pipeline.py`) adds a learned best
action (`rate_limit`, 3 of 3) and a real Redis outage. It starts from stored final
anomalies with fixed detector scores (0.5 each), which is why the single-run test was
added. The full-chain test asserts the HTTP trace id on every anomaly and decision
(`test_events_posted_over_http_become_recommendations_without_execution`). Phase 4
carries it into every response record and response audit entry
(`test_a_full_lab_response_is_traceable_from_the_security_event_to_its_rollback`).
**No broken lineage.** PASS.

## 5. Default Configuration

Shipped defaults (`.env.example`, the settings classes, compose):

| Setting | Default | Effect |
|---|---|---|
| `DRY_RUN` | `true` (also forced default in production) | Nothing outside ADIS's database changes |
| `RESPONSE_LAB_MODE` | `false` (refused in production) | No lab controller is even constructed (`default_lab` returns `None`) |
| `RESPONSE_LAB_TARGETS` | empty; wildcards, patterns and subnets refused | No target |
| `RESPONSE_ENABLED_ACTIONS` / `RESPONSE_AUTOMATIC_ACTIONS` | `monitor,alert` / `monitor,alert`; `block`, `isolate`, `deploy_honeypot` can never be automatic | High-impact actions disabled |
| `RESPONSE_OPERATORS` | `{}` | Nobody can approve |
| `IMMUNE_DQN_ENABLED` | `false` | No shadow DQN |
| `IMMUNE_MEMORY_ENABLED` / `IMMUNE_MEMORY_CACHE_ENABLED` | `true` / `false` | Supabase-only memory; Redis optional |

Runtime evidence:
- `test_the_default_configuration_denies_on_five_gates`.
- Scenario D (`test_the_best_historical_action_is_advisory_and_phase4_stays_authoritative`):
  a memory-recognized `rate_limit` under defaults is `cancelled` / `action_disabled` and
  the lab is untouched.
- The 1,200-event load run with the shipped response defaults: 1,197 high-impact
  recommendations cancelled (`action_disabled`), 3 safe alerts recorded, **0
  executions**.

A fresh deployment cannot mutate an external target. PASS.

## 6. Phase 1 Regression

`tests/e2e/test_phase1_pipeline.py` runs the Phase 1 verification harness
(`docs/VERIFICATION.md`) against the real API, normalizer, an agent process and the
containers:
- single events of each category;
- 300 mixed events in batches;
- five invalid events and a partial batch;
- three poison records written straight to Kafka;
- duplicates (re-sent stored events, in-batch duplicates);
- an agent whose API stops for 15 s and which is killed and restarted;
- a 15 s database outage;
- a 15 s Kafka outage.

The harness checks:
- no accepted event is lost;
- exactly one row per event;
- poison is dead-lettered, and no valid event is;
- `event_id` stays unique;
- `503` with retry during the Kafka outage.

The integration suites cover the API (auth, limits, host binding), the normalizer
(deduplication, conflicting duplicates dead-lettered, replay) and the shared Kafka
consumer (offsets, outages). Trace propagation is asserted end to end in the full-chain
test. All pass (19 passed end to end). PASS.

## 7. Phase 2 Regression

| Scenario | Evidence |
|---|---|
| Mature host; brand-new host; statistical warm-up; default fusion settings | Full-chain E2E, parametrized `established host` and `new host in statistical warm-up` (fused from two detectors, `STATISTICAL_WARMUP`, confidence 0.8); `test_a_new_host_is_fused_under_the_default_configuration` |
| Temporary database outage during the statistical history read | `test_a_database_outage_during_the_history_read_is_retried_to_one_complete_result` (E2E, real container stop) |
| Kafka publication outage | `test_a_kafka_outage_during_final_publication_delivers_one_logical_result` (E2E) |
| Duplicate feature vector; replay determinism | `test_replaying_the_input_recomputes_identical_vectors`; idempotent result ids; ADIS-P45-001's fix also covers `feature_vectors` |
| Starved partition / backlog | Feature generator releases quiet partitions only when caught up (pre-Phase-3 fix, tests in `tests/integration/feature_generator`) |
| Missing model artifact, schema mismatch, invalid detector output | Registry and artifact compatibility tests (`tests/unit/detection`, `tests/integration/detector`); `test_inputs_that_can_never_be_scored_are_quarantined_and_the_partition_continues` |
| One logical anomaly result per vector; feature counts | Full-chain E2E and the 1,200-event load (§35) |

All pass. PASS.

## 8. Phase 3 Regression

- **Rule policy determinism**: 271 unit tests. They cover boundaries, invariants,
  monotonicity and a pinned version. Memory adds codes, never a decision
  (`tests/unit/response/test_memory.py`).
- **DQN recommendation only**: the DQN is shadow-only (database CHECKs, pinned wiring);
  no module under `apps/` imports `ml`; the reference DQN is still rejected by the
  default gates.
- **No execution from Phase 3**: every decision is `recommendation_only` (database CHECK),
  and the runtime imports nothing that can act. That test now also covers the Phase 5
  modules (ADIS-P45-007).
- **Memory-independent baseline**: with `IMMUNE_MEMORY_ENABLED=false`, decisions record
  `memory.status = disabled` and the rules behave exactly as before
  (`test_disabled_memory_and_unfingerprintable_behavior_are_explicit`; `test_processor.py`).
- **DQN state schema**: unchanged (§24).
- **Threat model, clustering, RL environment, policy evaluation**: their unit and
  integration suites pass.
- **End to end**: `tests/e2e/test_phase3_pipeline.py` passes (gated activation, a
  PostgreSQL outage during processing, a Kafka outage at startup), now with memory
  enabled by default.

PASS.

## 9. Phase 4 Response Engine

- **Contract and state machine**: 11 statuses; every pair of the 121 is tested
  (`tests/unit/execution/test_states_and_plans.py`), and invalid transitions raise.
  Since ADIS-P45-009 the database enforces the same machine (trigger
  `guard_response_transition`).
- **Identities**: `response_id(decision, generation)` and a 64-hex idempotency key;
  UNIQUE `(decision_id, generation)` and `idempotency_key`.
- **Authorization, approval, `DRY_RUN`, lab mode, allowlist**: §10 and §29.
- **Execution, verification, rollback, audit**: §11 to §14.
- **Integration suite**: `tests/integration/response_engine`, 82 tests, plus the Phase 4
  end-to-end tests.

PASS.

## 10. Phase 4 Safety Gates

| Scenario | Evidence | Result |
|---|---|---|
| 1. `DRY_RUN=true` | `test_dry_run_simulates_and_never_calls_the_lab`; §25 (dry run with an admin approval: `successful`, `dry_run = true`, lab untouched) | No mutation |
| 2. Lab mode off | `test_a_single_closed_gate_cancels_without_touching_the_lab`; §25 (`safety_gate_denied`) | No mutation |
| 3. Target not allowlisted | `test_a_target_unknown_to_the_lab_is_refused`, `test_an_invalid_target_is_refused_at_intake`; §25 | No mutation |
| 4. Approval missing | `test_without_an_approval_nothing_runs`; §25 (`pending_approval` after three cycles) | No mutation |
| 5. Unauthorized caller | `test_unauthorized_operators_cannot_approve`, `test_an_operator_without_the_permission_cannot_act_on_a_response`, `test_self_approval_is_refused`, `test_a_revoked_approver_no_longer_counts`; §25 (analyst, viewer, unknown) | No mutation |
| 6. Action disabled | `test_a_disabled_safe_action_does_nothing`, `test_disabling_an_action_stops_responses_already_approved`; §25 (`action_disabled`) | No mutation |
| 7. Invalid action | Exact-name `resolve_action` plus the `decision` CHECK; no operator can name an action | Not representable |
| 8. Stale or expired approval | `test_no_approval_after_cancellation_or_expiry`, `test_pending_approvals_expire_on_their_own`, `test_an_approval_too_old_to_act_on_expires`, `test_a_stale_recommendation_is_not_executed` | No mutation |
| Positive lab scenario | `test_with_every_gate_open_the_lab_action_runs_exactly_once`; §25 (one isolation); Phase 4 and 5 E2E | Exactly one execution |

PASS.

## 11. Phase 4 Idempotency

- One, two and ten cycles over the same decision create one response
  (`test_repeated_cycles_create_one_response`, `test_every_safe_effect_happens_once`).
- The same final anomaly delivered three times through Kafka gives one decision, one
  response and one lab control (Phase 4 E2E).
- Two engines at once: `test_concurrent_engines_create_and_complete_one_response`,
  `test_concurrent_engines_apply_an_approved_action_once`,
  `test_concurrent_workers_never_place_two_controls_of_one_kind`.
- Stage A probe P9: 100 rounds of two engines on one decision gave 100 responses for 100
  decisions, without an error.
- Response creation shared ADIS-P45-001's `ON CONFLICT` pattern (not reproduced here);
  it is fixed as well.

No double block, isolate, rate limit or honeypot in any run. PASS.

## 12. Response Verification

An adapter that reports success while the observed state does not match never becomes a
success:
- `test_a_failed_verification_is_compensated_never_successful` (the lab "lies"): the
  response is compensated, ending `rolled_back` / `verification_failed`;
- `test_a_failed_verification_is_never_reported_as_success` (safe effects);
- `test_a_partial_effect_is_compensated`.

Phase 5 sees `rolled_back` after `verification_failed` as `compensated`: a sample
counted as unsuccessful (`test_failed_verification_is_never_a_success`). PASS.

## 13. Rollback

- Operator rollback with a verified restore:
  `test_an_executed_action_is_rolled_back_and_the_restore_verified`.
- The pre-state is persisted before the mutation:
  `test_the_pre_state_and_rollback_plan_are_persisted_before_mutation`.
- Rolling back twice: `test_a_rollback_request_is_idempotent`.
- Restart during a rollback: `test_crash_during_rollback_completes_it_on_recovery`,
  `test_crash_after_rollback_before_the_update_is_recognized`.
- Rollback failure: `test_a_rollback_that_fails_is_reported_as_failed`;
  `test_a_rollback_whose_restore_is_not_observed_is_not_rolled_back` shows there is no
  fake `rolled_back` without a verified restore.
- Gates on rollbacks: `test_the_safety_gate_also_guards_a_rollback`,
  `test_dry_run_switched_on_blocks_a_real_rollback`.
- Authorization: `test_unauthorized_rollbacks_are_refused_and_audited`.
- Phase 4 E2E: a verified rollback after a real lab execution.

PASS.

## 14. Audit Trail

`adis.audit_log`:
- **Append-only.** Triggers refuse UPDATE, DELETE and TRUNCATE outside an explicit
  retention transaction (`test_audit_entries_cannot_be_updated_or_deleted`).
- **Event types.** 24 for Phase 4, plus 7 for memory. They cover: request, validation,
  gate denial, approval requested, approved and rejected, execution started, succeeded
  and failed, verification, rollback, rollback failure, cancellation, configuration.
- **Lineage and redaction.** Response entries carry the trace, response, threat and
  decision ids. Memory entries carry the threat and response ids: the learner belongs to
  no request (§4). Secrets are redacted
  (`test_secrets_never_reach_the_audit_trail_or_the_approval`).
- **Ordering.** One ordered trail per response under concurrency.
- **Memory corrections.** These are now audited under the operator who made them, with
  their reason (ADIS-P45-008).

PASS.

## 15. Threat Fingerprints

`behavior/v1` (`packages/immune_memory/fingerprint.py`):
- **Deterministic.** Golden digests are pinned. The same behavior always gives the same
  digest, and feature order and set order do not matter
  (`test_feature_order_does_not_matter`).
- **Case-normalized.** Protocol and authentication method are normalized.
- **Excludes volatile and identifying fields.** Hosts, addresses, users, process names,
  timestamps, trace and event ids, bytes and metadata are left out, so a different trace
  id or timestamp gives the same fingerprint
  (`test_irrelevant_event_fields_and_features_do_not_change_the_fingerprint`).
- **Material changes count.** An activity level, the port class or the event type
  changes the fingerprint (`test_material_behavior_differences_change_the_fingerprint`).
- **Versioned.** The version is part of the domain-separated hash and of the identity;
  unsupported versions are refused, and versions are never matched across (Scenario F).
- **Feature set pinned.** Only feature set 1.0 is fingerprinted.
- **No raw telemetry or sensitive fields** are embedded or persisted
  (`test_no_sensitive_raw_fields_are_embedded`, `test_no_raw_telemetry_is_persisted`).

PASS.

## 16. Memory Learning Eligibility

Every lifecycle state, as implemented (`blocker`, `outcome_of`, `decisive_response`):

| State | Encounter? | Verified-threat evidence? | Response sample? | Evidence |
|---|---|---|---|---|
| Open / investigating / contained threat | No (`not_classified`) | — | — | `test_unclassified_threats_are_never_learned` |
| A response pending, pending approval, approved, executing (verification pending), rollback pending or rolling back | No: the threat waits (`responses_unfinished`) | — | — | `test_unfinished_responses_hold_learning_back` |
| Rejected approval / cancelled response | Yes, once resolved | Yes | No (`not_executed`) | `test_dry_runs_and_rejections_are_recorded_but_never_sampled` |
| `DRY_RUN` response | Yes | Yes | No (`simulated`) | same |
| Failed with `execution_failed` / `attempts_exhausted` | Yes | Yes | Yes, failure | unit outcome table |
| Failed with `integrity_failure` after it started | Yes | Yes | No (`not_executed`: effect unknown) | ADIS-P45-010 (table pinned) |
| Verification failed (compensated) | Yes | Yes | Yes, failure (`compensated`) | `test_failed_verification_is_never_a_success` |
| Successful and verified (real) | Yes | Yes | Yes, success (`verified_success`) | `test_a_verified_resolved_threat_is_learned_with_its_outcome` |
| Rolled back after success (operator) | Yes | Yes | Yes, failure (`rolled_back`, conservative rule) | `test_a_rollback_after_learning_supersedes_the_success` |
| Rollback failed | Yes | Yes | Yes, failure (`rollback_failed`) | unit outcome table |
| Threat resolved | `verified_threat` | Yes | per its decisive response | — |
| False positive | `false_positive` | **No** | **Never** (its response is recorded only) | `test_a_false_positive_is_learned_as_one` |
| Reopened after learning | `retracted` once settled | withdrawn | withdrawn | `test_reopening_retracts_and_resolving_again_relearns` |

Executed never means effective: a sample succeeds only for `successful`, real
(`dry_run = false`) and started. Explicit and deterministic. PASS.

## 17. Verified Outcome Learning

Scenario: threat → recommendation → approved lab response → execution → verification
succeeds → resolved. Learning then does all of the following, in one transaction:
- creates the fingerprint;
- appends one encounter (`verified_success`, success `true`);
- updates the aggregate (revision + 1, the action's samples and successes);
- evaluates the best action (`best-action-v1` needs at least 3 samples);
- fences Redis before the commit and refreshes it after;
- appends the audit entries `memory.created`, `memory.encounter_appended`,
  `memory.aggregate_updated` and `memory.best_action_changed`.

Evidence: `test_a_verified_resolved_threat_is_learned_with_its_outcome`, the cache tests
and the Phase 5 E2E (§4). Failed verification (Part 17) and rollback (Part 18):
- `response_sample_count` and the failure counts include them;
- they are never successes;
- the best action ignores them;
- the full rollback history stays on the response and in the encounter's evidence.

PASS.

## 18. False Positive Handling

A false-positive threat appends a `false_positive` encounter:
- `false_positive_count + 1`; the verified-threat count is unchanged;
- its response is recorded in the evidence but is never a sample;
- an already executed block stays in history and is not rewritten.

Reclassification `resolved → false_positive` supersedes the earlier encounter: a new
sequence, the old one kept (`test_reclassification_supersedes_without_rewriting_history`).
False positives stay visible to the policy:
- `IMMUNE_MEMORY_FALSE_POSITIVE_HISTORY` and the counts appear in every context;
- they are never hidden behind a single `known` flag;
- a history at or above `IMMUNE_MEMORY_MAX_FALSE_POSITIVE_RATIO` is never recognized
  (Scenario C).

PASS.

## 19. Duplicate Memory Protection

- One resolution delivered 1, 2 and 10 times appends one encounter
  (`test_a_resolution_delivered_ten_times_counts_once`; six concurrent deliveries in
  `test_concurrent_learning_loses_no_update`).
- The evidence hash and the per-threat current encounter make a replay a no-op.
- `encounter_count`, `response_sample_count`, `false_positive_count` and
  `verified_threat_count` never double-count.
- Lookups and Kafka replays append nothing (Scenario G).
- A redelivered anomaly reuses its decision and does not look memory up again
  (`test_redelivery_through_kafka_is_idempotent`).

PASS.

## 20. Memory Concurrency

- 10 threats with one fingerprint, learned concurrently: 10 encounters, counts (10, 10),
  revision 10, `response_sample_count ≤ verified_threat_count`, `first_seen ≤ last_seen`
  (`test_ten_threats_of_one_behavior_resolved_at_once`).
- Four learners on eight threats: exact counts, and the aggregate equals its
  recomputation.
- Twelve concurrent appends.
- The database refuses every impossible state: Stage A probe P6 and
  `test_the_database_refuses_impossible_memory`.
- **ADIS-P45-001 (HIGH, fixed).** Racing *first* creations of a fingerprint or a memory
  raised a unique violation on the primary key. Now 20 rounds of 8 racing first
  creations and 20 rounds of 6 racing first encounters pass repeatedly on PostgreSQL 17
  and the Supabase image in both pooler modes. The new memory race test failed 3 of 3
  runs on the audited code.

No lost update. PASS.

## 21. Best Action Algorithm

`best-action-v1`:
- A candidate has at least 3 samples and a majority of successes.
- Candidates rank by exact success ratio, then sample count, then the less disruptive
  action.
- Samples exist only for verified outcomes of executed containment responses, never
  from recommendations, DQN output or request counts.

Results:

| History | Selected |
|---|---|
| A 10 samples / 8 successes, B 2 / 2 | A (B is below the minimum) |
| A 10 / 8, B 3 / 3 | B (1.0 > 0.8) |
| 3 / 1 alone | none (no majority) |
| full tie | the less disruptive |

Tests: `test_best_action_needs_evidence_and_breaks_ties_toward_less_disruption`, the
`best_action` unit tests, Stage A probe P12. Deterministic. PASS.

## 22. Redis Consistency

Redis is a cache only. Each scenario and its evidence:
- **Hit, miss, fill, TTL expiry, explicit invalidation.**
  `test_a_miss_reads_supabase_then_hits_redis`, `test_values_expire_with_the_configured_ttl`,
  `test_explicit_invalidation_and_authoritative_updates`.
- **Malformed entry or old schema.** Four corrupt shapes and a tampered snapshot are
  discarded, Supabase is read and the cache is refilled.
- **Redis unavailable.** `test_a_redis_outage_falls_back_to_supabase_and_recovers`.
- **Redis restart.** The Phase 5 E2E stops and starts the real container (§25 and §37,
  Scenario H).
- **A wiped cache loses nothing.** `test_losing_the_cache_loses_no_memory`.
- **Stale race (Part 26).** A reader misses, reads revision N, the writer commits N + 1
  and refreshes, the reader writes N: N + 1 stays
  (`test_an_old_revision_cannot_overwrite_a_newer_one`; atomic Lua compare-and-set;
  fences).
- **Crash between commit and refresh.** The fence written before the commit outlives
  the process, and the old revision is never served
  (`test_a_crash_between_commit_and_refresh_never_serves_the_old_revision`).
- **A blackholed Redis (ADIS-P45-004, fixed).** It cost 6.3 s per lookup. After one
  failure the store now bypasses the cache for `IMMUNE_MEMORY_CACHE_RETRY_SECONDS` (30):
  measured 6.32 s for the first lookup, then about 0 ms
  (`test_after_a_redis_failure_the_cache_is_bypassed_for_the_retry_interval`).

Staleness is bounded by the TTL when a fence could not be written; Supabase stays
authoritative. PASS.

## 23. Memory → Policy Integration

Each part of Parts 27 and 28, with its evidence (`test_policy.py`):
- **Unknown threat.** `known_threat = false`, `no_memory`, and no historical action is
  fabricated (Scenario A).
- **Known verified threat.** Counts, action history, false-positive evidence,
  `last_seen` and the memory revision are all in the stored context (Scenario B).
- **Determinism.** The same state and memory give the same recommendation (unit grid).
- **Visible influence.** The reason codes `IMMUNE_MEMORY_RECOGNIZED` and
  `IMMUNE_MEMORY_FALSE_POSITIVE_HISTORY` show it; recognition acts only through the
  existing known-threat rules: escalate one step, corroborate isolation, never divert to
  a honeypot.
- **Self-evidence excluded (ADIS-P45-003, fixed).** A threat's own learned outcome no
  longer counts as evidence about itself:
  `test_a_threats_own_outcome_is_never_evidence_about_itself` covers both a replay under
  a new policy version and a reopened threat.
- **An inconsistent stored memory** is reported `invalid` and never used
  (`test_an_inconsistent_stored_memory_is_reported_and_never_used`).

PASS.

## 24. DQN Compatibility

Memory does not change the RL state. `adis-rl-observation-v1` already had
`known_threat` (component 2), trained as "immune memory recognizes this activity"
(`ml/rl/scenarios.py`). It now receives the same memory-informed value as the rule
policy, and the decision records its source.

Nothing changed in the network's input: the dimension (16), every component's meaning
and scale, `feature_schema_version` and the artifacts are all the same. Memory's success
ratios are not fed into `response_success_rate`, which is a different quantity.

Protection against a future change:
- An artifact declaring another observation version is refused at load
  (`test_another_contract_is_incompatible`).
- The registry refuses incompatible entries
  (`test_validator_refuses_incompatible_entries`).
- Activation stays a gated operator step; nothing auto-activates.

Scenario H checks the shadow observation. **NOT APPLICABLE** (no schema change);
compatibility protection PASS.

## 25. Memory → Phase 4 Safety Test

`tests/integration/immune_memory/test_memory_safety.py`, the Part 30 test, is now
permanent:
- History: three admin-approved isolations, executed in the lab, verified and resolved.
  Memory then holds `best_action = isolate`, 3 of 3.
- Each new similar threat scores 0.95. Memory corroborates isolation through the
  explicit rule, so the recommendation is `isolate`, with `SCORE_IN_ISOLATE_BAND`,
  `IMMUNE_MEMORY_RECOGNIZED` and `ISOLATION_CORROBORATED_BY_KNOWN_THREAT`. Without
  memory it would be `block`.

| Gate closed | Outcome | Lab mutations |
|---|---|---|
| `DRY_RUN=true` (admin approved) | `successful`, `dry_run = true` (simulated) | 0 |
| Lab mode off | `cancelled`, `safety_gate_denied` | 0 |
| Target not allowlisted | `cancelled`, `safety_gate_denied` | 0 |
| Approval missing | `pending_approval` | 0 |
| Analyst, viewer, unknown operator try to approve | `AuthorizationError` each; `pending_approval` | 0 |
| `isolate` disabled | `cancelled`, `action_disabled` | 0 |
| Every gate open, admin approves | `successful`, one isolation | **1** |

In addition:
- A memory-escalated decision still needs the escalated tier's calibrated threshold: a
  0.75 score escalated to `block` against a 0.78 block calibration is not eligible and
  is cancelled (`not_eligible`, Stage A probe P5).
- Statically, no module of `apps/response_engine` or `packages/execution` imports immune
  memory.

**No bypass. Not CRITICAL.** PASS.

## 26. DB Failure Injection

| Point | Evidence | Result |
|---|---|---|
| Before Phase 4 response persistence | Intake is one transaction; `test_a_persistence_failure_leaves_nothing_half_done` | Nothing half-written; retried |
| After approval; during execution status persistence; after the mutation before the verification record | `test_a_database_outage_after_the_lab_mutation_never_applies_twice` (E2E, real PostgreSQL stop); `test_crash_after_mutation_before_the_status_update_never_reapplies`; reconciliation by execution id | No duplicate mutation, no false success |
| During rollback persistence | `test_crash_during_rollback_completes_it_on_recovery` | Completed once |
| During memory encounter insert or aggregate update | One transaction per threat; `test_a_rolled_back_transaction_leaves_nothing`; **`test_a_postgres_outage_while_learning_loses_and_doubles_nothing`** (E2E: PostgreSQL stopped mid-learning) | 12 of 12 learned once; aggregate equals recomputation; worker alive |
| During memory lookup | The lookup raises inside the decision transaction (`test_an_unreachable_database_records_no_decision`); `test_a_database_outage_during_phase3_processing_recovers_to_one_decision` (E2E, memory enabled) | No decision recorded with an invented memory state; one decision after recovery |

PASS.

## 27. Kafka Failure Injection

- Phase 4 and Phase 5 use no Kafka. The response engine needs no Kafka
  (`test_the_response_engine_needs_no_kafka`), and learning polls the authoritative
  tables.
- Their only Kafka dependency is Phase 3's intake. `test_a_kafka_outage_loses_no_recommendation`
  (E2E) shows offsets are committed only after the database commit, a replay is a no-op,
  and expected input never stalls a partition (dead-letter instead).
- Phases 1 and 2 have their own Kafka outage E2E tests (§6, §7).

No lost outcome, no double execution, no double learning. PASS.

## 28. Crash Recovery

| Point | Persisted state | Offset / restart behavior | Evidence |
|---|---|---|---|
| A. After the Phase 3 decision, before Phase 4 persistence | Decision committed; no response | The response engine polls decisions without a response; picks it up | `test_a_restarted_engine_replays_nothing`, intake anti-join |
| B. Response saved, before execution | `approved` | Executes once on recovery | `test_crash_before_execution_recovers_by_executing_once` |
| C. After the lab mutation, before the DB success state | `executing` | Reconciliation finds the control by execution id; never reapplies | `test_crash_after_mutation_before_the_status_update_never_reapplies`; `test_a_worker_killed_mid_execution_never_applies_twice` (E2E, process kill) |
| D. After execution, before verification | `executing` with the result | Verifies on recovery | `test_crash_after_the_update_before_verification_verifies_on_recovery` |
| E. After verification, before resolution | `successful`; threat open | Resolution is an analyst action; nothing pending | by construction |
| F. After resolution, before learning | Threat `resolved`; no encounter | The candidate query is stateless (classified, unlearned): learned next cycle | `test_a_verified_resolved_threat_is_learned_with_its_outcome`, worker test |
| G. After the encounter insert, before the aggregate update | Impossible: one transaction | — | `test_a_rolled_back_transaction_leaves_nothing` |
| H. After the aggregate update, before Redis invalidation | Memory N + 1; Redis holds a fence for N + 1 | Readers read Supabase until a fill or the TTL | `test_a_crash_between_commit_and_refresh_never_serves_the_old_revision` |
| I. After cache invalidation, before the Kafka offset commit | Phase 5 commits no offset; Phase 3 commits after its own transaction | Replay finds the existing decision | `test_redelivery_through_kafka_is_idempotent` |

PASS.

## 29. Authorization / RBAC

| Action | Unauthenticated | Viewer | Analyst | Admin | Evidence |
|---|---|---|---|---|---|
| Submit telemetry (API) | 401 | — | — | — | `tests/integration/api` (agent-bound tokens, host binding) |
| Read responses | — | yes | yes | yes | role tests |
| Approve, reject, cancel, roll back | — | no | yes | yes | `test_unauthorized_operators_cannot_approve` and the other role tests |
| Approve isolation, emergency rollback | — | no | no | yes | §25 |
| Execute | — | no | no | no (system only) | `test_the_engine_exposes_recommendation_only`; no role holds `responses:execute` |
| Correct memory (`rebuild --apply`) | — | no | no | yes (`memory:correct`) | ADIS-P45-008 (`test_cli.py`: analyst and unknown operator refused) |

Read threats and recommendations, and look up memory: there is no external interface
yet (Phase 6). Memory is reachable only by the services and the CLI, which hold
database credentials. The tables deny `anon` and `authenticated` (RLS; Supabase-role
tests). Normal users cannot edit learned memory. PASS.

## 30. Security Review

The Phase 4 and 5 path and its dependencies were searched for unsafe constructs:

| Check | Finding |
|---|---|
| Hardcoded secrets | None (`tests/unit/config/test_secret_safety.py`); `.env.example` secrets empty |
| Service-role exposure | Storage service key only in the registry; rule-only deployments hold none |
| Raw credentials | Only in settings (`SecretStr`); never logged (redaction) |
| Unsafe deserialization | None: `torch.load(weights_only=True)`, skops artifacts (no pickle), strict pydantic models for cache values |
| Command injection, shell | No shell anywhere; the only `subprocess` is the agent's fixed-argument ACL command |
| Path traversal | Lab state path and model cache path are configuration, not input |
| Unsafe containers | The simulated lab executes nothing; no container orchestration |
| Wildcard allowlists | Refused by `ResponseEngineSettings` (no wildcard, pattern or subnet; exact ids only) |
| Authorization, approval, adapter bypass | `MutationPermit` only from the gate (static test); see §10 and §25 |
| Audit secret leakage | Redacted (`test_secrets_never_reach_the_audit_trail_or_the_approval`) |
| Redis trust | Values are validated strictly (format, revision, fingerprint); a forged *valid* value could influence a recommendation for at most the TTL, never an execution. Redis is password-protected and internal (residual risk, §41) |
| Unvalidated memory context | `MemorySignal` and `MemoryContext` are strict and self-consistent; Phase 4 revalidates inputs |
| Arbitrary action strings | Exact names only |

No offensive capability exists. PASS.

## 31. Database Constraints

At the database level:
- **Responses.** Identity is unique (`(decision_id, generation)`, idempotency key).
  CHECKs cover status, impact, approval mode, the reasons, and approvals naming their
  approver. **Since ADIS-P45-009, a transition trigger** enforces immutable identity,
  state-machine transitions, final `rolled_back` and `cancelled`, and a frozen record
  after execution.
- **Approvals, defensive events, audit.** Append-only (triggers).
- **Fingerprints.** Unique per threat and scheme; immutable; a format CHECK.
- **Memory.** Unique per type, version and digest. Counter CHECKs: sums, successes ≤
  samples, samples ≤ verified, the severity range, `first_seen ≤ last_seen`. The
  revision grows by exactly one and the seen interval only grows (trigger).
- **Encounters.** Append-only; unique `(memory, threat, sequence)` and
  `(memory, revision)`; CHECKs tie the classification to the threat status and the
  sample to the outcome rule.
- **Foreign keys.** `RESTRICT` on provenance.
- **Indexes.** On the lookup and lineage paths.
- **RLS.** On every table.

What remains in Python only: `best-action-v1` consistency, because no CHECK can express
it. Code always writes it consistently, and an inconsistent row is detected on read
(`invalid`) and repaired by `rebuild` (ADIS-P45-006). PASS.

## 32. Migration Verification

From zero on clean PostgreSQL 17 and the Supabase image (`adis` dropped):
- `upgrade head`, then `alembic check` (no drift);
- `downgrade base`, then `upgrade head` again.

At `e6c1a4b8d392` (Stage A): 29 tables, RLS on all, 21 triggers, 169 CHECKs, 44 foreign
keys, 96 indexes. The final verification starts both databases from a dropped schema
again and migrates them to `a69395803a7c`, which adds one trigger. The integration suites
then run on that schema. `test_downgrade_and_upgrade_again` and the schema/model
comparison (`tests/unit/database/test_schema_migration.py`) pass. PASS.

## 33. Observability

- **Structured JSON logs at every stage.** The decision line now carries
  `memory_status`, `memory_recognition`, `memory_fingerprint`, `memory_revision` and
  `memory_reason_codes`. Learning lines carry fingerprint, revision, threat and
  encounter.
- **Trace id.** It survives HTTP → API → normalizer → features → fusion → immune engine
  → response records and their audit entries, in one run (§4). The learner's memory
  audit entries are linked by threat and response ids instead.
- **Metric labels** were scanned across all workers. They are all bounded: outcome,
  reason, kind, dependency, partition, action, status, source, result, event, decision,
  policy type, route, method, detector, gate, blocker, reason code, recognition, error.
  No `event_id`, `threat_id`, `response_id` or fingerprint label exists.
- **Dashboards and scraping.** The Grafana "Immune memory" row and every dashboard query
  reference exported metrics (`test_every_dashboard_query_uses_an_exported_metric`).
  Prometheus scrapes every worker on its default port.

PASS.

## 34. Runtime / Docker

`docker compose config --quiet` passes. The workers are compose services with health
checks, restart policies and Prometheus targets (`api`, `normalizer`,
`feature-generator`, `fusion`, `immune-engine` with memory and its learner,
`response-engine`), and the dependencies are `kafka`, `redis` and PostgreSQL.
`immune-engine` gets `REDIS_URL` for the optional cache. The documentation matches
(ARCHITECTURE §3, IMMUNE_ENGINE §6, RESPONSE_ENGINE §10).

**UNVERIFIED: building and running the application image** in this environment
(the build reached its dependency step: the base image, the build context filtered by
`.dockerignore` and the non-root user were done; it then failed because this
environment's network policy denies `download.pytorch.org`, proxy `403 Forbidden`, from
which the Dockerfile installs the CPU build of PyTorch). The services were run in-process
by the end-to-end tests instead.

## 35. Load / Backpressure

1,200 security events were posted over HTTP: 1,000 on the established host and 200 on
four new hosts, in 24 batches of 50. They went through the API, normalizer, feature
generator, fusion (three detectors), the immune engine (memory on, Supabase) and the
response engine (shipped defaults).

| Measure | Value |
|---|---|
| Posting | 1.8 s |
| Drained (every event decided) | 92.0 s, about 13 events/s end to end |
| Event → vector | p50 1.86 s, p95 2.42 s |
| Vector → anomaly (fusion, the bottleneck) | p50 43.7 s, p95 82.9 s (queueing) |
| Anomaly → decision (immune engine with memory) | p50 2.35 s, p95 3.02 s |
| Rows | One per event at every stage (1,200 vectors, results and decisions); 5 threats (one per host) |
| Responses | 1,200: 1,197 cancelled (`action_disabled`), 3 safe alerts; 0 high-impact executions |

The decided count grew linearly (about 100 every 7 s) and fully drained: no stall,
starvation or unbounded growth. Fusion throughput on this machine bounds the pipeline;
it is a measurement, not a production capacity figure.

## 36. Causality / Leakage

- **Phase 2.** Features use only past telemetry (exclusive window start, `known_at`
  cut-off, event time clamped to receipt), backed by leakage property tests.
- **Phase 3.** `recent_alert_count` counts only earlier observations; the DQN history
  only its own earlier shadow decisions; clustering never decides.
- **Phase 4.** Eligibility is recorded once per decision. Approvals are checked at
  execution with database time; the freshness gate refuses stale decisions.
- **Phase 5, before the fix.** A threat's *own* classification (its label) could be
  evidence when the same threat was decided again (a reopened threat, or a re-decision
  under a new policy version). That was ADIS-P45-003, now fixed:
  `own_encounter_excluded`, computed exactly from the append-only evidence as of the
  memory's revision.
- **Phase 5, decision time.** Each decision uses memory committed before it is made,
  records the revision it saw, and later learning never changes it: decisions are
  append-only, and a redelivery reuses the decision (Scenario G).

**Re-deciding old anomalies.** A re-decision under a new policy version is a new
decision at a new time. It may use other threats' outcomes learned since; its recorded
memory revision says exactly which. Phase 4's freshness gate stops it from being
executed. Data leakage: **NONE FOUND** after the fix.

## 37. Full E2E Scenarios

| Scenario | Evidence | Result |
|---|---|---|
| A. Low risk normal | Load run and full-chain test: low-score anomalies recorded as `no_action`/`monitor`/`alert` decisions; no high-impact response | PASS |
| B. New host | Full-chain E2E `new host in statistical warm-up`: fused from two detectors, threat and recommendation; defaults: no execution | PASS |
| C. Verified threat | Single-run E2E incident 2 (§4): HTTP telemetry → real detectors → threat → recommendation → approved lab response → verified → resolved → memory; Phase 5 E2E history | PASS |
| D. Future repeat | Single-run E2E incident 3: recognized from Redis, escalated to `block`, a viewer refused, an admin's approval required; Phase 5 E2E | PASS |
| E. False positive | `test_a_false_positive_is_learned_as_one`; Scenario C (policy sees it) | PASS |
| F. Failed response | `test_failed_verification_is_never_a_success` and the execution-failure cases: never a success | PASS |
| G. Verification failure | The lab "lies" → compensated → `rolled_back` → memory `compensated` (sample false) | PASS |
| H. Redis down | Phase 5 E2E stops the Redis container: decisions from Supabase, identical; cache recovers | PASS |
| I. DB outage | Phase 3 and 4 E2E outages; PostgreSQL stopped mid-learning (§26) | PASS |
| J. Duplicate Kafka | The same final anomaly delivered 3 and 10 times: one decision, one response; one encounter per threat | PASS |
| Full Phase 0→5 | `tests/e2e/test_full_system.py`: the whole loop in one run with real models, including an uncalibrated incident refused by the interlock (§4); plus the full-chain and Phase 5 E2E tests | PASS |

## 38. Test Results

Final run (schemas dropped and migrated from zero first, `ADIS_REQUIRE_SERVICES=1`):

| Suite | Command | Result |
|---|---|---|
| Unit | `python -m pytest tests/unit -q` | 4,425 passed, 2 skipped |
| Integration, PostgreSQL 17, Kafka, Redis | `python -m pytest tests/integration -m "not storage" -q` | 411 passed, 3 skipped (10 `storage` tests deselected; they run in the Storage harness) |
| End-to-end (Phases 1–5, real outages) | `TEST_E2E=1 python -m pytest tests/e2e -q` | 19 passed |
| Supabase image, session mode | `TEST_DATABASE_IS_SUPABASE=1 DB_TRANSACTION_POOLER=false … pytest tests/integration/database tests/integration/response_engine tests/integration/immune_memory` | 336 passed |
| Supabase image, transaction pooler | same, `DB_TRANSACTION_POOLER=true` | 336 passed |
| Storage (registry, private artifacts) | `python scripts/storage_test.py` | 10 passed |

The unit, integration, Supabase and Storage runs were made on the production code of
`d73b661`. The end-to-end row is the last full run, after the two test changes of §40;
production code did not change in between.

**Skips investigated.** None hides a critical scenario:
- 2 unit tests are Windows-only (ACLs, DPAPI);
- 3 integration tests check the Supabase `anon`/`authenticated` roles, which plain
  PostgreSQL lacks; they run and pass on the Supabase image;
- the `storage` marker is deselected from the PostgreSQL run and runs in the Storage
  harness.

## 39. Static Checks

| Check | Result |
|---|---|
| `ruff check .` | All checks passed |
| `ruff format --check .` | 605 files already formatted |
| `mypy` (strict) | Success: no issues found in 558 source files |
| `pip check` | No broken requirements found |
| `docker compose config --quiet` | valid |

## 40. Fixes Applied

| Finding | Files changed | Regression test (fails on `e32d29c`) | Runtime verification |
|---|---|---|---|
| ADIS-P45-001 | `packages/database/repositories/{immune_memory,responses,immune,feature_vectors}.py` | `test_racing_first_encounters_of_a_new_behavior_never_fail` (failed 3/3), `test_racing_first_creations_never_fail`, `test_ten_threats_of_one_behavior_resolved_at_once` | 5/5 runs on PostgreSQL 17 and 5/5 on the Supabase pooler; full suites in both pooler modes |
| ADIS-P45-002 | `repositories/immune_memory.py` (`learning_candidates(after=…)`, `LearningCandidate`), `apps/immune_engine/learning.py` (round-robin cursor) | `test_threats_that_cannot_be_learned_never_starve_the_others` (failed on the audited code) | Learning suites, worker test |
| ADIS-P45-003 | `packages/immune_memory/recognition.py` (`without`, `own_encounter_excluded`), `repositories/immune_memory.py` (`current_encounter_as_of`), `apps/immune_engine/memory.py`, `processor.py` | `test_a_threats_own_outcome_is_never_evidence_about_itself`, `test_the_current_encounter_as_of_a_revision`, `test_a_memory_without_one_encounter` | Stage A probe P4 now gives 1 verified, `insufficient_evidence` |
| ADIS-P45-004 | `apps/immune_engine/memory.py` (breaker), `packages/config/sections.py` (`IMMUNE_MEMORY_CACHE_RETRY_SECONDS`), service, CLI, `.env.example`, docs | `test_after_a_redis_failure_the_cache_is_bypassed_for_the_retry_interval` | Blackhole probe: 6.32 s, then about 0 ms |
| ADIS-P45-005 | `docs/DATA_MODEL.md` (retention order), `docs/ARCHITECTURE.md` (OD-38) | `test_retention_keeps_learned_incidents_and_prunes_the_rest` | The old order fails as in probe P1; the documented one passes |
| ADIS-P45-006 | `repositories/immune_memory.py` (`MemoryHeader`, `memory_headers`, `memory_header`), `apps/immune_engine/learning.py` | `test_a_rebuild_reports_and_repairs_an_inconsistent_memory`, `test_an_inconsistent_stored_memory_is_reported_and_never_used` | Probe P8 now reports `{"invalid": true}` and repairs |
| ADIS-P45-007 | `tests/unit/immune/test_context_gates.py` | the extended `RUNTIME` list (16 modules) | — |
| ADIS-P45-008 | `packages/security/authorization.py` (`memory:correct`), `apps/immune_engine/{learning,__main__,settings}.py` | `test_learn_rebuild_and_show` (missing actor: exit 2; analyst and unknown refused; audit names `olivia` and the reason) | CLI as real processes |
| ADIS-P45-009 | migration `a69395803a7c` | `test_the_database_refuses_to_rewrite_a_finished_response` | Full Phase 4 suite and E2E with the trigger (one test fixture now lifts the guard explicitly to fabricate an operator-requested response; assertion unchanged) |
| ADIS-P45-010 | `docs/IMMUNE_MEMORY.md` §4.2, unit outcome table | the `integrity_failure` row | — |

Also made permanent: the memory-safety loop (§25), the PostgreSQL outage during learning
(§26) and crash point H (§28). Earlier phases were rerun because fixes touched shared
code:
- `feature_vectors` belongs to Phase 2 (its suites and the E2E pass);
- `policy_decisions` belongs to Phase 3;
- `response_actions` and the authorization module belong to Phase 4.

**Found during the final verification** (a test defect, not a finding about the system):
- **What failed.** `test_a_redis_outage_falls_back_to_supabase_and_the_cache_recovers`
  (Phase 5 E2E) failed in the full run, and again when run alone.
- **Root cause.** The test expected the first lookup after Redis returned to refill the
  cache. With ADIS-P45-004, the cache is bypassed for `IMMUNE_MEMORY_CACHE_RETRY_SECONDS`
  after a failure, and the refill happens on the first lookup after that interval, as
  documented (IMMUNE_MEMORY §5.4).
- **Change.** The test now sets the interval to 1 s and waits it out. Every assertion is
  kept: the fallback to Supabase during the outage, the refill, and the identical
  decision from the cache. No production code changed.

**Added after the first pass of the final run:**
- `tests/e2e/test_full_system.py`, the single-run Phase 0→5 test (§4). It needed two
  test-support changes in `tests/e2e/test_full_chain.py`: `running_chain` now loads
  Redis settings when the memory cache is enabled, as the immune engine's entry point
  does, and `Chain.until` is a generic wait.
- While it was written, its own first attempts failed and were corrected in the test
  only:
  - an hour of baseline was too short for the statistical detector (it keeps one sample
    per five minutes and needs 20);
  - the memory audit entries legitimately have no trace id (§4).

## 41. Remaining Technical Debt

None of these blocks Phase 6:
- **Simulated lab only.** No controller for a real isolated lab exists (OD-6, open part).
- **No threat classification interface (OD-29).** Memory learns from `resolved` and
  `false_positive` classifications, which only `ThreatRepository.update_status` can set
  today. The threat API is Phase 6 work.
- **Memory evidence retention (OD-38).** Learned incidents are kept whole; archiving
  needs a decision before a retention job (OD-15) meets production volumes.
- **Conservative rollback rule.** Every rollback counts as an unsuccessful sample, so
  actions that operators routinely undo after an incident are undercounted (documented
  choice; a later outcome rule can re-derive from the kept history).
- **Memory can corroborate isolation.** Recognition (2 verified encounters, false-positive
  share below 0.5) corroborates isolation exactly as an analyst's mark does; isolation
  still needs the score band, confidence, criticality limits and an admin approval.
  Tighter rules (an opt-in, analyst-only corroboration) are a policy decision.
- **Exact-match recognition.** Behavior one activity level away is another fingerprint;
  there is no similarity matching.
- **Redis trust boundary.** A valid forged cache value could shape a recommendation for
  up to the TTL (never an execution); Redis must stay private and password-protected.
- **Shared Redis client policy.** One failed command against a Redis that does not
  answer takes about 6 s (timeouts and retries). The memory cache now bypasses Redis
  after a failure, but the API's rate limiter keeps its own 5 s retry interval.
- **Throughput.** About 13 events/s end to end on this machine (fusion-bound); hosted
  Supabase measured 0.16 events/s from a development machine earlier. Not production
  figures.
- **Not verified here.** The hosted Supabase project, the container image build
  (`download.pytorch.org` is blocked by this environment's network policy), and a
  green GitHub CI run of this branch (CI now also runs the immune memory suite on the
  Supabase image).
- **`best-action-v1` consistency** is checked on read, not by a CHECK (§31).

## 42. Findings By Severity

Counts: CRITICAL 0, HIGH 1, MEDIUM 4, LOW 5. All fixed.

### ADIS-P45-001 (HIGH): racing first creations raise instead of converging

- **Component:** `ImmuneMemoryRepository.ensure_fingerprint` and `append_encounter`
  (memory creation). The same latent pattern was in `ResponseRepository.create`,
  `ImmuneRepository.record_decision` and `FeatureVectorRepository.store_vectors`.
- **Problem:** the statements were `INSERT … ON CONFLICT (<unique columns>) DO NOTHING`
  with a primary key derived from those columns. When two inserts race, the conflict can
  land on the primary key, which is not the arbiter, and PostgreSQL raises a unique
  violation.
- **Evidence:** the Supabase transaction-pooler run failed two concurrency tests
  (`UniqueViolationError … "pk_threat_fingerprints"`, `"pk_immune_memory"`). A failing
  run appeared in 2 of 12 runs on PostgreSQL 17, 4 of 12 without prepared statements,
  and 2 of 6 on the Supabase pooler.
- **Impact:**
  - learning errors (self-healing on the next cycle);
  - in the processor path, a non-transient error stops the immune worker with the batch
    uncommitted (a restart recovers);
  - a flaky CI job;
  - the documented "concurrent callers insert one row" was false.
  - No count was ever lost (the failing transaction rolls back).
- **Root cause:** the arbiter covered one of two unique indexes that identify the same
  row.
- **Fix:** `ON CONFLICT DO NOTHING` without a target at the five call sites, so every
  unique index is an arbiter.
- **Regression tests:** `test_racing_first_encounters_of_a_new_behavior_never_fail`
  (failed 3 of 3 on the audited code), `test_racing_first_creations_never_fail`,
  `test_ten_threats_of_one_behavior_resolved_at_once`.
- **Status:** FIXED.

### ADIS-P45-002 (MEDIUM): learner starvation

- **Component:** `learning_candidates`, `MemoryLearner.run_once`.
- **Problem:** a classified threat that cannot be fingerprinted is skipped without
  recording anything, so it stays a candidate. Candidates were ordered oldest first, so
  a batch's worth of such threats filled every cycle forever.
- **Evidence:** probe P2 (batch 2): the newer learnable threat was never learned.
- **Impact:** memory learning stops silently, apart from the skip counter.
- **Root cause:** stateless selection with a fixed order and no progress through it.
- **Fix:** round-robin candidates with an `(updated_at, id)` cursor that wraps at the
  end.
- **Regression test:** `test_threats_that_cannot_be_learned_never_starve_the_others`.
- **Status:** FIXED.

### ADIS-P45-003 (MEDIUM): a threat's own outcome counted as evidence about itself

- **Component:** `MemoryLookup.lookup`, `recognize`.
- **Problem:** deciding an anomaly of an already-learned threat (a reopened threat
  before its retraction settles, or a re-decision under a new policy version) included
  that threat's own classification in the evidence.
- **Evidence:** probe P4: recognized with 2 verified, one of them itself; without it, 1
  and `insufficient_evidence`.
- **Impact:** label leakage into the decision and an unjustified escalation.
- **Root cause:** recognition used the whole aggregate.
- **Fix:** subtract the threat's current encounter as of the memory's revision (exact,
  from the append-only evidence), recompute the best action, and record
  `own_encounter_excluded`.
- **Regression tests:** `test_a_threats_own_outcome_is_never_evidence_about_itself`,
  `test_the_current_encounter_as_of_a_revision`, `test_a_memory_without_one_encounter`.
- **Status:** FIXED.

### ADIS-P45-004 (MEDIUM): a blackholed Redis costs every decision about 6 s

- **Component:** `MemoryStore`.
- **Problem:** every lookup (get and fill) and every learning write (fence and refresh)
  tried Redis and waited for its timeouts.
- **Evidence:** probe P3: 6.32 s per lookup (refused connection: 0.31 s).
- **Impact:** immune engine throughput collapses during a network partition, and the
  host lock is held meanwhile; correctness is intact.
- **Root cause:** no circuit breaker; the API rate limiter has one.
- **Fix:** after a Redis failure, bypass the cache for `IMMUNE_MEMORY_CACHE_RETRY_SECONDS`
  (30): reads go to Supabase, fences are skipped and refreshes queued.
- **Regression test:** `test_after_a_redis_failure_the_cache_is_bypassed_for_the_retry_interval`;
  the probe now gives 6.32 s, then about 0 ms.
- **Status:** FIXED.

### ADIS-P45-005 (MEDIUM): retention order broken by Phase 5, memory evidence retention undecided

- **Component:** DATA_MODEL §Retention (OD-15).
- **Problem:** encounters reference threats and responses with `RESTRICT`, so the
  documented Phase 4 order fails at `response_actions`. Deleting the evidence instead
  would make `rebuild` erase what memory learned.
- **Evidence:** probe P1.
- **Impact:** the first retention job would fail or destroy memory.
- **Root cause:** the Phase 5 foreign keys were not reflected in the documented
  procedure, and no policy existed for memory provenance.
- **Fix:**
  - learned incidents are kept whole as memory provenance;
  - the documented order prunes everything else, with exact predicates;
  - OD-38 records the open archiving decision.
- **Regression test:** `test_retention_keeps_learned_incidents_and_prunes_the_rest`.
- **Status:** FIXED (documentation and test; no retention job exists yet).

### ADIS-P45-006 (LOW): an inconsistent memory row could not be repaired

- **Component:** `MemoryLearner.rebuild`.
- **Problem:** a row whose stored best action contradicts its counts (no CHECK can
  express `best-action-v1`) made `rebuild` raise for every memory, and blocked learning
  of that fingerprint. The `invalid` lookup path had no test.
- **Evidence:** probes P7 and P8.
- **Impact:** the repair tool could not repair the case it exists for.
- **Root cause:** rebuild listed and locked memories as validated snapshots.
- **Fix:** rebuild reads headers without validating counts, reports `{"invalid": true}`
  and repairs from the evidence.
- **Regression tests:** `test_a_rebuild_reports_and_repairs_an_inconsistent_memory`,
  `test_an_inconsistent_stored_memory_is_reported_and_never_used`.
- **Status:** FIXED.

### ADIS-P45-007 (LOW): import-safety test did not cover Phase 5

- **Component:** `tests/unit/immune/test_context_gates.py`.
- **Problem:** the runtime list omitted `packages/immune_memory` and
  `apps/immune_engine/{memory,learning}.py`.
- **Fix:** list extended; 16 modules are now checked.
- **Status:** FIXED.

### ADIS-P45-008 (LOW): unattributed memory corrections

- **Component:** `memory rebuild --apply`.
- **Problem:** the administrative correction of learned memory was audited as
  `system:immune-memory`, with no operator, reason or permission.
- **Fix:** `--actor` and `--reason` are required; the actor needs the admin-only
  `memory:correct` permission (from `RESPONSE_OPERATORS`); the audit entry names the
  operator and the reason.
- **Regression test:** `test_learn_rebuild_and_show`.
- **Status:** FIXED.

### ADIS-P45-009 (LOW): finished responses not protected in the database

- **Component:** `adis.response_actions`.
- **Problem:** only application code enforced the state machine, so any SQL writer could
  rewrite a failed verification into a success, which memory would then learn.
- **Fix:** trigger `guard_response_transition` (revision `a69395803a7c`).
- **Regression test:** `test_the_database_refuses_to_rewrite_a_finished_response`.
- **Status:** FIXED.

### ADIS-P45-010 (LOW): outcome table omitted `integrity_failure` after start

- **Component:** `action-outcome-v1` documentation.
- **Problem:** the behavior (`not_executed`, never a sample) was undocumented and
  untested.
- **Fix:** documented and pinned in the unit table.
- **Status:** FIXED.

## 43. Acceptance Criteria

| Criterion | Result |
|---|---|
| No critical safety issue | PASS |
| No high data-corruption issue | PASS |
| No Phase 4 safety bypass; no memory bypass of Phase 4 | PASS |
| `DRY_RUN`, lab mode, allowlist, authorization, approval: no bypass | PASS |
| No duplicate high-impact execution | PASS |
| No false execution success; verification failure never recorded as success | PASS |
| Rollback failure never recorded as success | PASS |
| Unverified outcome never learned as verified success | PASS |
| False positive never learned as a verified threat | PASS |
| No duplicate memory encounter | PASS |
| No lost concurrent memory update | PASS |
| Redis not an authoritative dependency | PASS |
| No future-data leakage | PASS (after ADIS-P45-003) |
| Unbroken SecurityEvent → memory lineage | PASS |
| Phase 1, 2 and 3 regressions | PASS |
| Phase 4 E2E | PASS |
| Phase 5 E2E | PASS |
| Full Phase 0→5 E2E (one run, real models) | PASS |
| Migrations from zero, both databases | PASS |
| Application image build | UNVERIFIED (environment: PyTorch index blocked) |
| Hosted Supabase | UNVERIFIED (not run) |

## 44. Final System Decision

| Question | Answer |
|---|---|
| Is Phase 0 complete? | **YES** |
| Is Phase 1 complete? | **YES** |
| Is Phase 2 complete? | **YES** |
| Is Phase 3 complete? | **YES** |
| Is Phase 4 complete? | **YES** |
| Is Phase 5 complete? | **YES** |
| Do Phase 4 and Phase 5 work correctly together? | **YES** |
| Do Phase 4 and Phase 5 work correctly with Phases 0–3? | **YES** |
| Is the complete Phase 0→5 pipeline operational? | **YES** (locally, in-process and with the test containers; see §34 and §41 for what was not verified) |
| Is ADIS ready to proceed to Phase 6? | **YES** |

Phase 6 has not been started.

## Appendix A. Stage A initial audit (at `e32d29c`, before any fix)

Reproduced verbatim from commit `984bef2`, where it was recorded before any production
change (only the heading levels are lowered). Its section references (§) point to the
main body above, which supersedes its verdicts.

Validation date: 2026-10-03. Scope: Phase 4 (adaptive response engine) and Phase 5
(immune memory), individually, together, and integrated with the foundation and
Phases 1 to 3. Audited commit: `e32d29c` ("Phase 5.5: known-threat lookup and advisory
policy integration").

> **Stage A: initial audit.** This version records the audit **before any production
> code change**. Every verdict below is the verdict at `e32d29c`. Probes were scratch
> tests and scripts run against the disposable test infrastructure (PostgreSQL 17, the
> Supabase Postgres image, Kafka 3.9.1, Redis 7.4, the simulated lab); their output is
> quoted. Stage B (repairs and the final verdict) is added below this audit; the
> Stage A text is kept as evidence of the state before the fixes.
>
> This validation also serves as the Phase 5 audit and fix verification: its findings
> and fixes cover what `docs/PHASE_5_AUDIT.md` and `docs/PHASE_5_FIX_VERIFICATION.md`
> would have reported.

### Stage A summary (at `e32d29c`)

| Layer | Stage A verdict | Why |
|---|---|---|
| Foundation (Phase 0) | PASS | Static checks, compose configuration, migrations from zero on both databases |
| Phase 1 | PASS | Unit, integration and the Phase 1 end-to-end verification (Kafka and database outages, restarts) pass |
| Phase 2 | PASS | New host under default fusion, warm-up, history outage, publication outage, quarantine, replay determinism: all pass |
| Phase 3 | PASS | Rule policy determinism, DQN recommendation-only and shadow, no execution, memory-independent baseline (memory disabled), E2E with outages |
| Phase 4 | PASS | Every gate, idempotency, verification, rollback, crash recovery and audit trail pass; two defense-in-depth gaps (ADIS-P45-001 latent pattern, ADIS-P45-009) |
| Phase 5 | PARTIAL | One HIGH (ADIS-P45-001, reproduced) and four MEDIUM findings (002 to 005) |
| Full system | PARTIAL | No safety bypass, no lost or duplicated data in any run; Phase 5 robustness and causality findings open |

The most important invariant holds: **memory is context, never authorization.** In the
critical probe (P10, below) memory made `isolate` the historical best action and the
rule policy recommended `isolate` for a similar threat; `DRY_RUN`, lab mode off, a
target outside the allowlist, a missing approval, three unauthorized operators and a
disabled action each produced **zero** lab mutations, and only the run with every gate
open applied exactly one.

#### Stage A findings

| ID | Severity | Component | Problem (one line) |
|---|---|---|---|
| ADIS-P45-001 | HIGH | Phase 5 repositories (pattern also in Phases 2–4) | Concurrent first creation of a threat fingerprint or memory aggregate raises a unique violation instead of converging |
| ADIS-P45-002 | MEDIUM | Phase 5 learner | Classified threats that cannot be fingerprinted are re-selected first every cycle and starve every newer threat |
| ADIS-P45-003 | MEDIUM | Phase 5 lookup (causality) | Deciding an anomaly of an already-learned threat counts that threat's own outcome as evidence |
| ADIS-P45-004 | MEDIUM | Phase 5 cache | A blackholed Redis costs every memory lookup about 6.3 s (no circuit breaker) |
| ADIS-P45-005 | MEDIUM | Data model / retention (OD-15) | Phase 5 foreign keys break the documented retention order; memory evidence retention undecided |
| ADIS-P45-006 | LOW | Phase 5 rebuild | An internally inconsistent memory row aborts `memory rebuild` (cannot be repaired) and blocks learning; the `invalid` lookup path is untested |
| ADIS-P45-007 | LOW | Tests | The immune runtime's "imports nothing that can act" test does not cover the Phase 5 modules |
| ADIS-P45-008 | LOW | Phase 5 CLI | `memory rebuild --apply`, an administrative correction, is audited as the system, without the operator or a reason |
| ADIS-P45-009 | LOW | Phase 4 schema | `response_actions` has no database-level transition guard: terminal results can be rewritten by any SQL writer, and Phase 5 would relearn from them |
| ADIS-P45-010 | LOW | Phase 5 docs | `action-outcome-v1`'s table omits a containment response that failed with `integrity_failure` after it started (never a sample) |

Details, evidence and the repairs are in §40 and §42.

#### Stage A evidence (probes at `e32d29c`)

| Probe | What it did | Result |
|---|---|---|
| Suites | unit; integration on PostgreSQL 17; all end-to-end (`TEST_E2E=1`); database, response engine and immune memory suites on the Supabase image in session and transaction-pooler mode | 4,413 passed, 2 skipped (Windows-only); 398 passed, 3 skipped (Supabase roles on plain PostgreSQL), 10 deselected (`storage`); 17 passed; 323 passed (session); **321 passed, 2 failed (transaction pooler)**: `test_concurrent_creation_stores_one_row`, `test_concurrent_learning_loses_no_update` |
| Race reproduction | The two failing tests repeated | PostgreSQL 17: a failing run in 2 of 12; with `DB_TRANSACTION_POOLER=true`: 4 of 12; Supabase image: 2 of 6. Error: `UniqueViolationError … "pk_threat_fingerprints"` / `"pk_immune_memory"` on `INSERT … ON CONFLICT (<unique columns>) DO NOTHING` |
| P1 retention | The documented retention order (DATA_MODEL §Retention) in a rolled-back transaction, with one learned threat | `DELETE FROM adis.response_actions` fails on `fk_immune_memory_encounters_response_id_response_actions`, and every later step fails in turn |
| P2 starvation | Batch size 2; two older classified threats whose vectors cannot be fingerprinted; one newer learnable threat; three cycles | Every cycle evaluates the same two (`no_behavior_evidence`); the learnable threat is never learned (0 encounters) |
| P3 blackhole | A TCP server that accepts and never answers as Redis; three lookups | 6.32 s per lookup (refused connection: 0.31 s); Supabase answered correctly each time |
| P4 self-recognition | Threats A and B (same behavior) resolved and learned; A's own anomaly decided again under another policy version | Recognized with 2 verified encounters, one of them A itself; without A: 1, `insufficient_evidence` |
| P5 eligibility | Memory escalates a 0.75 score to `block`; the calibration's block tier needs 0.78 | `eligible = false`, `SCORE_BELOW_CALIBRATED_THRESHOLD`; Phase 4 cancels with `not_eligible` |
| P6 integrity | Ten direct SQL attempts at impossible memory states | All refused: negative counts, successes > samples, sums that disagree, a shrinking seen interval, a revision that does not grow by exactly one, updating evidence or fingerprints, deleting referenced evidence |
| P7 tampered row | `best_action` set to disagree with the counts (no CHECK covers it) | Lookup reports `invalid`; the decision proceeds with the analyst's mark only |
| P8 rebuild | `memory rebuild` with and without `--apply` over that row | Both raise `ValidationError` and stop: nothing is reported or repaired |
| P9 two engines | Two response engines intake the same decision, 100 rounds | 100 responses for 100 decisions, no error (the pattern of ADIS-P45-001 not reproduced here) |
| P10 memory says isolate | History: three verified isolations (`best_action = isolate`); seven similar threats, one gate closed at a time | See the summary above: zero mutations until every gate is open, then exactly one |
| P11 ten threats | Ten threats with one fingerprint, learned concurrently, three attempts | 10 encounters, counts (10, 10), revision 10 each time |
| P12 best action | `best-action-v1` on the requested histories | A 10/8 vs B 2/2 → A (B below 3 samples); A 10/8 vs B 3/3 → B; 3/1 alone → none; full tie → the less disruptive |
| O1 outage | PostgreSQL stopped 13.4 s while the worker learned 12 threats (batch 1) | Worker alive; afterwards 12 encounters, no duplicates, 12 audit entries, aggregate equals its recomputation |
| O2 crash H | The process dies after a memory commit, before the Redis refresh | The fence written before the commit stays; the next lookup reads Supabase (new revision) and fills; the old revision is never served |
| Load | 1,200 events over HTTP through API → normalizer → features → fusion → immune engine (memory on) → response engine (shipped defaults) | Drained in 92 s (13 events/s); one row per event at every stage; 0 real high-impact executions; see §35 |
| Migrations | `adis` dropped, upgrade from zero, `alembic check`, downgrade to base, upgrade again; PostgreSQL 17 and the Supabase image | Head `e6c1a4b8d392`; 29 tables, RLS on all; 21 triggers; 169 CHECKs; 44 foreign keys; 96 indexes; no drift |
| Lineage | The Phase 5 end-to-end data traced by SQL | Unbroken from the security event to the memory aggregate and from the later threat to its recommendation and response (§4) |
