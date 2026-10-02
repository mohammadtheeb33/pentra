# ADIS Phase 4 Audit

Audit date: 2026-10-02. Scope: Phase 4, "Adaptive Response Engine", steps 4.1–4.5
(response engine core, safe response actions, high-impact safety architecture, rollback
and recovery, audit trail), audited at commit `1830bec` ("Implement Phase 4 response
engine, execution eligibility, calibration, and audit hardening").

This document is **evidence of the state before the fixes**. No production code was
changed while collecting it; temporary probe tests were written, run and deleted, and
their results are quoted below. The fixes are reported in
[PHASE_4_FIX_VERIFICATION.md](PHASE_4_FIX_VERIFICATION.md).

> **Status update (2026-10-02).** All fourteen findings were fixed the same day, each
> with a regression test that fails on the code audited here, and two more were found
> and fixed while verifying (ADIS-P4-015, ADIS-P4-016). Phase 4 then passed the full
> verification, including new end-to-end tests with real outages
> ([fix verification](PHASE_4_FIX_VERIFICATION.md)). The verdict below
> (**PARTIAL, not ready for Phase 5**) is the verdict at audit time.

## Executive Summary

**Overall: PARTIAL. Ready for Phase 5: NO.**

Phase 4 exists and its core design is sound. `python -m apps.response_engine run` turns
authoritative Phase 3 rule decisions into responses through one state machine and one
central safety gate. Lab mutations need a permit that only the gate can mint. Pre-state is
captured before a mutation, success is recorded only from observed lab state, rollbacks
are verified, and every step is appended to an append-only audit log in the same
transaction as the change it describes. None of the blocking conditions that would let
something change outside ADIS by default exists:

- with `DRY_RUN=true` nothing outside ADIS's database changes;
- with `RESPONSE_LAB_MODE=false` no high-impact action passes the gate;
- a target outside `RESPONSE_LAB_TARGETS` is never touched;
- no remote-execution capability exists.

The audit nevertheless found 14 issues, two of them HIGH:

- **ADIS-P4-001.** The worker stops after its first cycle that does work, at the default
  log level. A reserved `LogRecord` key (`created`) in a log call raises `KeyError`. The
  unit suite fails at this commit because of it.
- **ADIS-P4-002.** The action kill switch is not enforced after intake. A response keeps
  the approval mode recorded when it was created. Disabling an action, or withdrawing its
  automatic approval, does not stop responses that were already admitted or approved. A
  probe showed an approved `block` reaching the lab after `block` had been disabled and
  the engine restarted.

The MEDIUM findings:

- a concurrency gap in the "no conflicting control" precondition across workers;
- a false `rollback_failed` in one legitimate sequence;
- a CI job that is red at this commit;
- no end-to-end verification of Phase 4 with the real upstream workers or real outages;
- missing runtime wiring;
- documentation that still describes Phase 4 as not started.

Phase 1–3 regressions pass.

## Step Status

| Step | Status | Evidence | Issues |
|---|---|---|---|
| 4.1 Response Engine Core | PARTIAL | One state model (`packages/execution/states.py`, all 121 transition pairs tested), action registry bound to Phase 3's domain, error taxonomy, deterministic identities and a UNIQUE idempotency key, central DRY_RUN via permits; 223 unit and 80 integration tests | P4-001 (worker crash), P4-002 (approval mode frozen at intake), P4-010 |
| 4.2 Safe Actions | PARTIAL | `log_event`, `create_alert`, `notify_operator`, `increase_monitoring` write ADIS records in the response's transaction, are verified by reading back, and are idempotent over 1, 2 and 10 cycles; external notification is simulated in dry-run | P4-009 (human-required safe actions run unapproved), P4-010 (permanent provider error stops the worker) |
| 4.3 Safety Architecture | PARTIAL | `evaluate`/`issue_permit` are the only path to a lab mutation (static tests); five defaults deny; exact-id allowlist; approvals with self-approval, double-decision, expiry and revocation checks; negative test per gate; positive lab path | P4-002, P4-004 (conflict race across workers) |
| 4.4 Rollback | PARTIAL | Reversibility per action, pre-state persisted before mutation, explicit verified rollback, automatic compensation only after failed verification or partial effect, crash analysis at five points with tests, reconciliation by execution id | P4-005 (false `rollback_failed`), P4-013 |
| 4.5 Audit | PASS | `adis.audit_log` append-only (triggers refuse UPDATE, DELETE and TRUNCATE without the retention switch), 24 event types, redacted bounded metadata, lineage from the security event to the rollback under one trace id (integration test) | Supabase privilege check does not cover the table (P4-006) |

## Phase 3 → Phase 4 Contract

| Item | Verified | How |
|---|---|---|
| Input is the authoritative rule decision only | Yes | `pending_decisions` selects `policy_type = 'rule'` (CHECK-coupled to `role = 'authoritative'`), skips `no_action`; intake re-checks `(rule, authoritative, recommendation_only)`; shadow DQN decisions get no response (`test_no_action_and_shadow_decisions_get_no_response`) |
| No arbitrary action strings | Yes | The action comes from `policy_decisions.decision` (CHECK) and resolves only through `resolve_action` (exact names, no alias, no case folding; parametrized test). Operators cannot name an action |
| Decision id, threat id, trace id | Yes | Copied to the response, its records and every audit entry; an invalid trace id or host id fails the response at intake (`response.invalid`) |
| Policy and model version, reason codes | Yes | `policy_version` stored on the response and the approval; reason codes travel in the context, the defensive event and the alert |
| Recorded inputs | Yes | `PolicyInput` revalidated at intake; invalid inputs fail the response (`test_a_decision_with_invalid_recorded_inputs_is_refused`) |
| Eligibility verdict | Yes | Joined at intake, re-read at execution; a decision without a verdict is not eligible (`NO_ELIGIBILITY_RECORD`) |
| Phase 4 never re-decides or changes Phase 3 | Yes | No policy, DQN, detection or clustering import in the engine; `policy_decisions` append-only (`test_the_engine_never_changes_a_phase3_decision`) |
| Hand-off transport | PostgreSQL | OD-33 decided in RESPONSE_ENGINE.md §2 (poll with an anti-join, UNIQUE `(decision_id, generation)`), but ARCHITECTURE.md still lists OD-33 as open (P4-007) |

## Response Engine Findings

- **State machine.** 11 statuses; transitions are explicit and every other pair raises
  `InvalidTransitionError` (121 pairs tested). Database updates are a compare-and-set on
  `(status, attempts)`; `attempts` fences a worker whose claim was taken over. CHECK
  constraints back the invariants (approved human responses name their approver, cancelled
  ones say why, dry-run and safe responses are never in a rollback status).
- **DRY_RUN.** Enforced centrally. Adapters' mutating methods need a `MutationPermit`;
  only `issue_permit` can create one, only for an `execute` outcome, and `dry_run` is a gate
  of every mutation (`row.dry_run OR DRY_RUN`). A response created in dry-run stays dry-run
  after `DRY_RUN` is switched off.
- **ADIS-P4-001 (HIGH).** `apps/response_engine/service.py:159` logs the cycle summary
  with `extra={"created": ...}`. `created` is a `LogRecord` attribute, so `logging` raises
  `KeyError` whenever INFO is enabled. INFO is the default (`LOG_LEVEL=INFO`). The `else`
  branch of the cycle loop is outside its `try`, so the worker exits with code 1 after
  every cycle that did work. Each restart advances one cycle, because the cycle commits
  before the log call; there is no safety impact, but the engine cannot run continuously.
  Evidence:
  - `tests/unit/observability/test_log_extra_keys.py::test_no_reserved_log_record_keys[apps/response_engine/service.py]`
    fails;
  - a probe running `ResponseService` with the root logger at INFO reported
    `worker died: KeyError: "Attempt to overwrite 'created' in LogRecord"`.

  `tests/integration/response_engine/test_worker.py` did not catch it because pytest
  leaves the root logger at WARNING.
- **ADIS-P4-002 (HIGH).** `_context` takes `approval_mode` from the response row
  (`engine.py:335`), fixed at intake from the configuration of that moment. The admission
  gate and the execution gate both use it (`engine.py:682`, `690`, `985`, `1024`). The
  configuration of the running engine is therefore not applied to responses created
  before it.

  Probe: a `block` was admitted and approved, then the engine was restarted with
  `RESPONSE_ENABLED_ACTIONS=monitor,alert`. Result: status `successful`, and the lab
  applied the control once. Likewise, a `rate_limit` approved automatically still runs
  after `rate_limit` is removed from `RESPONSE_AUTOMATIC_ACTIONS`.

  The other gates use the current configuration: lab mode, allowlist, operator roles and
  `DRY_RUN`. So the effect is confined to an allowlisted lab target in lab mode, with a
  human approval wherever the old mode required one. It still defeats the operator's kill
  switch, which is one of the gates step 4.3 requires ("action is enabled").
- **Error taxonomy.** 11 categories (`invalid_request` … `integrity`), `classify` maps
  timeouts and connection errors to `transient`; only `transient` is retryable. Tested.
- **Trace propagation.** The trace id is checked at intake and carried to every record,
  log line (`log_context`) and audit entry; verified from the security event to the
  rollback (`test_a_full_lab_response_is_traceable_from_the_security_event_to_its_rollback`).
- **ADIS-P4-013 (LOW).** `RESPONSE_EXECUTION_TIMEOUT_SECONDS` (default 60) is not
  validated against `RESPONSE_ADAPTER_TIMEOUT_SECONDS` (default 10, up to 300).

  An execution step makes up to three lab calls (apply, find, describe), and so does a
  rollback step (remove, find, describe). If those calls can outlast the execution
  timeout, reconciliation may take over a response whose call is still in flight. The
  `attempts` fence prevents a second record, and `apply` is idempotent. A late `apply`
  could still land after a compensating rollback has been recorded. The defaults are
  safe; nothing stops a configuration that is not.
- **ADIS-P4-014 (LOW).** With lab mode off, `_reconcile` skips stuck `executing` and
  `rolling_back` responses without refreshing them (`engine.py:1605`). It claims them again
  on every cycle and logs one warning per response per poll interval (1 s).

## Safe Action Findings

- All four effects write their record with an id derived from the response
  (`ON CONFLICT DO NOTHING`), inside the response's transaction, and are verified by
  reading the record back. Repeating a cycle 1, 2 or 10 times produces one record each
  (`test_every_safe_effect_happens_once`). A persistence failure leaves nothing half done;
  a failed verification is never reported as success. `increase_monitoring` is an internal
  record (`monitoring_requests`), never an endpoint change.
- `notify_operator` records the notification first. An external provider is never called
  in dry-run (`simulated`), and transient provider failures are retried without
  duplicates, up to the attempt budget. Only the internal `log` provider exists; it needs
  no credential.
- **ADIS-P4-009 (LOW).** The approval modes of safe actions are not honored.
  `RESPONSE_AUTOMATIC_ACTIONS` may leave out an enabled safe action, for example
  `RESPONSE_AUTOMATIC_ACTIONS=none` with the default enabled actions. The action then
  gets `approval_mode = human_required`, but `_admit_safe` applies no approval gate.

  Probe: a `monitor` response ran (`successful`) while recording `human_required`. The
  audit trail claims a human requirement that was never applied.
- **ADIS-P4-010 (LOW).** A non-transient error during one response's processing escapes
  the cycle: a provider's `PermanentActionError`, or a real lab's `describe` failing
  permanently. `_admit` and `_execute` catch only `SupersededError`,
  `TransientInfrastructureError`, `IntegrityError` and `ValidationError` (`engine.py:541`,
  `1062`).

  Probe: a provider raising `PermanentActionError` made `run_once` raise, and the
  response stayed `recommended`. In the service the error is not transient, so the worker
  stops. On restart the same response stops it again, which blocks every other response
  behind it.

## High-Impact Safety Findings

- **Gates.** `evaluate` applies, per purpose and impact:
  - `action_enabled`, `target_valid`, `eligibility`, `fresh_recommendation` (admission),
    `preconditions`, `lab_mode`, `target_allowlisted`, `authorized`, `approval`,
    `idempotency` and `dry_run`;
  - for a rollback, the lab, target, authorization and dry-run gates.

  A hard failure wins over a missing approval.
- **Defaults.** `DRY_RUN=true`, `RESPONSE_LAB_MODE=false` (refused in production),
  `RESPONSE_LAB_TARGETS` empty (wildcards, patterns and subnets refused),
  `RESPONSE_ENABLED_ACTIONS=monitor,alert`, no operators. `block`, `isolate` and
  `deploy_honeypot` can never be automatic. The default configuration fails five gates on
  an `isolate` decision (`test_the_default_configuration_denies_on_five_gates`).
- **No bypass in normal runtime.** Static tests check that:
  - only `packages/execution/safety.py` refers to the permit token;
  - only `apps/response_engine/engine.py` calls `issue_permit`;
  - only the engine and its gated effect call `._lab.apply`/`._lab.remove`;
  - the engine and execution packages import no subprocess, socket, SSH, Docker, HTTP
    client or Kafka module and call no `eval`/`exec`.

  The simulated controller itself knows only the allowlisted targets.
- **Negative tests** cover each gate alone: DRY_RUN, lab mode, allowlist, disabled
  action, ineligible verdict, missing verdict, stale recommendation, closed threat, unknown
  target, invalid target, missing approval, unauthorized approver, revoked approver,
  self-approval, double approval, approval after cancellation or expiry, approval too old,
  conflicting control, concurrent engines. The positive path executes exactly once.
- **ADIS-P4-002** (above) is the gap: "action disabled → no mutation" holds only for
  responses created after the action was disabled.
- **ADIS-P4-004 (MEDIUM).** The `conflicting_response` precondition can race across
  workers. Two `approved` responses of the same action on the same target, claimed by two
  workers at the same time, can both pass it:
  - `live_controls` counts only responses already `executing` or in a rollback status;
  - the lab facet is a snapshot that may be read before the other worker's control lands.

  Probe: two engines, two approved `block` responses for one host, a lab whose answers
  arrive 0.3 s after it read its state. Result: both `successful`, two controls on the
  target. Multiple workers are a supported deployment
  (`test_concurrent_engines_apply_an_approved_action_once` runs six).
- Isolation semantics, honeypot templates and parameters come from configuration only
  (§3, §5.5 of RESPONSE_ENGINE.md); no generic container or process endpoint exists.

## Approval Findings

- `response_approvals` holds at most one decision per response (UNIQUE), with approver,
  role, decision, reason (10–1,000 characters, redacted), policy version and configuration
  version; append-only (trigger).
- Approval locks the response row; a decision on anything but `pending_approval` is
  refused, which covers double approval, approval after cancellation and approval after
  expiry. Isolation needs `responses:approve_isolation` (admin). Self-approval is refused.
  At execution the approver must still hold the permission and the approval must be
  younger than `RESPONSE_APPROVAL_TTL_SECONDS`.
- ADIS-P4-002 also affects approval: a response approved automatically under an earlier
  configuration needs no human under the current one.
- **ADIS-P4-012 (LOW).** `ResponseOperations` takes `now` from the clock of the host
  running the CLI (`operations.py:132`, `192`, `238`, `285`). It uses it for the
  approval-window check, `approved_at`, `completed_at` and `acknowledged_at`. The engine
  uses the database clock for every deadline, and `response_approvals.created_at` is
  database time. With clock skew, an approval can be accepted after its window by the
  CLI's clock, or refused before it.

## Idempotency Findings

- `response_id = uuid5(decision_id/generation)`; UNIQUE `(decision_id, generation)` and
  UNIQUE `idempotency_key = sha256(decision|action|target|generation)`. Repeated and
  concurrent intake create one response (`test_repeated_cycles_create_one_response[1,2,10]`,
  `test_concurrent_engines_create_and_complete_one_response`).
- Claims use `FOR UPDATE SKIP LOCKED` and a compare-and-set; six concurrent engines apply
  an approved action once. The lab's `apply` and `remove` are idempotent on the execution id
  derived from the response id; a restarted engine replays nothing
  (`test_a_restarted_engine_replays_nothing`).
- Upstream duplicates: the immune engine stores one decision per anomaly, policy and
  version (Phase 3 E2E: three redeliveries add nothing). No test follows a duplicate Kafka
  delivery through to the response (P4-003).
- The one gap is the cross-worker conflict race (P4-004); it concerns two different
  responses, not one response executed twice.

## Rollback Findings

- Reversibility per action: `rate_limit`, `block` reversible; `isolate`,
  `deploy_honeypot` partially reversible; `monitor`, `alert` not applicable (internal
  records). Pre-state (the target's active controls of the action, observed summary,
  execution id, controller, time) is committed with the `executing` claim, before the
  mutation (`test_the_pre_state_and_rollback_plan_are_persisted_before_mutation`).
- Rollback is explicit:
  - automatic only to compensate a failed verification or a partial effect;
  - otherwise requested by an operator with `responses:rollback`, or with
    `responses:emergency_rollback` to retry a failed rollback;
  - gated like a mutation (lab mode, allowlist, authorization, `DRY_RUN`);
  - recorded `rolled_back` only after the restore is verified.

  Duplicate requests are refused. Crash recovery is tested at all five points of the
  step 4.4 prompt.
- **ADIS-P4-005 (MEDIUM).** `LabAction.verify_rollback` (`effects.py:402`) passes only
  when the response's control is gone **and** the target's whole facet of this action
  equals the captured pre-state. A control of the same action placed later by another
  response therefore fails a correct rollback. This happens once a temporary block has
  lapsed: the conflict precondition then allows a new block.

  Probe: block A executed; A's block lapsed (lab clock +2 h); block B executed; A rolled
  back. Result: `rollback_failed` / `rollback_verification_failed`, although A's control
  was removed and only B's remained. An emergency retry fails the same way while B's
  control is in force.

  Never a false success, so not a blocking condition, but the outcome is wrong.
- Partial failure: partial apply then compensation (`rolled_back`); a failing or
  unobserved removal is `rollback_failed` with the observed state as evidence; tested.

## Audit Trail Findings

- **Coverage.** Requested, validated or invalid; approval requested, automatic,
  approved, rejected or expired; cancelled; safety gate denied; execution started,
  simulated, succeeded or failed; verification succeeded or failed; rollback requested,
  started, succeeded or failed; authorization denied; alert acknowledged; configuration
  loaded or changed. Each entry carries:
  - the actor type and id;
  - the resource;
  - the trace, threat, decision and response ids;
  - the state before and after;
  - redacted metadata bounded to 8 KiB;
  - the configuration version.

  Entries are written in the same transaction as their change. Repeated cycles add no
  duplicate entries.
- **Append-only.** The repository exposes append and read only (`add` and `delete`
  refuse). Triggers refuse `UPDATE`, and refuse `DELETE` and `TRUNCATE` unless the
  session sets `adis.audit_retention = 'on'`. Tested against real PostgreSQL. The
  documentation correctly does not claim cryptographic immutability: the table owner can
  disable triggers.
- **Redaction.** Keys and values pass through the shared redaction; a reason carrying a
  bearer token and a password is stored scrubbed in both the audit entry and the approval
  (`test_secrets_never_reach_the_audit_trail_or_the_approval`).
- **Lineage.** Security event → vector → anomaly → threat → decision → response →
  approval → execution → verification → rollback → audit, one trace id (integration test;
  P4-003 for the end-to-end form).
- Retention: `RESPONSE_AUDIT_RETENTION_DAYS` documents intent; no job (OD-15).

## Failure Injection

| Scenario | Covered by | Result |
|---|---|---|
| DB outage before execution | `test_crash_before_execution_recovers_by_executing_once` (state reconstructed) | PASS (simulated) |
| DB outage after mutation, before the status update | `test_crash_after_mutation_before_the_status_update_never_reapplies` | PASS (simulated) |
| Crash after update, before verification; during rollback; after rollback before update | three crash tests in `test_rollback.py` | PASS (simulated) |
| Kafka outage | The engine has no Kafka dependency (OD-33) | Not exercised for Phase 4 |
| Worker restart | `test_a_restarted_engine_replays_nothing` (new controller from the lab's file) | PASS |
| Adapter transient failure | `test_a_transient_lab_failure_is_retried_then_succeeds`, `test_a_lab_that_never_answers_fails_after_the_attempt_budget` | PASS |
| Verification failure | `test_a_failed_verification_is_compensated_never_successful` | PASS |
| Rollback failure | `test_a_rollback_that_fails_is_reported_as_failed`, `…_whose_restore_is_not_observed_…` | PASS |
| Duplicate Kafka delivery | Phase 3 E2E (decisions); not followed to responses | Partial |
| Real PostgreSQL stopped during a Phase 4 step | none | **Not covered (P4-003)** |

The Phase 4 crash tests construct the state each crash would leave and then run recovery.
They do not stop a real dependency. All of them use the simulated controller in memory or
a temporary file; nothing outside the test database and temporary directories changes.

## Security Review

| Search | Result |
|---|---|
| Direct adapter calls bypassing the gate | None (permits; static tests) |
| Hardcoded `LAB_MODE=true`, `DRY_RUN=false` outside tests | None |
| Hardcoded or wildcard allowlists | None; wildcards and subnets refused by validation |
| Missing authorization | Operator commands authorize every command and audit refusals; the engine acts as `system:response-engine`, which cannot approve |
| Approval bypass | P4-002 (configuration tightening not applied to admitted responses) |
| Stale approval reuse | Refused at execution (TTL, approver's current role) |
| Secrets in logs or audit | Redacted (tests); notifications and reasons scrubbed |
| Unbounded retries | Bounded by `RESPONSE_MAX_ATTEMPTS` and `RESPONSE_ENGINE_MAX_TRANSIENT_ATTEMPTS`. Reconciliation of an `executing` response keeps re-reading an unreachable lab once per execution timeout, with no mutation (by design) |
| Generic remote execution, path or command injection, container execution | None; the simulated controller writes one JSON file at an operator-configured path; targets are canonical host ids |
| Audit update or delete API | None; triggers |

The operator CLI authenticates nobody beyond the database credentials. The worker
re-checks every approver against its own `RESPONSE_OPERATORS`, so a CLI run with a forged
operator map cannot approve. Binding actors to Supabase Auth is Phase 5 work (documented).

## Regression Results

| Suite | Result |
|---|---|
| Phase 1–3 integration (PostgreSQL 17, Kafka 3.9.1, Redis 7.4, `ADIS_REQUIRE_SERVICES=1`) | PASS (part of 319 passed) |
| End-to-end (Phase 1 verification, Phase 2 resilience, Phase 3 pipeline and outages, full chain from HTTP) | PASS, 10 passed |
| Threat creation, policy recommendations, DQN shadow evaluation, eligibility | PASS |
| Supabase Postgres image, database suite | **FAIL**, 1 test (P4-006) |

## Test Results

Environment: Python 3.12.3. PostgreSQL 17 (`postgres:17-alpine`), Supabase Postgres
`17.6.1.177`, Kafka 3.9.1 and Redis 7.4 ran from the repository's compose services, with
throwaway secrets as in CI. The images were pulled through the `mirror.gcr.io` Docker Hub
mirror because Docker Hub rate-limited this host. torch 2.14.1 came from PyPI, because
`download.pytorch.org` is not reachable here (CPU execution). Probes used a separate
local PostgreSQL 16.14.

| Check | Result |
|---|---|
| `ruff check .` | **FAIL**: 1 error, ASYNC110 in `tests/integration/response_engine/test_worker.py:71` (P4-011) |
| `ruff format --check .` | PASS (565 files) |
| `mypy` (strict) | PASS (522 files) |
| `pip check` | PASS |
| Unit (`tests/unit`) | 4,199 passed, **1 failed** (P4-001), 2 skipped (Windows-only) |
| Integration (`-m "not storage"`, PostgreSQL 17) | 319 passed, 0 failed, 3 skipped (Supabase roles on plain PostgreSQL), 10 deselected (storage) |
| Phase 4 integration (`tests/integration/response_engine`) | 80 passed (PostgreSQL 17 and 16) |
| Supabase image: database and response engine suites, both pooler modes | 248 passed, **1 failed** each (P4-006) |
| End-to-end (`TEST_E2E=1`) | 10 passed, none involving the response engine |
| Storage (`scripts/storage_test.py`) | Not run (no Phase 4 change touches Storage) |

Phase 4 unit tests: 223 (`tests/unit/execution`), 31 (`tests/unit/response_engine`),
21 (`tests/unit/security`), 17 (eligibility), 43 (calibration).

## Findings By Severity

| ID | Severity | Component | Problem | Evidence | Impact | Recommendation |
|---|---|---|---|---|---|---|
| ADIS-P4-001 | HIGH | Worker | Reserved `LogRecord` key `created` in the cycle log | Unit guard test fails; worker probe dies with `KeyError` | Worker exits after every productive cycle at INFO | Rename the key; run the worker test at INFO |
| ADIS-P4-002 | HIGH | Safety gate | Approval mode frozen at intake; current configuration not applied at admission and execution | Probe: disabled `block` executed after approval | Kill switch and approval tightening ineffective for admitted responses | Govern with the stricter of the recorded and current modes; cancel on `disabled` or on a missing human approval; record the governing mode |
| ADIS-P4-003 | MEDIUM | Verification | No Phase 4 end-to-end test (real upstream workers, real outages, duplicate delivery to responses) | `grep` in `tests/e2e` | Phase 4 E2E unverified | Add E2E tests: HTTP → response with lineage; anomaly redelivery; PostgreSQL stopped after a lab mutation; Kafka stopped; worker killed mid-execution |
| ADIS-P4-004 | MEDIUM | Preconditions | Conflict precondition races across workers | Probe: two blocks on one host, both successful | Overlapping controls despite the precondition | Serialize execution claims per target and action (transaction-scoped advisory lock) |
| ADIS-P4-005 | MEDIUM | Rollback | Rollback verification compares the whole facet to the pre-state | Probe: correct rollback reported `rollback_failed` | Wrong outcome; emergency retry cannot succeed | Verify that this response's control is gone; record pre-state and current state as evidence |
| ADIS-P4-006 | MEDIUM | CI / database | Supabase fidelity test expects the pre-Phase-4 table set; privilege check skips the 10 new tables; CI never runs the Phase 4 suite on the Supabase image | Test fails with `TEST_DATABASE_IS_SUPABASE=1` | `supabase-fidelity` job red; `audit_log` privileges unchecked | Derive the tables from the schema; run the Phase 4 suite in that job |
| ADIS-P4-007 | MEDIUM | Documentation | Status and architecture still describe Phase 4 as not started or open | IMPLEMENTATION_STATUS (Phase 4 ⬜, OD-6 known gap, DRY_RUN "reserved"); README (placeholder); RESPONSE_ENGINE §9–§10 placeholders (EXECUTION_ELIGIBILITY links to §9); ARCHITECTURE §4, §6, §7, §11 (OD-6, OD-33 open; OD-35 missing); DATA_MODEL (no Phase 4 tables or revisions; retention order now fails on `response_actions`) | Operators and reviewers misled | Update all of them |
| ADIS-P4-008 | MEDIUM | Runtime | No compose service, Prometheus job or Grafana panels for the response engine | compose, prometheus.yml, dashboard JSON | Phase 4 cannot be operated or monitored like the other workers | Add them (port 9109) |
| ADIS-P4-009 | LOW | Safe actions | `human_required` safe actions run without a human | Probe | Audit records a requirement that was not applied | Refuse the configuration: enabled safe actions must be automatic |
| ADIS-P4-010 | LOW | Worker | A permanent per-response error stops the worker (head-of-line) | Probe | One bad provider or lab answer stalls all responses | Fail that response (`execution_failed`, audited) and continue |
| ADIS-P4-011 | LOW | CI | `ruff check` fails (ASYNC110) | ruff 0.16.10 | `checks` job red | Rewrite the wait loop |
| ADIS-P4-012 | LOW | Operator commands | CLI host clock for approval windows and timestamps | `operations.py` | Skew-dependent approval window | Use the database clock |
| ADIS-P4-013 | LOW | Configuration | Execution timeout not checked against adapter timeout | `sections.py` | Reconciliation could overlap an in-flight lab call | Require execution timeout ≥ 4 × adapter timeout |
| ADIS-P4-014 | LOW | Reconciliation | Stuck responses re-claimed every cycle with lab mode off | `engine.py:1605` | Log flood | Refresh the response so it is re-examined once per execution timeout |

Totals: **CRITICAL 0, HIGH 2, MEDIUM 6, LOW 6.**

**Observations (no finding; recorded as open decisions):**

- `increase_monitoring` records a monitoring request, but nothing in ADIS consumes it yet:
  no collection-priority mechanism exists. The dashboard (Phase 5) is its first reader.
- An eligibility verdict is immutable. A calibration retired after the decision does not
  stop responses that relied on it. Retirement does not distinguish "superseded" from
  "revoked", so whether to re-check needs a decision.
- An analyst (`responses:rollback`) can undo an isolation that only an admin could
  approve.
- An external notification provider would be called inside the response's transaction: a
  commit failure after delivery means a second delivery on retry (documented; only the
  internal `log` provider exists).
- Only the simulated lab controller exists; no isolated lab network is provisioned.

## Acceptance Criteria

| Criterion | Status |
|---|---|
| 4.1 central response engine | PASS |
| 4.1 valid state machine | PASS |
| 4.1 DRY_RUN centrally enforced | PASS |
| 4.1 approval semantics | FAIL (P4-002) |
| 4.1 idempotency | PASS |
| 4.2 safe actions | PASS |
| 4.2 verification | PASS |
| 4.2 idempotency | PASS |
| 4.2 authorization | PASS |
| 4.3 safe defaults | PASS |
| 4.3 LAB-only mutation | PASS |
| 4.3 allowlist | PASS |
| 4.3 approval | FAIL (P4-002) |
| 4.3 no bypass | PASS |
| 4.3 negative gate tests | PARTIAL (disabled-after-approval missing) |
| 4.4 explicit rollback | PASS |
| 4.4 rollback verification | FAIL (P4-005, false failure) |
| 4.4 rollback failure handling | PASS |
| 4.4 replay safety | PASS |
| 4.5 persistent audit trail | PASS |
| 4.5 append-only application semantics | PASS |
| 4.5 secret redaction | PASS |
| 4.5 full lineage | PASS (integration) |
| Integration: Phase 3 recommendation → Phase 4 response | PASS (integration), E2E unverified |
| Integration: no double execution | PASS for one response; P4-004 for two conflicting responses |
| Integration: failures recover safely | PASS (simulated crash states); real outages unverified (P4-003) |
| Phase 3 regression | PASS |
| Phase 2 regression | PASS |
| Phase 1 regression | PASS |

## Phase Completion Decision

| Question | Answer |
|---|---|
| 4.1 Response Core | **PARTIAL** |
| 4.2 Safe Actions | **PARTIAL** |
| 4.3 Safety Architecture | **PARTIAL** |
| 4.4 Rollback | **PARTIAL** |
| 4.5 Audit | **PASS** |
| DRY_RUN safety | **PASS** |
| LAB_MODE safety | **PASS** |
| Allowlist | **PASS** |
| Approval | **FAIL** (P4-002) |
| Idempotency | **PASS** (P4-004 concerns two different responses) |
| Rollback | **FAIL** (P4-005: false failure, never a false success) |
| Audit trail | **PASS** |
| Phase 4 E2E | **UNVERIFIED** |
| Phase 3 regression | **PASS** |
| Is Phase 4 complete? | **NO** |
| Ready for Phase 5? | **NO** |

**Blockers:** ADIS-P4-001 (the worker cannot run continuously at the default log level),
ADIS-P4-002 (the kill switch and approval tightening are not enforced on admitted
responses), ADIS-P4-003 (no Phase 4 end-to-end verification), and the red CI jobs
(P4-006, P4-011, and the unit failure of P4-001).
