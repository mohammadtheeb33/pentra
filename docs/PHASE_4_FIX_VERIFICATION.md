# ADIS Phase 4 Fix Verification

Date: 2026-10-02. Scope: every finding of the [Phase 4 audit](PHASE_4_AUDIT.md) (commit
`6465a32`, state at `1830bec`), two findings discovered while verifying the fixes, and the
full verification the Fix & Verify step requires. The fixes are commits `2d80d6d` to
`daa0521`; this report and the documentation updates follow them.

## 1. Result

**Phase 4: PASS. Phase 4 complete: YES. Ready for Phase 5: YES.**

- All 14 audit findings are fixed, and so are two found during verification (ADIS-P4-015
  and ADIS-P4-016). Every code, configuration and infrastructure fix has a regression
  test, named below. Each was also run against the code or files from before its fix, and
  failed there. The exceptions are the guards the table marks as such, which pin a rule
  the old code already followed. The end-to-end coverage (P4-003) and the documentation
  (P4-007) are verified as their rows describe.
- The non-negotiable invariants of §4 hold, each with a test that would fail if it broke.
- The whole repository passes, with no skipped critical test: lint, format, strict typing,
  dependency check, unit, integration on PostgreSQL 17, the database and response engine
  suites on the Supabase Postgres image in both pooler modes, and every end-to-end test,
  Phase 4's included (§5).

What this does **not** establish is listed in §7. Above all, only the simulated lab
controller exists: no action has run against a real lab network, and none can with the
default configuration.

## 2. Method

1. Each fix was preceded by a reproduction: the audit's probe, or a failing check.
2. Each fix came with a regression test. The test was run once against the fixed code and
   once against the old code or files, with the change stashed or the old file restored, so
   that it demonstrably fails there.
3. The targeted suites and then the full Phase 4 suites were rerun after every fix. The
   whole repository was verified at the end (§5).

Environment: Python 3.12.3. The repository's compose services ran as CI runs them, with
throwaway secrets and `ADIS_REQUIRE_SERVICES=1`:

- PostgreSQL 17 (`postgres-test`);
- the Supabase Postgres image `17.6.1.177`;
- Kafka 3.9.1;
- Redis 7.4.

The images came through the `mirror.gcr.io` Docker Hub mirror (Docker Hub rate-limited
this host). torch 2.14.1 came from PyPI (`download.pytorch.org` is not reachable here;
CPU execution). A separate local PostgreSQL 16.14 served the probes and the live run of
the real worker and CLI (§6). Every mutation in every test went to the simulated
controller, in memory or in a temporary file.

## 3. Findings, fixes and regression tests

| Finding | Fix (commit) | Regression test (fails on the old code) | Runtime verification | Status |
|---|---|---|---|---|
| **ADIS-P4-001** HIGH. The worker exits after its first productive cycle at INFO: reserved `LogRecord` key `created` | Key renamed `responses_created` (`2d80d6d`) | `test_worker.py::test_the_worker_serves_health_readiness_and_metrics` now runs the worker at INFO with the production JSON formatter, waits for the cycle summary and checks the worker is still alive; the guard `test_log_extra_keys` passes again | The real `python -m apps.response_engine run` at `LOG_LEVEL=INFO` processed an alert and a block, logged its cycle summaries and ran until SIGTERM, then stopped cleanly (§6) | Fixed |
| **ADIS-P4-002** HIGH. Approval mode frozen at intake: disabling an action, or withdrawing its automatic approval, did not stop admitted or approved responses | `governing_approval_mode`: the stricter of the recorded and the configured mode governs admission, execution and reconciliation; `disabled` cancels (`action_disabled`); an automatically approved response that now needs a human is cancelled (`approval_required`); the mode is written to the response and every gate report; a missing approval is reported by the approval gate (`b84bf78`) | `test_disabling_an_action_stops_responses_already_approved`, `test_an_action_no_longer_automatic_never_runs_without_a_human`, `test_an_action_disabled_while_executing_is_not_retried` (all fail on the old code: the lab was mutated); `test_a_looser_configuration_never_removes_a_requirement` and a 12-case unit truth table guard the rule | Kill switch verified on real PostgreSQL with the lab untouched | Fixed |
| **ADIS-P4-003** MEDIUM. No Phase 4 end-to-end test | `tests/e2e/test_phase4_pipeline.py` (4 tests), plus a response run in `test_full_chain.py` (`b31dfb4`) | (new coverage) | §5 and §6 | Fixed |
| **ADIS-P4-004** MEDIUM. Two workers could place two controls of one action on one target | Execution claims and reconciliation retries hold a transaction-scoped advisory lock on (target, action) while reading their preconditions (`68f44a0`) | `test_concurrent_workers_never_place_two_controls_of_one_kind` (two workers, a lab that answers late): two controls on the old code; one control and one `conflicting_response` now, 8 runs out of 8 | — | Fixed |
| **ADIS-P4-005** MEDIUM. False `rollback_failed` when another response's control of the same action appeared later | Rollback verified by this response's control being gone; the pre-state and later changes are recorded as evidence (`c4fd493`) | `test_a_later_control_of_another_response_does_not_fail_a_rollback` (temporary block lapses, a second block runs, the first is rolled back) | — | Fixed |
| **ADIS-P4-006** MEDIUM. Supabase fidelity test stale (CI job red); new tables, `audit_log` included, never checked for API-role privileges | Tables taken from the models; the `supabase-fidelity` job also runs `tests/integration/response_engine` (`334fea4`) | `test_supabase_roles.py` fails on the old test and passes now on the Supabase image; `test_every_response_table_is_covered` | Supabase image: §5 | Fixed |
| **ADIS-P4-007** MEDIUM. Documentation described Phase 4 as not started or open | IMPLEMENTATION_STATUS, README, ARCHITECTURE (§3, §4, §6, §7, OD-6, OD-33, OD-35–37), DATA_MODEL (revisions, Phase 4 tables, retention order), DEVELOPMENT, RESPONSE_ENGINE (§9 tests, §10 operation, the fixed behavior) | The documentation tests (`test_documentation.py`) pass | Retention order run in a rolled-back transaction on PostgreSQL 17 with real Phase 4 data: the old order fails on `execution_eligibility`, the new one deletes everything (the audit log only with its retention switch) | Fixed |
| **ADIS-P4-008** MEDIUM. Response engine not wired into compose, Prometheus or Grafana | Compose `response-engine` (profile `app`), job `adis-response-engine`, a Phase 4 Grafana row (`34b8744`) | `test_monitoring_config.py`: port 9109 is scraped and the response row exists (both fail on the old files), and every panel uses an exported metric | `docker compose config` validates; the profile lists `response-engine`. The image could not be built here (§7) | Fixed |
| **ADIS-P4-009** LOW. Human-required safe actions ran without a human | Settings refuse an enabled safe action that is not automatic (`f74f46e`) | `test_enabled_safe_actions_never_wait_for_a_human` (3 cases) | — | Fixed |
| **ADIS-P4-010** LOW. A permanent error on one response stopped the worker (head-of-line) | That response fails (`execution_failed`, category audited); the worker carries on (`7234a5d`) | `test_a_permanent_provider_refusal_fails_that_response_only`, `test_a_lab_refusing_a_target_fails_that_response_without_mutation` | — | Fixed |
| **ADIS-P4-011** LOW. `ruff check` failed (ASYNC110) | Wait loop rewritten (`2d80d6d`) | `ruff check .` passes | — | Fixed |
| **ADIS-P4-012** LOW. Operator commands used the CLI host's clock | Database time for the approval window and every timestamp; the injectable clock stays for tests (`2ec5ee6`) | `test_operator_commands_record_the_database_time` (`approved_at` equals the approval's `created_at`; a cancellation's `completed_at` equals its audit entry's time) | — | Fixed |
| **ADIS-P4-013** LOW. Execution timeout not checked against the adapter timeout | Settings require at least 4 × the adapter timeout (`f74f46e`) | `test_the_execution_timeout_outlasts_the_lab_calls_of_a_step` | — | Fixed |
| **ADIS-P4-014** LOW. With lab mode off, stuck responses re-claimed every cycle (log flood) | Refreshed and looked at once per execution timeout, attempt count unchanged (`2ec5ee6`) | `test_with_lab_mode_off_a_stuck_response_is_looked_at_once_per_timeout` (one warning over three cycles) | — | Fixed |

Found while verifying:

| Finding | Fix (commit) | Regression test (fails on the old code) | Status |
|---|---|---|---|
| **ADIS-P4-015** LOW. Operator command results and JSON log lines shared stdout at INFO, so `list` and `show` could not be piped | Commands log to stderr; the worker still logs to stdout (`c386ff3`) | `test_cli.py` (new: the operator CLI had no test), running the real commands as processes: one JSON document on stdout, a viewer's approval refused (exit 1, audited), approval and cancellation | Fixed |
| **ADIS-P4-016** LOW. `adis_response_status` kept the last count of a status that emptied (seen on the live worker: one response "pending" after it ran) | Every status set each cycle, 0 when absent (`daa0521`) | `test_the_status_gauge_follows_responses_out_of_a_status` | Fixed |

## 4. Non-negotiable invariants

| Invariant | Evidence | Result |
|---|---|---|
| `DRY_RUN=true` → zero external mutation | `test_dry_run_simulates_and_never_calls_the_lab`, `test_dry_run_switched_on_blocks_a_real_rollback`, `test_external_notifications_never_leave_in_dry_run`, the full-chain response run (8 responses, none executed) | PASS |
| `LAB_MODE=false` → zero high-impact lab mutation | `test_a_single_closed_gate_cancels_without_touching_the_lab[lab mode off]`, `test_the_default_configuration_denies_on_five_gates` | PASS |
| Target not allowlisted → zero mutation | `…[target not allowlisted]`, the controller's own inventory (`test_only_inventory_targets_exist`) | PASS |
| Approval missing → zero mutation when required | `test_without_an_approval_nothing_runs`, `test_an_action_no_longer_automatic_never_runs_without_a_human`, E2E (nothing applied before the approval) | PASS |
| Unauthorized caller → zero mutation | `test_unauthorized_operators_cannot_approve`, `test_a_revoked_approver_no_longer_counts`, the CLI refusal | PASS |
| Action disabled → zero mutation, also after approval | `…[action disabled]`, `test_disabling_an_action_stops_responses_already_approved`, `test_an_action_disabled_while_executing_is_not_retried` | PASS |
| Duplicate delivery → one logical execution | `test_repeated_cycles_create_one_response[1,2,10]`, `test_concurrent_engines_apply_an_approved_action_once`, `test_concurrent_workers_never_place_two_controls_of_one_kind`, E2E with three redeliveries | PASS |
| Verification failure → not successful | `test_a_failed_verification_is_compensated_never_successful`, `test_a_failed_verification_is_never_reported_as_success` | PASS |
| Rollback failure → not `rolled_back` | `test_a_rollback_that_fails_is_reported_as_failed`, `test_a_rollback_whose_restore_is_not_observed_is_not_rolled_back` | PASS |
| All high-impact events auditable | `test_a_full_lab_response_is_traceable_from_the_security_event_to_its_rollback`, the E2E trail (ten entries, one trace id), `test_denials_failures_and_expiry_are_audited` | PASS |

## 5. Full verification

Final run at ``daa0521` (the last code change; only documentation follows it)`, the repository's own commands, services required:

| Check | Result |
|---|---|
| `ruff check .` | PASS |
| `ruff format --check .` | PASS (569 files) |
| `mypy` (strict) | PASS (524 source files) |
| `pip check` | PASS |
| Unit (`tests/unit`) | 4,221 passed, 0 failed, 2 skipped (audit: 4,199 passed, 1 failed) |
| Integration (`tests/integration -m "not storage"`, PostgreSQL 17, Kafka, Redis) | 333 passed, 0 failed, 3 skipped, 10 deselected (audit: 319 passed) |
| End-to-end (`TEST_E2E=1 tests/e2e`: Phase 1 verification, Phase 2 resilience, Phase 3 pipeline and outages, full chain from HTTP with and without the response engine, Phase 4 pipeline and outages) | 15 passed, 0 failed, 0 skipped (audit: 10, none of them Phase 4) |
| Supabase image, `tests/integration/database` and `tests/integration/response_engine`, direct | 263 passed, 0 failed (audit: 248 passed, 1 failed) |
| Supabase image, the same through the transaction-pooler code path | 263 passed, 0 failed (audit: 248 passed, 1 failed) |

Skips: the two unit skips are Windows-only (ACLs, DPAPI). The three integration skips are
the Supabase role tests on plain PostgreSQL, which run (and pass) on the Supabase image.
The ten deselected tests are the Storage suite (marked `storage`; `scripts/storage_test.py`
runs it against the Storage harness). It was not run, because no Phase 4 change touches
Storage.

Regression of the earlier phases: Phase 1, 2 and 3 tests pass in the runs above, including
the end-to-end outage tests. Threat creation, policy recommendations, shadow DQN decisions
and eligibility verdicts are unchanged: the immune engine's code was not modified by the
fixes.

## 6. End-to-end and runtime evidence

- **Full lab path** (`test_phase4_end_to_end_from_a_final_anomaly_to_a_verified_rollback`).
  The real immune engine consumes one final anomaly delivered three times on
  `adis.anomalies`. The result:
  - one decision (`block`), one eligibility verdict and one response;
  - the response waits for a human, and nothing is applied before the approval;
  - after the approval, the control is applied once in the simulated lab and verified;
  - an operator rollback removes it, and the removal is verified;
  - ten audit entries, from `response.requested` to `rollback.succeeded`, carry one trace
    id, the decision and the threat;
  - the lineage reaches the security event, and nothing is published on `adis.responses`.
- **PostgreSQL stopped between the lab mutation and the status update**
  (`test_a_database_outage_after_the_lab_mutation_never_applies_twice`). The worker's
  cycle fails on the outage, and it backs off; at least one database retry is recorded.
  After the restart, reconciliation finds the control by its execution id and verifies it.
  The response is `successful` with `reconciled: true`, the lab was applied exactly once,
  and the trail has one `execution.started` and one `execution.succeeded`.
- **Worker killed inside the lab call**
  (`test_a_worker_killed_mid_execution_never_applies_twice`). The claim and the pre-state
  were committed and nothing was applied. A new worker reconciles and places exactly one
  control; `apply_attempts` is 2.
- **Kafka stopped** (`test_the_response_engine_needs_no_kafka`): with the broker down, a
  response completes. The intake reads PostgreSQL (OD-33).
- **From HTTP** (`test_http_events_become_audited_dry_run_responses`). Eight failed logins
  were posted through the real API, normalizer, feature generator, fusion and immune engine:
  - eight decisions: three `alert`, three `rate_limit`, two `block`;
  - eight dry-run responses: the three alerts completed, the five containments were
    cancelled by the default configuration (`action_disabled`; lab mode and allowlist
    failed too) and never executed;
  - every response and audit entry carries the HTTP request's trace id.
- **Live worker and CLI** (local PostgreSQL 16, lab mode, `DRY_RUN=false`, INFO logging):
  - the worker came up ready (`/health`, `/ready` with `dry_run: false, lab_mode: true`,
    `/metrics`), completed an alert and held a block for approval;
  - a viewer's `approve` exited 1, and the refusal was audited;
  - an analyst's `approve` led the worker to apply the block, which the lab state file
    showed;
  - `rollback` emptied the lab state file; `show` reported `rolled_back` and the rollback
    verification `verified`, with the eleven-entry audit trail and each actor;
  - SIGTERM stopped the worker cleanly, with no error logged.

## 7. Limits

- **No real lab.** The simulated controller is the only one. No isolated lab network
  exists, so no control has been applied to a real host; a real controller must implement
  the same protocol and inherits every gate.
- **Container image not built here.** The Dockerfile installs torch from
  `download.pytorch.org`, which this environment cannot reach. The compose service was
  validated (`docker compose config`), and the same command ran natively (§6).
- **Hosted Supabase not exercised for Phase 4.** The Supabase image covers roles, grants,
  RLS and the audit triggers locally in both pooler modes.
- **Storage suite not run.** Phase 4 does not touch Storage.
- **Operator identity** is configuration until Phase 5 binds actors to Supabase Auth.
  **Monitoring requests** have no consumer yet. **Responses are not on Kafka** (OD-35).
  **Retention** has no job (OD-15). Open owner decisions: OD-36 (calibration retirement
  and pending responses) and OD-37 (who may undo an isolation).

## 8. Decision

| Question | Answer |
|---|---|
| Critical remaining | 0 |
| High remaining | 0 |
| DRY_RUN | PASS |
| LAB_MODE | PASS |
| Allowlist | PASS |
| Approval | PASS |
| Idempotency | PASS |
| Rollback | PASS |
| Audit | PASS |
| Phase 4 E2E | PASS |
| Phase 3 regression | PASS |
| Ruff | PASS |
| Mypy | PASS |
| **Phase 4 complete?** | **YES** |
| **Ready for Phase 5?** | **YES**, with the limits of §7 carried forward; Phase 5 has not been started |
