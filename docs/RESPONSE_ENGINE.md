# Response engine (Phase 4)

`python -m apps.response_engine run` turns Phase 3's authoritative recommendations into
**controlled, verified and audited responses**:

```text
adis.policy_decisions (rule, authoritative) + adis.execution_eligibility
  → intake          one response per actionable decision (idempotent)
  → validate        known action, canonical target, Phase 3 contract
  → plan            fixed effects per action (code-defined registry)
  → safe effects    defensive event, alert, operator notification, monitoring request
  → safety gate     enabled · eligible · fresh · authorized · approved · lab mode ·
                    allowlisted · preconditions · idempotency · DRY_RUN
  → execute         simulated lab controller only (adapters need a gate-issued permit)
  → verify          observed lab state, never the adapter's return value
  → rollback        captured pre-state, verified restore
  → audit           append-only adis.audit_log for every step and every denial
```

It **never decides**: it does not re-run detection, clustering, the rule policy or the DQN,
and it never reads a shadow DQN decision. It never changes a Phase 3 row
(`policy_decisions` is append-only). Its default configuration cannot change anything
outside ADIS's own database.

This document is the Phase 4 architecture note (preflight, step 4.0) and the runtime
guide. The interlock it relies on is described in
[EXECUTION_ELIGIBILITY.md](EXECUTION_ELIGIBILITY.md). Phase 4 was audited on 2026-10-02
([PHASE_4_AUDIT.md](PHASE_4_AUDIT.md), 14 findings) and every finding was fixed and
verified ([PHASE_4_FIX_VERIFICATION.md](PHASE_4_FIX_VERIFICATION.md)); this document
describes the fixed behavior.

## 1. Responsibilities

| Phase 4 does | Phase 4 never does |
|---|---|
| Validate, authorize, plan, execute safely, verify, roll back, audit | Make a fresh decision (rule, DQN), re-score, re-cluster |
| Read authoritative rule decisions and their eligibility verdicts | Read shadow DQN decisions, Kafka payloads or operator-supplied action names |
| Mutate the simulated lab controller, only through the central gate | Run commands, open sockets, start containers, reach arbitrary hosts |
| Write its own tables (responses, approvals, alerts, …, audit) | Update or delete any Phase 1–3 row |

## 2. Input contract (Phase 3 → Phase 4)

The authoritative input is a row of `adis.policy_decisions` with `policy_type = 'rule'`
and `role = 'authoritative'` (CHECK-coupled), plus its `adis.execution_eligibility` row,
which the immune engine writes in the same transaction.

| Field | Source | Use |
|---|---|---|
| `id` (decision id) | `policy_decisions.id`, `uuid5(anomaly_result_id/rule/policy_version)` | Response identity and idempotency |
| `anomaly_result_id`, `threat_id` | `policy_decisions` | Lineage; threat status precondition |
| `host_id` | `policy_decisions` (from the canonical event) | The target (`host`) |
| `decision` | one of the seven Phase 3 decisions | The action; resolved only through the registry (§3) |
| `policy_version`, `reason_codes`, `state` | `policy_decisions` | Recorded with the response; shown in alerts |
| `observed_at` | `policy_decisions` | Staleness of the recommendation |
| `execution` | always `recommendation_only` (CHECK) | Contract check |
| `trace_id` | `policy_decisions` (from the HTTP request) | Propagated to every response record and log |
| `eligible`, `blockers`, `calibration_id` | `execution_eligibility` | The eligibility gate for active responses |

**Hand-off (OD-33, decided 2026-10-02): PostgreSQL intake, not Kafka.** The engine polls
for authoritative actionable decisions without a response (anti-join, partial index
`ix_policy_decisions_actionable`). Reasons:

1. PostgreSQL is the source of truth, and the engine would have to re-read the stored row
   to trust any event anyway; an event would only be a wake-up signal.
2. `policy_decisions` is append-only, so a published marker would need a new outbox table
   and a relay in the immune engine (Phase 3 code) for no gain in safety.
3. No duplicate-delivery class of bugs on intake: the unique response per
   `(decision_id, generation)` makes the scan idempotent and restart-safe; a Kafka
   outage cannot delay, lose or duplicate responses.

Cost: up to one poll interval of latency (`RESPONSE_ENGINE_POLL_INTERVAL_SECONDS`, 1 s)
and one indexed query per poll. Publishing response events to `adis.responses` for the
dashboard is deferred to Phase 6 (API and dashboard) with its consumer (OD-35).

`no_action` decisions get no response (nothing to do; the decision itself is the record).
A decision recorded before the eligibility interlock existed has no verdict and is treated
as not eligible (`NO_ELIGIBILITY_RECORD`).

## 3. Action domain and plans

The action domain is Phase 3's `Decision` (`packages/response/contracts.py`); Phase 4 adds
no action and no alias. `ActionType` is the typed subset without `no_action`, and a test
binds it to `DECISIONS`. Each action has a **fixed plan** of effects in
`packages/execution/plans.py`; no string from input is ever resolved to code except
through this registry.

| Action | Effects, in order | Impact | Reversibility |
|---|---|---|---|
| `monitor` | `log_event`, `increase_monitoring` | safe | not applicable |
| `alert` | `log_event`, `create_alert`, `notify_operator` | safe | not applicable |
| `rate_limit` | `log_event`, `create_alert`, `notify_operator`, **`rate_limit`** | high | reversible |
| `deploy_honeypot` | `log_event`, `create_alert`, `notify_operator`, **`deploy_honeypot`** | high | partially reversible |
| `block` | `log_event`, `create_alert`, `notify_operator`, **`block`** | high | reversible |
| `isolate` | `log_event`, `create_alert`, `notify_operator`, **`isolate`** | high | partially reversible |

- **Safe effects** write ADIS's own records only. They run for every response, in every
  mode (they *are* the dry-run output), in the same database transaction as the response's
  state change, so they happen exactly once. Operators are told about a containment
  recommendation even when it can never run (the alert says why).
- **The gated effect** (bold) is the only one that can mutate anything outside ADIS. The
  high-impact set equals `packages.response.ACTIVE_RESPONSES` (tested).
- Parameters come from configuration, never from the decision or an operator:
  `RESPONSE_RATE_LIMIT_PER_MINUTE`, `RESPONSE_BLOCK_DURATION_SECONDS` (block scope:
  inbound, temporary), isolation mode `network_quarantine` (only lab management traffic
  passes), and `RESPONSE_HONEYPOT_TEMPLATE` from a fixed list of approved templates.
- **Reversibility.** Rate limits and blocks are removed exactly. Isolation and honeypots
  are *partially* reversible: the lab state is restored, but connections dropped during
  isolation and attacker interactions with a decoy are not undone.

## 4. Response states

One authoritative state model (`packages/execution/states.py`); any other transition
raises `InvalidTransitionError`.

```mermaid
stateDiagram-v2
    [*] --> recommended
    recommended --> executing: safe action / automatic and allowed
    recommended --> pending_approval: human approval required
    recommended --> approved: automatic high-impact (rate_limit only)
    recommended --> cancelled: denied by a gate
    recommended --> failed: invalid or integrity failure
    pending_approval --> approved: operator approves
    pending_approval --> cancelled: rejected · expired · cancelled
    approved --> executing: gates pass at execution
    approved --> cancelled: gate denied · approval expired or now required · cancelled
    executing --> successful: executed and verified (or simulated)
    executing --> failed: permanent failure · attempts exhausted · gate denied on retry
    executing --> rolling_back: verification failed or partial effect
    successful --> rollback_pending: operator requests rollback
    failed --> rollback_pending: operator requests rollback
    rollback_pending --> rolling_back
    rollback_pending --> rollback_failed: rollback gate denied
    rolling_back --> rolled_back: restore verified
    rolling_back --> rollback_failed
    rollback_failed --> rollback_pending: emergency retry (admin)
```

`cancelled` and `rolled_back` are final. The database enforces the same machine
(trigger `guard_response_transition`, ADIS-P45-009): a response's identity never changes,
a status change must be one of these transitions, final responses refuse every update,
and once execution is over its record (start, approval, execution and verification
results) is frozen, so no writer can turn a failed verification into a success that
immune memory would learn. `status_reason` (bounded vocabulary) says why a
response was cancelled, failed or rolled back. A permanent error while processing one
response (a notification provider refusing a message, a lab controller refusing a
target) fails that response (`execution_failed`, audited with the error's category); the
worker carries on with the others.

## 5. Safety architecture

### 5.1 Defaults

| Setting | Default | Effect |
|---|---|---|
| `DRY_RUN` | `true` | No mutation outside ADIS's database, ever |
| `RESPONSE_LAB_MODE` | `false` (refused in production) | No high-impact effect may run |
| `RESPONSE_LAB_TARGETS` | empty (no wildcards accepted) | No target is allowlisted |
| `RESPONSE_ENABLED_ACTIONS` | `monitor,alert` | High-impact actions are disabled |
| `RESPONSE_AUTOMATIC_ACTIONS` | `monitor,alert` | Every other enabled action needs a human (`human_required`). Enabled safe actions must be listed (they never wait for a human) |
| `RESPONSE_OPERATORS` | empty | Nobody can approve |

A fresh deployment cannot modify a target: five independent defaults each deny it.

### 5.2 The central gate

`packages/execution/safety.py::evaluate` is the only place that decides whether an effect
may mutate something outside ADIS. It takes the facts (configuration, the eligibility
verdict, the approval, authorization, preconditions) and returns a `GateReport`: the gates
that passed and failed, and one outcome:

- `deny` — any applicable gate failed (the response is cancelled, or the rollback fails,
  with every failed gate recorded and audited as `safety_gate.denied`);
- `await_approval` — everything passes except a missing human approval;
- `simulate` — everything passes and `DRY_RUN` (or the response's own dry-run flag) is set:
  the effect is recorded as `simulated` and no adapter is called;
- `execute` — every gate passed.

The approval mode the gate applies is the **governing** one
(`governing_approval_mode`): the stricter of the mode recorded when the response was
created and the mode configured now. Disabling an action is therefore a kill switch for
responses already admitted or approved, and withdrawing an action's automatic approval
applies to responses approved automatically (they are cancelled with `approval_required`:
an approved response cannot wait again); a looser configuration never removes a
requirement a response was created under. The governing mode is written to the response
and stated in every gate report.

| Gate | Applies to | Passes when |
|---|---|---|
| `action_enabled` | every response | the governing approval mode is not `disabled` |
| `target_valid` | every response | the target is a canonical host id |
| `eligibility` | high impact | the decision's eligibility verdict is `eligible` |
| `fresh_recommendation` | high impact, at admission | `observed_at` is at most `RESPONSE_DECISION_MAX_AGE_SECONDS` old |
| `preconditions` | high impact | the threat (if any) is `open`/`investigating`; no other live control of the same action on the target (claims of one action on one target are serialized, so concurrent workers see each other); the lab knows the target (at execution) |
| `lab_mode` | high impact | `RESPONSE_LAB_MODE=true` |
| `target_allowlisted` | high impact | the target is listed in `RESPONSE_LAB_TARGETS` |
| `authorized` | every response | the acting principal holds the permission (§5.4) |
| `approval` | high impact | not required (governing mode `automatic`), or approved and within `RESPONSE_APPROVAL_TTL_SECONDS` |
| `idempotency` | every mutation | this worker won the claim on the response (compare-and-set) |
| `dry_run` | every mutation | `DRY_RUN=false` and the response was not created in dry-run |

**DRY_RUN is enforced centrally, not by each action.** Adapters' mutating methods take a
`MutationPermit` that only `issue_permit` can create, and only for an `execute` outcome.
The permit names the response, action, target, execution id and purpose (apply or
rollback); adapters refuse a missing or mismatching permit. A static test checks that no
module outside `packages/execution/safety.py` touches the permit's construction token and
that only the engine calls adapter mutations.

### 5.3 Approval

- Approval modes: `automatic`, `human_required` (the default for every enabled action not
  listed as automatic), `disabled`. `block`, `isolate` and `deploy_honeypot` can never be
  automatic (refused at start-up); `rate_limit` may be, explicitly.
- `adis.response_approvals` records one decision per response (UNIQUE): approver,
  approver role, `approved`/`rejected`, reason, timestamp and the configuration version.
  The response row is locked during the decision, so two operators cannot both decide.
- Refused: self-approval (approver = requester), approval by a principal without the
  permission, approval of a response that is not `pending_approval` (already decided,
  cancelled, expired), approval after `expires_at` (the response is expired instead).
- At execution the approver must still hold the permission (a revoked operator's approval
  no longer counts) and the approval must be younger than the TTL.
- Operator commands take their time from the database, like every deadline of the engine:
  the approval window, `approved_at`, `completed_at` and `acknowledged_at` never depend on
  the clock of the host running the command.

### 5.4 Authorization (`packages/security/authorization.py`)

Operators are configured in `RESPONSE_OPERATORS` (JSON `{"actor": "role"}`) until Phase 6
binds actors to Supabase Auth identities. The operator CLI records the `--actor` it is
given: anyone who can run it already holds the database credentials, so this is an
accountability and policy-enforcement point, not authentication.

| Permission | viewer | analyst | admin | system (`system:response-engine`) |
|---|:-:|:-:|:-:|:-:|
| `responses:read` | ✓ | ✓ | ✓ | ✓ |
| `responses:approve` (rate_limit, block, deploy_honeypot) | | ✓ | ✓ | |
| `responses:approve_isolation` | | | ✓ | |
| `responses:reject`, `responses:cancel` | | ✓ | ✓ | cancel only (gates, expiry) |
| `responses:rollback` | | ✓ | ✓ | ✓ (compensating rollback after failed verification) |
| `responses:emergency_rollback` (retry a failed rollback) | | | ✓ | |
| `responses:execute` | | | | ✓ |
| `alerts:acknowledge` | | ✓ | ✓ | |

Operators never execute directly: only the worker holds the lab controller, and it acts on
recorded decisions. A refused operator command is audited (`authorization.denied`).

### 5.5 Targets and the lab

- The target is the decision's `host_id` (`target_type = 'host'`), validated with the
  canonical host pattern. The allowlist (`RESPONSE_LAB_TARGETS`) is a list of exact host
  ids: no wildcard, pattern, range or subnet is accepted, and it is checked in one place
  (the gate).
- The only lab controller is `SimulatedLabController` (`apps/response_engine/lab.py`): a
  model of a lab host's network controls, persisted atomically to
  `RESPONSE_LAB_STATE_PATH` (required with lab mode). It runs no command, opens no
  socket and starts no container. A real lab controller would implement the same protocol
  and inherit every gate.
- What the controls mean in the lab: `rate_limit` caps new inbound connections per minute;
  `block` denies new inbound connections for a bounded duration; `isolate` puts the host in
  network quarantine (lab management traffic only); `deploy_honeypot` starts a decoy from a
  predefined template next to the host.

## 6. Execution, verification and recovery

- **Idempotency.** `response_id = uuid5(decision_id/generation)`;
  `idempotency_key = sha256(decision_id | action | target | generation)` (UNIQUE); the lab
  control's execution id is derived from the response id, and the controller's `apply` and
  `remove` are idempotent on it. A duplicate scan, a retry or a second worker finds the
  existing response.
- **Claims.** Every step that may mutate first moves the response with a compare-and-set
  on `(status, attempts)` and increments `attempts`, which acts as a fencing token: a
  worker whose claim was taken over cannot record a result. An execution claim (and a
  reconciliation retry) also holds a transaction-scoped advisory lock on the target and
  action while it reads its preconditions, so two workers can never both place a control
  of one action on one target.
- **Order.** Claim (`executing`, pre-state captured, audited, committed) → apply with a
  fresh permit → verify against the controller's observed state → record (`successful`,
  or `rolling_back` when verification fails). Success is never recorded from the
  adapter's return value alone.
- **Transient failures** leave the response `executing`; reconciliation retries it after
  `RESPONSE_EXECUTION_TIMEOUT_SECONDS`, up to `RESPONSE_MAX_ATTEMPTS`, re-evaluating every
  gate (a gate that now fails ends it as `failed`, with that gate's reason, for example
  `action_disabled` or `safety_gate_denied`).
- **Reconciliation** inspects responses stuck in `executing` or `rolling_back` and compares
  them with the controller by execution id, so a crash between the mutation and the
  database update never mutates twice (§7.3). A retry re-applies the gate with the
  configuration in force (an action disabled meanwhile fails it, `action_disabled`). With
  lab mode off nothing can be reconciled: the response is left as it is, warned about once
  per execution timeout. `RESPONSE_EXECUTION_TIMEOUT_SECONDS` must be at least four times
  `RESPONSE_ADAPTER_TIMEOUT_SECONDS` (one step's lab calls), so reconciliation never takes
  over a step whose lab calls are still running.

## 7. Rollback

### 7.1 Plans

| Action | Pre-state captured | Rollback | Verified when |
|---|---|---|---|
| `rate_limit` | the target's rate-limit controls | remove this response's control | this response's control is neither recorded nor in force |
| `block` | the target's block controls | remove this response's control | as for `rate_limit` |
| `isolate` | the target's isolation state | remove this response's quarantine | as for `rate_limit` (connections dropped meanwhile are not restored) |
| `deploy_honeypot` | the target's decoys | tear down this response's decoy | as for `rate_limit` (captured interactions are kept) |
| `monitor`, `alert` | — | not applicable (internal records) | — |

A rollback undoes this response's change, and only that. Other controls of the action on
the target may have been placed or may have lapsed since the pre-state was captured (a
temporary block expires, and another response may then block again): they belong to other
responses, are never removed by this rollback and do not decide whether it happened. They
are recorded as evidence with the result (`pre_state`, `added_since`, `lapsed_since`).

### 7.2 Triggers and authority

- **Automatic (compensating):** only when execution verification fails or the adapter
  reports a partial effect. Successful actions are never rolled back automatically.
- **Operator:** `rollback` (analyst, admin) on `successful` or `failed`; retry of a
  `rollback_failed` response needs `responses:emergency_rollback` (admin).
- A rollback is an external mutation: it passes the same gate (`DRY_RUN=false`, lab mode,
  allowlist, authorization). Dry-run responses changed nothing and are never rolled back.
- `rolled_back` is recorded only after the restore is verified; otherwise
  `rollback_failed`, with the observed state as evidence.

### 7.3 Crash analysis

| Crash point | Persisted state | Recovery |
|---|---|---|
| Before execution | `approved` | Executed normally on restart (gates re-evaluated) |
| After the mutation, before the status update | `executing`, control present | Reconciliation finds the control by execution id and verifies it: no second apply |
| After the update, before verification | `executing` with a result | Reconciliation verifies |
| During rollback | `rolling_back`, control present or absent | Reconciliation removes it (idempotent) and verifies the restore |
| After rollback, before the status update | `rolling_back`, control absent | Reconciliation verifies the restore and records `rolled_back` |

## 8. Audit trail

`adis.audit_log` (`packages/security/audit.py`, `AuditRepository`) is the persistent
accountability record of the response system. It answers who requested an action, which
decision and threat caused it, what was proposed, whether it was dry-run, whether approval
was required and who decided, the target, what was executed and verified, any rollback,
the final result, and the configuration version that governed it.

- **Events:** `response.requested`, `response.validated`, `response.invalid`,
  `approval.requested`, `approval.approved`, `approval.rejected`, `approval.expired`,
  `response.cancelled`, `safety_gate.denied`, `execution.started`, `execution.simulated`,
  `execution.succeeded`, `execution.failed`, `verification.succeeded`,
  `verification.failed`, `rollback.requested`, `rollback.started`, `rollback.succeeded`,
  `rollback.failed`, `authorization.denied`, `alert.acknowledged`, `config.loaded`,
  `config.changed`. Immune memory writes its own events to the same log
  (resource type `immune_memory`, [IMMUNE_MEMORY.md](IMMUNE_MEMORY.md) §8).
- Each row records the actor (type and id), the resource, the trace, threat, decision and
  response ids, the state before and after, bounded redacted metadata and the
  configuration version. Entries are written in the same transaction as the change they
  describe, so a committed change always has its entry.
- **Append-only:** the repository exposes append and read only; triggers refuse `UPDATE`,
  and refuse `DELETE`/`TRUNCATE` unless the session sets `adis.audit_retention = 'on'`
  (the retention hook). The table owner can still disable triggers: this is protection
  against application code and mistakes, not cryptographic immutability.
- **Redaction:** metadata passes through the shared redaction (keys and values) and is
  bounded; no tokens, passwords, keys or authorization headers are stored.
- **Retention:** no legal requirement is assumed. `RESPONSE_AUDIT_RETENTION_DAYS` (365)
  documents the intended period; no deletion job exists yet (OD-15).

**Three kinds of records.** Application logs (JSON lines) are operational and ephemeral.
`defensive_events` (the `log_event` effect) is the security journal per host: what ADIS
observed and how it responded, for analysts. `audit_log` is accountability: every
decision and state change of the response system, with its actor.

## 9. Tests

| Suite | What it proves |
|---|---|
| `tests/unit/execution` | The state machine (every one of the 121 status pairs), the action registry bound to Phase 3's domain, identities, the error taxonomy, every gate denying alone, permits only from `execute`, the governing approval mode, and static guarantees: only the gate refers to the permit token, only the engine calls `issue_permit` and adapter mutations, and the engine imports no remote-execution capability |
| `tests/unit/response_engine` | The simulated lab (idempotent apply and remove, permits, inventory, restart), the log provider, and the settings: safe defaults, exact-id allowlist, never-automatic actions, safe actions automatic or disabled, the execution timeout against the adapter timeout, configuration fingerprint |
| `tests/unit/security` | Roles and permissions, principals, self-approval, redaction and bounds of audit entries |
| `tests/unit/observability/test_monitoring_config.py` | The dashboard's response panels use exported metrics; Prometheus scrapes port 9109 |
| `tests/integration/response_engine` (PostgreSQL 17 and the Supabase image) | Intake from real Phase 3 decisions, idempotency over 1/2/10 cycles and concurrent engines, every safe effect, each gate alone, approvals (authorization, self-approval, races, expiry, revocation), the configuration in force governing admitted responses, concurrent workers and conflicting controls, rollback of every action, compensation, crash recovery at all five points, the audit trail (append-only, redaction, lineage, concurrency), the worker at production log level, the operator CLI run as real processes (one JSON result on stdout, refusals audited) |
| `tests/e2e/test_phase4_pipeline.py` | Real immune engine and response worker: a final anomaly delivered three times becomes one decision and one response, approved, executed in the lab once, verified and rolled back, under one trace id; PostgreSQL stopped between the lab mutation and the status update; the worker killed inside the lab call; Kafka stopped |
| `tests/e2e/test_full_chain.py::test_http_events_become_audited_dry_run_responses` | Events posted over HTTP through the real API, normalizer, feature generator, fusion and immune engine become one dry-run response per actionable decision; the default configuration denies containment; the request's trace id reaches every response and audit entry |

Every mutation in every test is against the simulated controller, in memory or in a
temporary file: nothing outside the test database, broker and temporary directories
changes.

## 10. Configuration and operation

Every setting is listed in [DEVELOPMENT.md](DEVELOPMENT.md#response-engine-phase-4) and
in `.env.example`. Start-up refuses: lab mode in production or without a state file;
wildcards, patterns or subnets in the allowlist; `block`, `isolate` or `deploy_honeypot`
in `RESPONSE_AUTOMATIC_ACTIONS`; an enabled safe action that is not automatic; an
execution timeout shorter than four adapter timeouts.

```bash
python -m apps.response_engine run                     # the worker (health, metrics: 9109)
python -m apps.response_engine list --status pending_approval
python -m apps.response_engine show <response-id>      # lineage, gate report, audit trail
python -m apps.response_engine approve <response-id> --actor alice --reason "Lab drill 42 reviewed"
python -m apps.response_engine reject <response-id> --actor alice --reason "False positive"
python -m apps.response_engine cancel <response-id> --actor alice --reason "Not needed anymore"
python -m apps.response_engine rollback <response-id> --actor alice --reason "Drill finished"
python -m apps.response_engine ack-alert <alert-id> --actor alice
```

Exit codes: 0 success, 1 refused (authorization, state) or failed, 2 bad configuration.
Commands only record decisions; the worker performs every change after the gate.

- **Compose.** `response-engine` in the `app` profile (`docker compose --profile app up -d
  response-engine`); health on 9109 inside the compose network. Lab mode is not meant for
  that read-only container: the simulated lab's state needs a writable volume.
- **Health.** `/health` (process), `/ready` (a cycle succeeded and the database answers;
  reports `dry_run`, `lab_mode` and `config_version`), `/metrics`.
- **Metrics** (low-cardinality labels only): `adis_response_created_total{action}`,
  `adis_response_transitions_total{action,status}`, `adis_response_effects_total`,
  `adis_response_gate_denials_total{gate}`, `adis_response_verifications_total`,
  `adis_response_reconciled_total`, `adis_response_transient_failures_total`,
  `adis_response_execution_seconds`, `adis_response_cycle_seconds`,
  `adis_response_status{status}`, `adis_response_dry_run`, `adis_response_lab_mode`.
  Prometheus job `adis-response-engine`; the Grafana dashboard has a Phase 4 row.
- **Logs.** One JSON line per state change with `response_id`, `decision_id`,
  `response_action`, `status`, `dry_run`, `approval_mode`, `trace_id`, `host_id` and
  `threat_id`; one cycle summary when a cycle did work.

## 11. Open decisions and limits

- **OD-35 Response events on Kafka.** `adis.responses` stays empty in Phase 4; publishing
  response lifecycle events (an outbox over `audit_log` or `response_actions`) belongs to
  Phase 6 (API and dashboard) with its consumer, the API's WebSocket.
- **OD-36 Calibration retirement and pending responses.** An eligibility verdict is
  immutable, so a calibration retired after a decision does not stop responses that relied
  on it. Retirement does not distinguish "superseded by a newer calibration" from "found
  wrong"; re-checking at execution needs that distinction first.
- **OD-37 Rollback authority for isolation.** Only an admin can approve an isolation, but
  an analyst (`responses:rollback`) can undo it. Whether undoing a quarantine needs the
  same authority is a policy decision.
- **Monitoring requests have no consumer yet.** `increase_monitoring` records the host's
  enhanced observation; nothing in ADIS changes its collection from it (no such mechanism
  exists). The dashboard (Phase 6) is its first reader.
- **Operator identity.** The CLI authenticates nobody beyond the database credentials;
  the worker re-checks every approver against its own `RESPONSE_OPERATORS`. Binding actors
  to Supabase Auth is Phase 6 work.
- **External notification providers.** Only the internal `log` provider exists. An
  external one would be called inside the response's transaction, so a commit failure
  after delivery would deliver again; it should use the deterministic notification id as
  its idempotency key.
- **Alert grouping.** One alert per response; grouping by threat and notification
  suppression are dashboard (Phase 6) and hardening (Phase 7) work.
- **Real lab controller.** Only the simulated controller exists; no isolated lab network
  has been provisioned.
- **Audit retention.** `RESPONSE_AUDIT_RETENTION_DAYS` records the intended period; no
  deletion job exists (OD-15). The order that works is in
  [DATA_MODEL.md](DATA_MODEL.md#retention).
