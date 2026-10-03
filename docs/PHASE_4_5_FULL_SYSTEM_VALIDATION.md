# ADIS Phase 4 + 5 Full System Validation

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

## Stage A summary (at `e32d29c`)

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

### Stage A findings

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

### Stage A evidence (probes at `e32d29c`)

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
