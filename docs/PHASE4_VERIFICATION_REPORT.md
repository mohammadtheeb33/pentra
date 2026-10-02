# Phase 4 verification report

**Date:** 2026-10-02 · **Scope:** response execution: recommendation hand-off (OD-33),
response engine, dry-run executor, lab allowlist (OD-6), action audit
([RESPONSE_ENGINE.md](RESPONSE_ENGINE.md), [EXECUTION_ELIGIBILITY.md](EXECUTION_ELIGIBILITY.md)).

**Verdict: PASS, with the limits in §5.** Steps 4.0-4.5 were implemented in commit
`1830bec`. This verification found one runtime defect and three gaps in coverage and
operation, and fixed all four (§2).

## 1. Environment

| Component | Version |
|---|---|
| Python | 3.12 (`.venv`, the workspace installed editable with the dev group) |
| Kafka | `apache/kafka:3.9.1` (compose profile `test`) |
| PostgreSQL | `postgres:17-alpine` (`postgres-test`) |
| Supabase Postgres | `supabase/postgres:17.6.1.177` (`supabase-db-test`), session and transaction-pooler modes |
| Redis | `redis:7.4-alpine` (compose) |

Every service run used `ADIS_REQUIRE_SERVICES=1`, so a missing service fails instead of
skipping.

## 2. Findings and fixes

| # | Finding | Severity | Fix |
|---|---|---|---|
| 1 | `ResponseService.run` logged its cycle summary with `extra={"created": ...}`. `created` is a reserved `LogRecord` attribute, so `logging` raises `KeyError` on every cycle that did work while INFO is enabled (the default), and the worker stops. The integration tests did not catch it because they log below INFO; the existing static test `tests/unit/observability/test_log_extra_keys.py` did (it failed on `1830bec`). | High | The key was renamed to `responses_created` (`apps/response_engine/service.py`). A real process was run against a migrated database: `/health`, `/ready` and `/metrics` answered, with `adis_response_dry_run 1` and `adis_response_lab_mode 0`. |
| 2 | No test ran the response engine together with the stages before it: `tests/e2e/test_full_chain.py` stopped at the recommendation. | Medium | `running_chain(..., responses=True)` adds the response engine. The new test `test_recommendations_become_audited_dry_run_responses_without_any_mutation` is described in §3. |
| 3 | `tests/integration/database/test_supabase_roles.py` lists the `adis` tables explicitly, and the ten Phase 4 tables were missing. On the Supabase image the RLS test failed, and the privilege test never checked `audit_log`, `response_actions` and the rest. | Medium (gap in a security test) | The ten tables were added to both lists. Both tests pass: the API roles hold no privilege on them, and RLS is enabled on every table. |
| 4 | The worker was not deployable like the other workers: no compose service, Prometheus job, Grafana row or Makefile target. RESPONSE_ENGINE §9-10 were placeholders, and the status file still read "Not started". | Low | Added compose `response-engine` (port 9109, health check), Prometheus `adis-response-engine`, a Grafana "Response engine" row (5 panels, bound to exported metrics by `test_monitoring_config.py`), and `make response-engine` / `make immune-engine`. Updated the documentation. |

A lint finding (ASYNC110 in `tests/integration/response_engine/test_worker.py`) was fixed
as well.

## 3. The chain end to end

HTTP → API → Kafka → normalizer → PostgreSQL → feature generator → fusion → `adis.anomalies`
→ immune engine → `policy_decisions` + `execution_eligibility` → response engine. Eight
failed logins of the established host, on the central defaults (no `.env`, every
`RESPONSE_*` safety variable unset):

| Decision | Responses | Status | Reason |
|---|---:|---|---|
| `alert` | 3 | `successful` | — |
| `rate_limit` | 3 | `cancelled` | `action_disabled` |
| `block` | 2 | `cancelled` | `action_disabled` |

What the test asserts:

- exactly one response per actionable decision, and none for `no_action`;
- the response is `dry_run`, outside lab mode, and no high-impact effect appears in any
  `execution_result`;
- every active decision is ineligible with `DETECTION_NOT_CALIBRATED`;
- one defensive event and one alert per response, carrying the HTTP request's trace id;
- every response is audited with that trace id, and `safety_gate.denied` is recorded for
  exactly the active responses;
- nothing is published on `adis.threats` or `adis.responses`.

**Mutation:** with every action enabled (`RESPONSE_ENABLED_ACTIONS` lists all six), the
test fails because the active responses are now cancelled as `not_eligible`. The
eligibility gate still blocks them, and the test notices that the first line of defense
changed.

## 4. Results

| Check | Result |
|---|---|
| `ruff check .`, `ruff format --check .` | ✅ clean |
| `mypy` (strict, 522 files) | ✅ no issues |
| Unit tests | ✅ 4,200 passed, 2 skipped (Windows-only) |
| Integration, PostgreSQL 17 (`-m "not storage"`) | ✅ 319 passed, 3 skipped (Supabase roles, absent in plain PostgreSQL) |
| Integration `database` + `response_engine`, Supabase image, session mode | ✅ 249 passed |
| The same, `DB_TRANSACTION_POOLER=true` | ✅ 249 passed |
| End to end (`TEST_E2E=1`, all of `tests/e2e`, including the outage tests that stop and restart containers) | ✅ 11 passed |
| Storage fidelity (`scripts/storage_test.py`, disposable Supabase Storage) | ✅ 10 passed |
| `docker compose config -q` | ✅ |
| Worker process smoke test (`python -m apps.response_engine run`, `list`) | ✅ |

Phase 4 test inventory: [RESPONSE_ENGINE.md §9](RESPONSE_ENGINE.md#9-tests).

## 5. Not verified, and limits

- **Hosted Supabase:** the Phase 4 migrations (`a7d3c9e1f2b4`, `b8e1f4c2d7a9`) were not
  applied to the hosted project in this verification.
- **No real lab.** Only `SimulatedLabController` exists. Every high-impact path
  (execution, verification, rollback, reconciliation) is tested against it, but nothing
  has acted on a real, isolated network (OD-6 is partly resolved).
- **Learned recommendations are not executed.** The engine reads authoritative rule
  decisions only (OD-32).
- **Response accuracy** is not measured: there is no labelled data, so no calibration is
  approved by default and no active response is eligible (by design).
- **Throughput:** not measured for Phase 4. The engine polls once per second and handles
  up to `RESPONSE_ENGINE_BATCH_SIZE` responses per step.
- **CI:** these results come from a local container, not from a GitHub Actions run.
