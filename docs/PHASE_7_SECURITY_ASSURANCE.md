# Phase 7, Step 7.5: security, safety, authorization and hardening

Date: 2026-10-05. Plan: [PHASE_7_EVALUATION_PLAN.md](PHASE_7_EVALUATION_PLAN.md) §9.
Scope: defensive review only: code review, safe request mutation and local or disposable
services. Status: **PARTIAL**: every mandatory proof passes and no secret was found, but
four hardening gaps remain open (§10).

## 1. Method

| Kind | Where |
|---|---|
| Existing tests reused (mapped, not duplicated) | `tests/unit/execution`, `tests/unit/security`, `tests/unit/response/test_safety.py`, `tests/integration/response_engine/test_safety_gates.py`, `test_audit.py`, `tests/unit/operator_api/test_auth.py`, `tests/unit/api/*`, `tests/unit/detection/test_artifacts.py`, `tests/unit/autoencoder/test_artifacts.py`, `tests/unit/model_registry/test_storage.py` |
| New tests | `tests/unit/operator_api/test_phase7_auth_matrix.py` (16), `tests/unit/api/test_phase7_input_validation.py` (10), `tests/integration/response_engine/test_phase7_operator_security.py` (4), `tests/unit/detection_evaluation/test_artifact_security.py` (5) |
| New tool | `scripts/phase7_secret_scan.py` (report: `ml/experiments/phase7/security/secret_scan.json`) |
| Probes | SQL against the disposable test database, each inside a rolled-back transaction |

Run on 2026-10-05: the reused and new unit/integration security and safety suites,
**381 passed** in one run (`ml/experiments/phase7/security/safety_suite.xml`), plus the
4 operator-security integration tests and 5 artifact tests: **390 passed, 0 failed,
0 skipped** (PostgreSQL 17 with `ADIS_REQUIRE_SERVICES=1`).

## 2. Authentication (operator API)

| Attack | Result | Test |
|---|---|---|
| No token, a non-Bearer scheme, the token without a scheme, the token in a query string or cookie | 401 | `test_credentials_are_accepted_only_as_a_bearer_header`, `test_http_routes_require_jwt_and_bind_role` |
| Expired, wrong issuer, wrong audience, foreign signing key, unprovisioned subject | refused | `test_invalid_or_unprovisioned_tokens_are_refused` |
| `alg: none`; HS256 signed with the server's public key (algorithm confusion) | refused | auth matrix |
| Missing `exp`, `iat` or `sub`; `nbf` or `iat` in the future; non-UUID subject | refused | auth matrix |
| Unknown or missing `kid`; token over 8 KiB; garbage | refused | auth matrix |
| A forged `role: admin` claim | ignored; the server-side role map decides | `test_verified_subject_gets_only_server_provisioned_viewer_role`, RBAC test |
| WebSocket from a foreign origin, without a token, or with a forged first message | closed 4403 / 4401 | `test_websocket_rejects_untrusted_origin_and_missing_token`, auth matrix |
| Token expiring during a WebSocket session | the stream re-verifies the token every poll and closes with 4401 | code review (`apps/operator_api/app.py`) |

Result: **PASS**. A real Supabase browser session remains **UNVERIFIED** (no hosted
fixture; carried from Phase 6).

## 3. Authorization (RBAC)

Roles are `viewer`, `analyst`, `admin` (no `operator` role exists).

| Capability | viewer | analyst | admin | Unprovisioned | Evidence |
|---|---|---|---|---|---|
| Every read route (12: me, status, overview, events, anomalies, threats, memory, models, agents, responses, response detail, audit) | 200 | 200 | 200 | 401 | `test_every_read_route_needs_a_provisioned_operator` |
| Approve / reject / roll back `block` | 403, audited `authorization.denied` | 200 | 200 | 401 | `test_commands_follow_the_phase4_permissions` |
| Approve `isolate` | 403 | 403 | 200 | 401 | same |
| Second approval of one response | | 409 | 409 | | same |
| Model lifecycle, configuration, memory correction, threat classification | no HTTP route exists; CLI only (database credentials plus `RESPONSE_OPERATORS`; `memory rebuild --apply` requires `memory:correct`) | | | | code review |
| Self-approval, unknown operator, system impersonation | refused | | | | `tests/unit/security` |

Result: **PASS** for every capability that exists. Observation: reads check only that the
subject is provisioned; every role may read the audit journal and model registry (§10).

## 4. Phase 4 safety proofs

| Proof | Result | Evidence (all passed) |
|---|---|---|
| `DRY_RUN=true` → zero real mutation | simulated, lab never called | `test_dry_run_simulates_and_never_calls_the_lab`, `test_dry_run_simulates_and_mints_no_permit`, `test_external_notifications_never_leave_in_dry_run`; Step 7.3: 13 scenarios, every response `dry_run=true` |
| Lab mode off → zero high-impact mutation | denied | `test_each_closed_gate_alone_denies_and_mints_no_permit`, `test_a_single_closed_gate_cancels_without_touching_the_lab`, `test_the_default_configuration_denies_on_five_gates` |
| Target not allowlisted → denied | denied | same parametrized tests; `test_a_target_unknown_to_the_lab_is_refused` |
| Missing approval → denied | waits; nothing runs | `test_without_an_approval_nothing_runs`, `test_a_missing_approval_waits_unless_something_else_denies`, `test_pending_approvals_expire_on_their_own` |
| Unauthorized actor → denied | denied and audited | `test_unauthorized_operators_cannot_approve`, `test_a_revoked_approver_no_longer_counts`, `test_self_approval_is_refused`, the HTTP matrix of §3 |
| Duplicate request → one logical execution | one execution | `test_concurrent_engines_apply_an_approved_action_once`, `test_two_concurrent_approvals_record_one`, `test_a_restarted_engine_replays_nothing`, `test_concurrent_workers_never_place_two_controls_of_one_kind`; e2e duplicate delivery and crash tests (Step 7.4) |
| Permits cannot be forged | refused | `test_a_permit_cannot_be_forged_or_changed`, `test_a_permit_only_covers_what_it_names` |

Result: **PASS**. Counters: unauthorized high-impact actions 0, DRY_RUN bypasses 0,
allowlist bypasses 0, approval bypasses 0.

## 5. Input validation

| Input | Ingestion API | Operator API |
|---|---|---|
| Oversized body | 413 before reading (declared) or cut off (streamed): `API_MAX_REQUEST_BYTES` 1 MiB | **no limit**: the body is read whole before validation (§10) |
| Malformed JSON | 400 `invalid_json` | 422 |
| Invalid enum (`category`, `command`, `range_hours`) | 422 | 422 |
| Unknown schema version | 422 `unsupported_schema_version` | not applicable |
| NaN, Infinity, -Infinity in numbers | 422 (new test) | not applicable |
| Bad UUID | 422 (new test) | 422 (path and body) |
| Out-of-range values (port, negative or 2^70 bytes, page size 101, page 0) | 422 | 422 |
| Path-like host id, oversized metadata key | 422 (new test) | not applicable |
| Unsupported fingerprint version | refused (`UnsupportedFingerprintVersionError`, existing Phase 5 tests) | not exposed |
| Echo of submitted values in errors | never (`test_rejections_never_echo_submitted_values`, new tests) | never |

Result: **PASS**, with the operator API body-size gap in §10.

## 6. Secrets

`scripts/phase7_secret_scan.py --history` searched 973 files of the working tree (outside
`.git`, `.venv`, `node_modules` and the env files themselves), including the built
frontend (`frontend/.next`), Docker files, logs under `.verification`, test fixtures and
Phase 7 outputs, plus the whole git history, for the eight secret values configured in
`.env` (passwords, ingest tokens, agent token, database and Redis URL passwords) and for
patterns.

- **Known secret values found: none**, in the tree and in all 26 commits.
- Pattern hits, all triaged:
  - test fixtures with synthetic credentials (`tests/unit/...`, 13 files) and redaction
    tests that contain a private-key header on purpose;
  - a placeholder DSN in `docs/PRE_PHASE3_COMPLETION_REPORT.md`;
  - local, git-ignored harness files under `.verification/`: the Storage test harness
    env files (locally generated `service_role` JWTs without a project reference, a
    local storage-admin password) and the local demo's signing key and demo credentials.
    They are not committed but persist in clear text after their runs (§10).
- The Supabase anon key appears in the frontend bundle; it is public by design, and the
  local value is the placeholder `public-local-demo-only`.
- Audit rows: Phase 4 tests (`test_secrets_never_reach_the_audit_trail_or_the_approval`)
  and the JSON log redaction tests pass; tokens never reach logs
  (`test_tokens_never_reach_the_logs`).

Result: **NONE FOUND** (no leaked secret); one low hygiene finding.

## 7. Model and storage security

| Control | Evidence |
|---|---|
| Private artifacts | `test_bucket_must_be_known_and_private` (unit); the disposable Supabase Storage harness (`scripts/storage_test.py`, Storage API v1.74.0 on the Supabase Postgres image): **10 passed**, including `test_bucket_and_objects_are_inaccessible_to_clients` and `test_storage_policies_are_restrictive_for_both_client_roles` |
| Checksum validation and tamper rejection | `test_wrong_version_dependency_and_checksum_are_rejected`, `test_invalid_state_dict_fails_even_with_recomputed_checksum`; new: a flipped byte in the frozen Phase 7 forest and autoencoder artifacts is refused |
| Safe deserialization | skops with a fixed trusted-type allowlist (`test_unknown_skops_types_are_never_auto_trusted`); PyTorch `weights_only=True` with exact shapes |
| Schema compatibility | `test_feature_order_and_schema_in_artifact_are_enforced`, `test_incompatible_scaler_architecture_and_calibration` |
| Path traversal | `test_store_rejects_paths_and_urls`, `test_invalid_version_cannot_become_a_storage_path`; new: `../p7-lab-ae-v1` refused |
| Size bounds | 128 MiB artifact, 256 MiB expanded (forest); weight bound (autoencoder); truncated and foreign bytes refused (new) |

Result: **PASS**.

## 8. Audit integrity

| Check | Result |
|---|---|
| Privileged events recorded | approvals, denials, executions, rollbacks, configuration changes (`tests/integration/response_engine/test_audit.py`, 9 tests) |
| No modification through the API | the operator API has no write route on audit, responses, threats, models or memory: POST/PUT/PATCH/DELETE answer 404/405 (new test) |
| Database guard | `UPDATE` refused, `DELETE` and `TRUNCATE` refused (`test_audit_entries_cannot_be_updated_or_deleted`) |
| Database guard bypass | **any session** may `SET LOCAL adis.audit_retention = 'on'` and then delete or truncate: probe on the test database (rolled back) truncated all 3 rows inside the transaction. Services connect as the database owner (`postgres` on Supabase, a superuser `adis_test` in tests), so the guard stops accidents, not a misused service credential (OD-11) |

Result: **PASS** for the API; **finding** for database-level immutability (§10).

## 9. Frontend security

- The backend is authoritative: every privileged decision is enforced by the operator
  API and Phase 4 operations, proven by direct HTTP calls that bypass the UI (§3).
- The browser holds only public configuration (`NEXT_PUBLIC_*`: Supabase URL, anon key,
  operator API URL, demo flag); no service-role, database, Redis or Kafka credential.
- No `dangerouslySetInnerHTML`, `eval` or `innerHTML`; `localStorage` holds only the theme
  and time-zone preference; the session is the Supabase SDK's.

Result: **PASS** (browser journeys UNVERIFIED, Phase 6).

## 10. Resource abuse and open hardening gaps

| ID (audit) | Gap | Severity |
|---|---|---|
| see ADIS-P7 audit | Operator API: no request body size limit (an authenticated client can send a body of any size; it is read whole before validation) and no request rate limit (Phase 6 ADIS-P6-005) | MEDIUM |
| see audit | Operator WebSocket: no cap on concurrent connections per subject; each polls the database every 2 s | MEDIUM |
| see audit | Audit immutability bypassable by any database session through the retention setting; no least-privilege role (OD-11) | MEDIUM |
| see audit | Local harness credentials persist in clear text under `.verification/` | LOW |
| see audit | Reads are not permission-scoped (every role reads audit and registry); `search` passes LIKE wildcards through | LOW |

Bounded already: ingestion body size and batch size, canonical metadata size, agent spool
size and backpressure, Kafka retries and consumer quarantine, WebSocket batches (100
rows) and the browser buffer (500 events), JWKS size (32 keys) and forced refresh
(30 s), token length (8 KiB).

## 11. Result

```text
STEP 7.5 STATUS: PARTIAL
Authentication: PASS
RBAC: PASS
Phase 4 Safety: PASS
Secrets: NONE FOUND
Model Storage: PASS (private Storage harness: 10 passed)
Audit Integrity: PASS through the API; database-level bypass recorded as a finding
Frontend Security: PASS (browser journeys UNVERIFIED, carried from Phase 6)
Ready for Step 7.6: YES
```
