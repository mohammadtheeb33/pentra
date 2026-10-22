# ADIS Phase 6 Audit

Audit date: 2026-10-03. Scope: the checked-out Phase 6 operator API and Next.js
console. This is an acceptance audit of the current repository, not a statement
that the missing Phase 5 immune-memory service exists.

## Executive Summary

**PARTIAL; not ready for Phase 7.** The console and its separate operator API are
implemented. Signed Supabase JWTs are verified against issuer JWKS and a
server-provisioned subject-to-role map. The only response mutations call Phase 4
operations, which audit authorization and leave execution to the worker. A real
PostgreSQL integration test proves a viewer cannot approve and that an analyst's
approval does not itself execute an action. The frontend builds. The existing
pipeline end-to-end suite passes. Acceptance is blocked by the absent Phase 5
memory aggregate and by the lack of a provisioned Supabase browser test fixture.

## Step Status

| Step | Component | Status | Evidence | Issues |
|---|---|---|---|---|
| 6.1 | Frontend Foundation | PASS | Ten requested console routes, shared shell/components, production build | None blocking |
| 6.2 | Auth & RBAC | PARTIAL | JWT and direct API tests, backend role binding, protected console shell | Real Supabase session journey unverified (P6-002) |
| 6.3 | Overview | PARTIAL | PostgreSQL aggregates and Recharts, health states | Several requested metrics/dependency checks unavailable (P6-003) |
| 6.4 | Live Events | PARTIAL | Authenticated bounded WebSocket, reconnect/resume and 500-item client buffer | No provisioned browser/stream burst test (P6-002) |
| 6.5 | Threats | PARTIAL | Paginated list/detail and Phase 2–4 lineage | Classification/false-positive workflow absent (P6-004) |
| 6.6 | Threat Graph | PARTIAL | Cytoscape graph built from stored host/event/anomaly/response/cluster links | No browser interaction E2E (P6-002) |
| 6.7 | Immune Memory | PARTIAL | Honest known-threat observations and explicit unavailable aggregate | Encounter history and best action absent (P6-001) |
| 6.8 | Models / Agents / Responses / Audit | PARTIAL | Redacted paginated reads and Phase 4 commands | Model lifecycle controls and detailed agent health unavailable (P6-003/004) |
| 6.9 | UX / Reliability | PARTIAL | Error/loading/empty states, local settings, bounded feed, timezones | No full browser E2E or measured burst performance (P6-002) |

## Authentication Findings

`apps/operator_api/auth.py` accepts RS256, ES256 or EdDSA access tokens from the
configured issuer JWKS; it requires signature, issuer, audience, issue time,
expiry and UUID subject. Unknown or unprovisioned subjects fail closed. A JWT
`role` claim cannot assign an ADIS role. Legacy HS256 projects require migration
to asymmetric signing before using this API. The browser's anon key is public;
the service-role key is not used.

## RBAC Findings

The actual roles are `viewer`, `analyst`, `admin` (no `operator` role). The
frontend uses `/me` permissions to show actions. Phase 4's `ResponseOperations`
independently authorizes and audits direct HTTP calls. Viewer approval was denied
in the disposable PostgreSQL integration test. An analyst approval was recorded,
and only the worker later invoked the simulated lab adapter.

## Dashboard Findings

The overview aggregates event counts, open threats, severity, mean **final**
fusion score, hourly event trend and response outcomes in PostgreSQL for 1 hour,
24 hours, 7 days or 30 days. No unavailable MTTD/MTTR, accuracy, rate or success
figure is fabricated. `/status` measures the API and database; other dependencies
are explicitly `unknown`.

## Live Event Findings

Stored events are projected without raw payload metadata. REST history is
paginated. The WebSocket requires a permitted Origin and verified access token in
its first message, revalidates the token every poll, emits at most 100 events per
poll and uses a database cursor. Reconnect supplies the last event ID to resume;
if retention removed it, the server starts at the latest event and the UI warns
about a gap. The browser parses messages with Zod and holds at most 500 events.
Authentication and message parsing have unit tests; authenticated streaming with
real browser burst traffic remains unverified.

## Threat UI Findings

Threats have server pagination and filters for status, severity, known state,
host, cluster and time range. Detail combines actual event, anomaly, decision
and response records, each bounded to 100. Component detector scores are labelled
separately from the final fused score. Phase 3 decisions are labelled
recommendations, distinct from Phase 4 execution. No unsupported classification
or false-positive mutation is offered. Threat lineage may truncate at 100 and
signals that fact; deeper browsing is not yet implemented.

## Graph Findings

The graph uses stored threat-to-host, event, anomaly, response and cluster
relationships. The client supports zoom, pan, fit, selection and node/severity
filters. Its scope is one threat. Cross-threat and time-based graph exploration
are not available.

## Memory UI Findings

The repository has `known_threat` on threats and clusters, but no Phase 5 memory
aggregate or encounter history. `/memory` shows only known-threat observations
and sets `aggregate_available=false`; detail returns `memory=null`. It does not
invent encounter counts, historical best action, false-positive history or
historical authorization. This is the primary feature blocker.

## Model Management Findings

`/models` lists actual registry versions and selected numeric measurements,
including nested validation/test results. Private artifact paths and arbitrary
registry JSON are omitted. A measurement is displayed only when recorded;
otherwise the table says unverified. Model activation, retirement and rollback
remain in the audited registry workflow and have no operator API/UI control.

## Response Safety Findings

The console confirms action, target, dry-run/lab mode and reason. It never calls
an executor. HTTP approve/reject/rollback delegates to Phase 4 operations; the
worker rechecks eligibility and the lab gate before simulated execution. Direct
viewer approval fails and writes an authorization-denied audit event. Mutations
are not automatically retried. There is no UI indication of success when the
backend returns a refusal.

## Audit UI Findings

The audit endpoint is read-only and paginated. It returns the event, actor,
resource, response and trace identifiers, not arbitrary JSON metadata or
before/after states. No browser edit/delete control or API exists.

## WebSocket Findings

Origin, initial authentication, periodic authentication, heartbeat and bounded
polling are present. Unit coverage proves wrong-origin and missing/invalid-token
connections close. A full authenticated event receipt/resume test against a
provisioned Supabase browser session remains to be run.

## Performance

Server pages are at most 100 rows and threat detail has bounded lineage. Overview
aggregates in PostgreSQL. The live browser buffer is 500 events and batches
updates every 250 ms. Burst throughput, virtualization threshold and deployed
query latency were not measured; the table renders all buffered rows.

## Security Review

The operator API is isolated from ingestion credentials. CORS requires exact
origins; deployed origins and issuer must use HTTPS. JWT role claims are ignored.
No service-role, database, Redis or Kafka credential reference was found in the
frontend source scan. Audit, event and response projections omit raw metadata;
model artifact paths are omitted. The browser stores a Supabase session using
the SDK; the console must be hosted without untrusted scripts. The API has no
operator-specific request rate limiter yet (P6-005). The full dependency audit
reports two moderate development-only Vitest mocker advisories on Node 20;
`npm audit --omit=dev` reports zero production vulnerabilities (P6-006).

## Frontend Tests

The latest production `next build`, TypeScript, ESLint and four Vitest tests
passed. Focused operator API tests: 14 passed. Ruff and mypy on the new
operator API passed. Browser visual inspection covered the login page at a narrow
viewport. The requested Playwright suite and authenticated route journey are
not present, so browser E2E is **UNVERIFIED**.

## E2E

Existing `tests/e2e` pipeline suite: **10 passed** against disposable
PostgreSQL 17, Kafka 3.9.1 and Redis 7.4. It tests ingestion through detection
and immune decisions, including outage cases. It does not exercise the Next.js
console or a real Supabase Auth account.

## Regression

Full unit suite: **4,224 passed, 2 Windows-only skipped** after correcting a
pre-existing Phase 4 reserved logging field (`created` to `response_created`).
Phase 4 response integration: **81 passed** on disposable PostgreSQL, including
the new direct-API authorization/worker test. Supported non-Storage integration
suite: **320 passed, 3 Supabase-role tests skipped** on plain PostgreSQL. The
initial broad run also collected Storage tests, producing 9 setup errors and
1 policy failure because no Supabase Storage service/roles are installed; this
scope remains unverified and is not counted as passing. The 10 E2E pipeline
tests cover Phases 1–3; Phase 5 has no implementation to regress.

## Findings By Severity

| ID | Severity | Finding | Disposition |
|---|---|---|---|
| ADIS-P6-001 | HIGH | Phase 5 memory aggregate/encounters do not exist; required memory answers cannot be provided. | Open; Phase 5 implementation needed |
| ADIS-P6-002 | HIGH | No provisioned Supabase browser fixture or Playwright E2E; critical auth, realtime and UI approval journeys unverified. | Open; configure disposable project/accounts and run E2E |
| ADIS-P6-003 | MEDIUM | Kafka, Redis, detector, worker and per-agent health are not measured by this API; several overview metrics unavailable. | Open; add backend health/metric sources |
| ADIS-P6-004 | MEDIUM | Threat classification/false-positive and model lifecycle operations have no reviewed HTTP workflow. | Open; add authorized backend APIs first |
| ADIS-P6-005 | MEDIUM | No operator-specific rate limit or deployed burst measurement. | Open; add shared throttling and load test |
| ADIS-P6-006 | LOW | Two development-only dependency advisories remain on the current Node 20/Vitest 3 toolchain. | Open; upgrade test toolchain with a supported Node release |

No critical findings. **2 high, 3 medium, 1 low** findings remain.

## Acceptance Criteria

| Criterion | Result |
|---|---|
| Authorized login and role-bound data | Implemented; local JWT tests pass, deployed browser journey unverified |
| Viewer cannot call privileged response API | PASS, direct PostgreSQL integration test |
| UI cannot bypass Phase 4 execution gate | PASS in code and simulated integration test |
| No leaked service credentials | NONE FOUND in frontend source scan |
| Authenticated bounded realtime | Implemented; auth tests pass; real browser stream unverified |
| Full immune-memory context | FAIL, aggregate absent |
| Accurate overview and model evidence | PARTIAL, absent metrics shown as unknown/unverified |
| Build, types, lint and unit suites | PASS |
| Playwright E2E | UNVERIFIED |

## Phase Decision

**Phase 6: PARTIAL. Ready for Phase 7: NO.** Complete the missing memory
backend, provision a disposable Supabase Auth test project, and run the
critical browser journeys before reassessing. Do not treat a recommendation or
historical observation as authorization to execute a response.

## Local demo follow-up (2026-10-03)

A loopback-only viewer account and Auth fixture were added for local access
without a hosted Supabase project. Browser inspection verified password login,
session restoration after a server restart, the overview, and a live WebSocket
connection that displayed a newly stored event. This uses a local fixture, so
it does **not** close the real Supabase/Playwright E2E finding. The live check
found and fixed a query parameter validation bug, a PostgreSQL hourly-grouping
bug and a missing WebSocket server dependency. Focused operator API and Phase 4
integration tests passed after those fixes. The Phase 6 decision remains
**PARTIAL**.
