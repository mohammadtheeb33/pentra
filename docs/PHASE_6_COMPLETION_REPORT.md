# ADIS Phase 6 Completion Report

Date: 2026-10-03. Outcome: **PARTIAL**. The implemented console is reviewable,
but the current repository cannot meet the owner's full Phase 6 acceptance
criteria. See [the audit](PHASE_6_AUDIT.md) for findings and the phase decision.

## Final Architecture

`frontend/` is a Next.js 15, React 19, strict TypeScript console with Tailwind,
Radix confirmation dialogs, Recharts and Cytoscape. `apps/operator_api` is a
separate FastAPI process backed by the existing ADIS PostgreSQL models. It leaves
the ingestion API unchanged. Read projections are paginated and redact raw
telemetry, audit metadata and private model artifact paths. The only mutation
endpoints delegate to `packages/execution/operations.py`; the Phase 4 worker
remains the sole simulated executor.

## Routes

`/` overview; `/events` live and historical events; `/threats` and
`/threats/[id]` list, detail and graph; `/memory` stored known-threat
observations; `/models` registry versions; `/agents` registry status;
`/responses` lifecycle and permitted decisions; `/audit` read-only journal;
`/settings` local theme/timezone settings; `/login` Supabase sign-in. All console
routes pass through the auth shell; all operator REST and WebSocket data requires
backend authentication. Static HTML route protection is a client gate, while
the backend is the security boundary.

## Auth/RBAC

The browser uses a Supabase access session and sends its token to the operator
API. The API checks issuer JWKS signature, issuer, audience, issue time, expiry
and UUID subject, then binds the subject to `RESPONSE_OPERATORS`. Existing roles
are viewer, analyst and admin. Token role claims cannot grant permissions. The
UI hides actions outside `/me` permissions; Phase 4 authorization is enforced
again server-side. Wrong-origin and unauthorized WebSockets close. Local JWT and
direct API tests pass. No disposable Supabase project/accounts were available
for a real browser session test.

## Realtime

The FastAPI WebSocket streams newly stored events from PostgreSQL, with first
message authentication, periodic revalidation, heartbeat, a 100-row server
batch and a replay cursor after reconnect. The browser validates messages with
Zod, uses capped exponential reconnection, batches updates, supports pause,
resume and local clear, and retains at most 500 events. History remains in a
paginated REST view. A retention gap is announced. Auth boundary and parser
tests pass; an authenticated browser burst test remains unverified.

## Dashboard

The overview uses database-side aggregates for 1 hour, 24 hours, 7 days and
30 days. It shows available event, threat, anomaly and response data with
Recharts. Database and API health are measured. Other service states are
explicitly unknown; unsupported MTTD, MTTR and accuracy metrics are not
invented.

## Threat Investigation

Paginated threat filters and detail show stored events, Phase 2 detector
components and final fusion result, Phase 3 recommendations, Phase 4 actions,
and a timeline. The Cytoscape graph contains only stored relationships.
Classification and false-positive mutation are absent because no reviewed
backend workflow exists. Detail lineage is limited to 100 per relation.

## Immune Memory

The current repository lacks the Phase 5 memory aggregate and encounter
history. The UI shows only persisted `known_threat` observations and explicitly
marks encounter count, historical best action, false-positive history and
success evidence unavailable. It never presents historical context as current
authorization. This required area remains incomplete.

## Models

Registry versions, active state and selected recorded numeric measurements
are queried. The API omits private artifact paths and arbitrary registry JSON;
it can display nested validation/test measurements without claiming missing
values. Lifecycle mutation controls are absent; those operations remain in
the existing backend registry workflow.

## Agents

Registered agents, stored status and last contact are displayed. The API has
no authoritative event-rate, freshness threshold or per-agent live health
contract; the UI does not invent them.

## Responses

The console lists response state and supports approve, reject and rollback
request where Phase 4 permissions allow. Confirmation displays action, target,
mode and reason. The API records decisions through the audited Phase 4
operations; the worker separately checks safety and executes only its
permitted simulated lab actions. A real PostgreSQL test confirms a viewer's
direct approval is denied and audited, and analyst approval alone causes no
adapter call. The worker later applies the approved action once.

## Audit

The journal view is read-only, server-paginated and filterable. Its API
projection includes traceability identifiers and excludes arbitrary metadata,
before/after state and secrets. No edit or delete route exists.

## Security

Exact browser origins are required; staging and production origins and JWT
issuer must use HTTPS. Browser code contains only public Supabase and operator
API settings. Source scanning found no service-role, database, Redis or Kafka
credential references. Production `npm audit --omit=dev` found zero
vulnerabilities. Two moderate development-only toolchain advisories remain.
The operator API has no separate request rate limiter yet; see audit finding
ADIS-P6-005.

## Tests

The latest frontend production build, strict TypeScript, ESLint and four
Vitest tests pass. Focused operator API unit tests: 14 passed. Full backend
unit suite: 4,224 passed and 2 Windows-only skipped. Repository Ruff and
new API mypy pass. Phase 4
response integration: 81 passed on disposable PostgreSQL. A pre-existing
response-engine logging collision found by the full unit suite was fixed and
the suite passed on rerun.

## E2E

Existing backend pipeline E2E: **10 passed** using disposable PostgreSQL,
Kafka and Redis. Login page rendered and was visually inspected at a narrow
browser viewport. Playwright and a real Supabase browser account were not
available; the full authenticated console, WebSocket burst and UI approval
journeys are **UNVERIFIED**.

## Regressions

Phase 1–3 ingestion/detection/immune pipeline: 10 E2E passed. Phase 4: 81
response-engine integration tests passed, including the new operator API test;
the two touched integration modules passed again after the final test change.
The supported integration scope excluding Supabase Storage passed **320 tests**
with **3 Supabase-role skips** on plain PostgreSQL. An initial unfiltered
integration run failed in Storage coverage (9 setup errors and 1 policy
failure) because this machine has no Supabase Storage service or Supabase
Postgres roles. Storage regression is **UNVERIFIED**, not passing. Phase 5
cannot pass a regression gate because its required memory service does not
exist in this checkout. No Phase 7 work was started.

## Remaining Technical Debt

The [audit](PHASE_6_AUDIT.md) records 2 high, 3 medium and 1 low open
findings. Key follow-ups are the Phase 5 memory aggregate, a disposable
Supabase test fixture and Playwright suite, authoritative service/agent
health, reviewed mutation workflows, operator throttling and measured burst
performance. Hand-maintained frontend interfaces should be generated from
stabilized OpenAPI response schemas after the contracts settle.

## Final Acceptance

**Phase 6: PARTIAL. Ready for Phase 7: NO.** The safe operator console and
Phase 4 integration are in place, but the absent Phase 5 memory backend and
unverified real browser E2E prevent a PASS. This report does not claim
production readiness or completion of missing Phase 5 work.

## Local demo follow-up (2026-10-03)

The [local demo guide](LOCAL_DASHBOARD_DEMO.md) now provides a generated
read-only account backed by the disposable PostgreSQL database and a
loopback-only Auth fixture. The browser was signed in, the dashboard displayed
test data, the session survived a demo restart, and a newly stored event
appeared through the authenticated WebSocket. The run exposed and resolved
three runtime issues: integer time-range query validation, PostgreSQL hourly
grouping with repeated bound parameters, and the missing `websockets` runtime
dependency. Latest focused verification: **16 passed** (15 operator unit tests
and 1 PostgreSQL integration test); frontend build, typecheck, lint and four
Vitest tests pass. This does not substitute for hosted Supabase or Playwright
E2E, and the final acceptance above is unchanged.
