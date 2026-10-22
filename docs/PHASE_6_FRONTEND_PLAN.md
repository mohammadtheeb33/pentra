# ADIS Phase 6 frontend plan

## Preflight (2026-10-02)

This plan describes the checked-out repository, not the proposed architecture in
`CLAUDE.md`. `frontend/` contains only `.gitkeep`: there is no Next.js version,
route, layout, component library, design system, API client, environment contract,
WebSocket URL, or frontend test suite yet. Node 20.11.1 and npm 10.2.4 are available.
The working tree was clean at preflight.

The Phase 4 response engine, records, safety gates and audit journal exist. Its
operator roles are `viewer`, `analyst`, `admin`; there is no `operator` role. The
engine maps configured actor IDs to roles via `RESPONSE_OPERATORS`. `analyst` may
approve most responses; only `admin` may approve isolation. Neither may execute:
only the engine principal may execute after checking the gate. There is no Supabase
Auth identity binding for those actors yet.

`apps/api` currently serves only ingestion (`POST /api/v1/events` and `/batch`),
`/health`, `/ready`, and optional `/metrics`. Ingestion uses separate per-client
bearer tokens. There are no operator read APIs, mutation APIs, WebSocket endpoints,
JWT validation, or operator CORS policy. ADIS tables are inaccessible through the
Supabase Data API. `packages/database` has models and repositories for events,
anomalies, threats, decisions, response actions, audit, agents and model versions.
Immune memory as a separate aggregate does not exist; `threats.known_threat` and
clusters are the present recognition data. Phase 5 completion/audit reports are
absent; `IMPLEMENTATION_STATUS.md` still calls Phase 4 and 5 unstarted despite the
Phase 4 code in this checkout. The earlier Phase 1–3 audit and remediation reports
were reviewed; they do not establish Phase 6 readiness.

## Required routes and data

| Route | Required backend contract | Current state |
|---|---|---|
| `/` | Aggregated overview, health and trends | Missing |
| `/events` | Bounded paginated event history and authenticated live feed | Missing |
| `/threats`, `/threats/[id]` | Paginated threats, detail and event/anomaly/decision/response lineage | Repository primitives only |
| Threat graph | Bounded threat-scoped relationship query | Missing |
| `/memory` | Authoritative memory aggregate and encounters | No Phase 5 memory aggregate exists |
| `/models` | Model versions and measured metrics | Database model and repository only |
| `/agents` | Agent status and freshness | Database model and repository only |
| `/responses` | Response list/detail and guarded approval/rejection/rollback | Engine logic exists, HTTP binding missing |
| `/audit` | Redacted, paginated audit history | Database model and repository only |
| `/settings` | Browser display preferences | Browser local settings only |

## Implementation sequence

1. Build a dedicated operator API surface so the ingestion API and its client-token
   configuration remain unchanged. Require a verified Supabase access JWT on every
   operator route and WebSocket, with signature, issuer, audience and expiration
   checks. Bind the JWT subject to the existing configured operator role map.
   Unknown subjects have no access. Browser requests never carry database or service
   role credentials.
2. Add only bounded read/query endpoints needed by the UI, using existing ORM models
   and repositories. Paginate on the server. Return explicit unsupported/unknown
   values for data that does not exist; never fabricate detection or model metrics.
   Use an authenticated bounded WebSocket stream with resume/poll semantics if no
   Kafka relay exists.
3. Bind operator mutation endpoints to Phase 4's existing approval/rejection and
   rollback methods. Let the engine recheck safety on execution. Add direct API
   authorization tests, including forged identity and denied roles.
4. Create a strict TypeScript Next.js application. Keep types, auth, HTTP client,
   realtime client, query hooks, reusable controls, charts and route composition
   separate. Use the repository's actual three-role permission map.
5. Add per-route loading, empty, error and retry states; local time with explicit
   timezone; central severity colors; and a bounded event buffer. Use server-side
   pagination and aggregations. Graph queries are limited to one threat.
6. Verify each step before the next: backend contract/security tests, typecheck,
   lint, frontend tests, build, browser E2E, then available service regressions.
   Audit and completion reports must state any unverified criterion. Do not mark
   Phase 6 complete until every blocking safety, auth and traceability issue is
   resolved.

## Error and reliability contract

HTTP calls have a timeout, cancellation, normalized status messages and explicit
retry controls for reads. Mutations are never retried automatically. Realtime must
reconnect with capped exponential backoff, reauthenticate after token refresh,
validate messages and keep at most 500 events locally. A health endpoint may say
`unknown` for dependencies it does not measure. Audit responses omit raw metadata
unless a reviewed allowlist proves it safe.

## Environment and security

Browser configuration may contain the Supabase URL and publishable/anon key,
operator API URL and WebSocket URL. It must never contain the service role key,
PostgreSQL URL, Redis URL or Kafka credentials. Production origins must be
explicitly configured. Supabase JWT claims alone must not grant a role: the server
uses its own provisioned subject-to-role map, consistent with Phase 4's role model.

## Known blockers at preflight

- No Phase 5 operator API, JWT binding or WebSocket exists.
- No separate Phase 5 immune-memory aggregate/encounter history exists; a memory UI
  cannot truthfully show encounter counts, historical best action or success rate.
- Phase 4/5 documentation and deployment configuration are not synchronized with
  the checked-out code. This affects verification and the final phase decision.
