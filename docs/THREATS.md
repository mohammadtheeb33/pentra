# Threats

A **threat** is ADIS's unit of incident tracking. It groups one or more stored security
events into something that can be assessed, investigated and closed. It starts from its
first event and may gather more. A security event may belong to several threats.

This is the first piece of Phase 3 (the immune learning core). It consists of:

- the `adis.threats` and `adis.threat_events` tables (Alembic revision `f6f3db091eeb`);
- `ThreatRepository` (`packages/database/repositories/threats.py`);
- the schemas in `packages/threats`.

The immune engine ([IMMUNE_ENGINE.md](IMMUNE_ENGINE.md)) creates and joins threats from
final fused anomalies. It follows a deterministic per-host rule, and each anomaly result
is linked to its threat in `adis.threat_anomalies`, so lineage runs threat → anomaly
result → feature vector → security event. Clustering ([CLUSTERING.md](CLUSTERING.md))
references threats from their dominant cluster. REST endpoints are future work (Phase 6, API and dashboard).

## Table `adis.threats`

| Column | Type | Meaning |
|---|---|---|
| `id` | UUID (v7), PK | Threat identity. |
| `first_event_id` | UUID, FK → `security_events.event_id` (`RESTRICT`) | The event the threat was opened from. |
| `host_id` | text(255) | Host of the first event (the threat's origin). |
| `threat_type` | text(64), `^[a-z][a-z0-9_.-]{0,63}$` | Lower-case identifier such as `anomaly`, `brute_force`, `lateral.movement`. |
| `status` | `open` / `investigating` / `contained` / `resolved` / `false_positive` | Handling state; new threats are `open`. |
| `severity` | `info` / `low` / `medium` / `high` / `critical` | ADIS's severity, on the canonical `severity_hint` scale. |
| `anomaly_score` | float 0..1 | Assessed anomaly score (for example the fused score). |
| `confidence` | float 0..1 | Confidence in the assessment; always supplied explicitly. |
| `first_seen`, `last_seen` | timestamptz | Earliest and latest event time of the linked events. |
| `event_count` | integer ≥ 1 | Number of linked events. |
| `cluster_id` | UUID, nullable, FK → `clusters.id` (`SET NULL`) | Behavior cluster ([CLUSTERING.md](CLUSTERING.md)); set by clustering runs or by an analyst. |
| `known_threat` | boolean | An analyst's mark that the threat is known. Immune memory never sets it: recognition (Phase 5) is evaluated for each decision and stored with the decision ([IMMUNE_MEMORY.md](IMMUNE_MEMORY.md) §6). |
| `metadata` | jsonb object | Bounded, free-form context (at most 64 keys, 16 KiB, finite numbers). |
| `created_at`, `updated_at` | timestamptz | Creation; last change (maintained by the database). |

## Table `adis.threat_events`

| Column | Meaning |
|---|---|
| `threat_id` | FK → `threats.id`, `ON DELETE CASCADE`. |
| `event_id` | FK → `security_events.event_id`, `ON DELETE RESTRICT`. |

The primary key is `(threat_id, event_id)`, so an event is linked to a threat at most
once. The index on `event_id` serves "which threats contain this event" queries and the
foreign-key checks when events are deleted.

## Derived, never supplied

A caller never provides `host_id`, `first_seen`, `last_seen` or `event_count`; they come
from the stored events.

- **Host.** `host_id` is the first event's host. An event without a host cannot open a
  threat. Events from other hosts may join later (for example lateral movement); the
  threat keeps its origin host.
- **Times.** Event time is `min(timestamp, received_at)`, the same clamp the feature
  pipeline uses. A forged future timestamp therefore cannot stretch a threat. Opening
  sets `first_seen = last_seen` to the first event's time; adding events extends them.
- **Count.** Opening links the first event and sets `event_count = 1`. Adding events
  links the ones not yet linked and grows the count by exactly those. Linking an
  already-linked event changes nothing, not even `updated_at`.

`ThreatRepository.add_events` is all-or-nothing: if any event is not stored, nothing is
linked. It takes the threat's row lock before inserting links. Additions to one threat
therefore serialize, and interleaved additions cannot deadlock; a real-database test
shows the deadlock without the lock. Aggregates are updated relative to the links
actually inserted, so `event_count` always equals the number of links.

## Integrity in the database

Integrity holds even for writers that bypass the repository:

- **CHECK constraints** cover status, severity, `threat_type` format, score and
  confidence ranges, `event_count >= 1`, `first_seen <= last_seen`,
  `updated_at >= created_at`, and `metadata` being a JSON object.
- **Trigger `guard_threat`** does three things:
  - it refuses changes to `id`, `first_event_id`, `host_id` and `created_at`;
  - it refuses shrinking aggregates: `event_count` down, `first_seen` later,
    `last_seen` earlier;
  - it sets `updated_at` to `greatest(clock_timestamp(), old updated_at)`.
- **Foreign keys.** A linked event cannot be deleted while a threat contains it.
  Retention must remove or archive threats before their events. Deleting a threat
  removes its links but keeps the events.
- **Access.** Both tables have RLS enabled with no policies, and the Supabase API roles
  have no privileges on them (like every ADIS table).

## Status

Any status may follow any other, including reopening a `resolved` or `false_positive`
threat. No transition policy is enforced yet. The investigation workflow that would own
it (who may contain, resolve or dismiss a threat) is not designed (OD-29). Adding events
never changes the status.

## Repository

`ThreatRepository(session)` works inside the caller's transaction and never commits.
It returns `Threat` snapshots.

| Method | Purpose |
|---|---|
| `create(ThreatCreate)` | Open a threat from a stored, host-attributed first event. |
| `find(threat_id)` | One threat, or `None`. |
| `list_threats(statuses=, host_id=, known_threat=, limit=, after=)` | Most recently seen first; keyset pages on `(last_seen, id)`. |
| `add_events(threat_id, event_ids)` | Link 1–1,000 stored events and extend the aggregates; returns added and already-linked ids. |
| `events(threat_id, limit=, after=)` | The threat's security events, oldest first; keyset pages on `(timestamp, id)`. |
| `threats_for_event(event_id)` | Every threat containing an event. |
| `update_status(threat_id, status)` | Change the status. |
| `update(threat_id, ThreatUpdate)` | Change the assessment fields that were sent. |

Missing threats raise `ThreatNotFoundError`. Unstored events raise
`ThreatEventNotFoundError`, and a host-less first event raises `ThreatIntegrityError`.
Error messages carry no identifiers or values. Limits are 1–1,000 rows per page.

## API schemas

`packages/threats` defines the request and response shapes of a future threat API.
Requests are strict: they forbid unknown fields and never echo values in errors.

- `ThreatCreate`: `first_event_id`, `threat_type`, `severity`, `anomaly_score`,
  `confidence`, and optionally `known_threat` (default false), `cluster_id` and
  `metadata`. Status, host and aggregates are refused.
- `ThreatUpdate`: any of `threat_type`, `severity`, `anomaly_score`, `confidence`,
  `known_threat`, `cluster_id` and `metadata`. At least one field must be sent. Only
  `cluster_id` may be sent as `null` (to clear it), and `metadata` replaces the stored
  object.
- `ThreatStatusUpdate`: `status`.
- `ThreatEventsAdd`: 1–1,000 distinct `event_ids`.
- `Threat`, `ThreatPage` (`items`, `next_cursor`), `ThreatEventsPage` (`threat_id`,
  `event_ids`, `next_cursor`).

`next_cursor` is an opaque, URL-safe `PageCursor`. A cursor that was altered or not
issued by ADIS is rejected (`InvalidCursorError`). No endpoint serves these schemas yet:
dashboard users need authentication and authorization first (Phase 6), and the
ingestion API's agent tokens must not grant access to threats.

## Tests

- `tests/unit/threats` (85 tests): statuses and severity scale, every validation
  rule of each request, metadata bounds at and beyond their limits, explicit updates,
  JSON round trips, cursor round trips and tampered cursors.
- `tests/integration/database/test_threats.py` (31 tests against PostgreSQL 17 and the
  Supabase image):
  - derivation, the forged-timestamp clamp, refusal of unstored and host-less first
    events;
  - linking: duplicates, all-or-nothing, other hosts, shared events;
  - concurrent overlapping additions and the deterministic deadlock scenario;
  - listing filters and stable pages, event pages, every status change and assessment
    updates;
  - database refusal of 12 invalid direct updates, and foreign-key behavior.
- Existing suites were extended: the offline migration-vs-model comparison, Supabase
  role and RLS checks, and the clean-database migration round trip.
