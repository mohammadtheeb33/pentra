# Immune engine (Phase 3 runtime)

`python -m apps.immune_engine run` turns Phase 2's authoritative output into threat
context and recommendations:

```text
adis.anomalies (detector.anomaly_fused v1)
  → intake (only final fused anomalies)
  → verification against adis.anomaly_results
  → threat: open, join or none (per-host lock)
  → immune memory (Phase 5): the threat's fingerprint, looked up (Redis, else Supabase)
  → rule policy recommendation (authoritative)
  → shadow DQN recommendation (optional, never authoritative)
  → adis.policy_decisions (append-only, recommendation_only)

in the background (Phase 5): the immune memory learner
  analysts' classifications + verified Phase 4 outcomes → adis.immune_memory
```

**Nothing is executed.** Every stored decision has `execution = 'recommendation_only'`,
which a database CHECK enforces, and the runtime imports nothing that could act (tested).
The Phase 4 response engine acts on the authoritative decisions only, through its central
safety gate (`DRY_RUN`, lab mode, the lab allowlist, the eligibility verdict recorded with
each decision, and a human approval); see [RESPONSE_ENGINE.md](RESPONSE_ENGINE.md).

The worker was added by the Phase 3 remediation
([PHASE_3_REMEDIATION_REPORT.md](PHASE_3_REMEDIATION_REPORT.md)), which fixed audit
findings ADIS-P3-001, -002, -003, -005 and -010.

## 1. Intake: the Phase 2 → Phase 3 contract

`packages/immune/intake.py::parse_final_anomaly` accepts a record only if it passes all
of these checks, in order:

| Check | Refusal reason |
|---|---|
| Decodes as an ADIS event envelope | `undecodable` |
| `event_type` is not a component score (`detector.isolation_forest_scored`, `detector.autoencoder_scored`, `detector.statistical_scored`) | `component_score` |
| `event_type` is `detector.anomaly_fused` | `wrong_event_type` |
| `event_version` is 1 or 2, and the one its result has (2 for a levelled result, fusion `weighted-mean-v3`) | `unsupported_version` |
| The payload is a valid `FusionResult`: scores finite and in [0, 1]; final score, degradation and weights consistent with the evidence; a detection level consistent with its thresholds | `invalid_result` |
| Envelope `event_id` = payload `id` = `uuid5(feature_vector_id / fusion_version)` | `identity_mismatch` |

A refused record is dead-lettered at once (`adis.deadletter`, with the reason in the
`adis-dlq-*` headers) and counted (`adis_immune_rejected_total{reason}`). The partition
keeps flowing.

An accepted anomaly is then verified against the stored authority. The
`adis.anomaly_results` row must exist, and it must agree on feature vector, event, host,
fusion version and final score. Otherwise the record is **quarantined** (dead-lettered,
`adis_immune_quarantined_total{reason="not_stored"|"mismatch"}`).

## 2. Threat context

Anomalies of one host are serialized by a transaction-scoped advisory lock on the host,
and the rule is deterministic:

1. An anomaly already linked in `threat_anomalies` keeps its threat (relation
   `existing`): redelivery changes nothing.
2. An anomaly whose detection level is below `IMMUNE_THREAT_MIN_LEVEL` (`medium`)
   relates to no threat (under `baseline-rules-v1`: a final score below
   `IMMUNE_THREAT_MIN_SCORE`, 0.5). It still gets a recorded recommendation. The level is
   the one fusion assigned under the host's dynamic thresholds
   ([FUSION.md](FUSION.md#detection-levels-and-dynamic-thresholds)); an anomaly of an
   earlier fusion algorithm gets its score's level under the base starts. A host whose
   routine scores are high therefore stops opening threats for its routine activity.
3. Otherwise it joins the host's most recently seen `open` or `investigating` threat
   whose seen interval overlaps its observation time ± `IMMUNE_THREAT_JOIN_WINDOW_SECONDS`
   (3,600 s). The anomaly's event is linked, and the threat's score and severity only
   rise.
4. Otherwise it opens a new threat from its event. It is typed
   `IMMUNE_THREAT_TYPE` (`anomaly`), its severity is the detection level (`none` → info,
   low, medium, high, critical; under `baseline-rules-v1` the rule policy's band of the
   score), and its confidence is the evidence coverage (§3).
   Its metadata names the anomaly result and fusion version.

`threat_anomalies` (primary key: the anomaly result) records `opened` or `joined`, so
lineage runs threat → anomaly result → feature vector → security event, and back.
`resolved`, `contained` and `false_positive` threats are never joined: new activity opens
a new threat. The status workflow remains analyst-driven (OD-29).

Clustering ([CLUSTERING.md](CLUSTERING.md)) stays a batch job. It points threats at
their dominant cluster, and records noise anomalies per run in `cluster_noise`. The
runtime never uses cluster results to decide. Clustering is retrospective, so using it
would bring later information into earlier decisions.

## 3. Policy inputs and their sources

Every input comes from an explicit source, and the source is stored with the decision
(`state.sources`). No context is invented silently:

| Input | Source (`state.sources` value) |
|---|---|
| `anomaly_score` | The final fused score (`fusion.final_anomaly_score`). |
| `detection_level` | The anomaly's level (`fusion.detection_level`); for an anomaly without one, its score's level under `DETECTION_LEVEL_*` (`base_level_starts`); `null` under `baseline-rules-v1`. `state.fusion` also records the level and its threshold context. State version `rule-input-v3`. |
| `confidence` | `fusion_evidence_coverage`: the configured fusion weight of the detectors that contributed, over all of it. It is 1.0 unless a detector is missing, such as statistical warm-up. Phase 2 stores no calibrated confidence (`anomaly_results.confidence IS NULL`), so this is an *availability* measure, documented as such. Missing evidence therefore lowers containment gates. |
| `known_threat` | The analyst's `known_threat` flag of the threat the anomaly opened or joined, **or** immune-memory recognition of the threat's behavior (Phase 5, `recognition-v1`, [IMMUNE_MEMORY.md](IMMUNE_MEMORY.md) §6): `threat.known_threat\|immune_memory` when a lookup ran, `threat.known_threat` when memory is disabled or the behavior cannot be fingerprinted, `False` with no threat (`no_threat`). `state.known_threat` records both parts (`analyst`, `immune_memory`), `state.memory` the whole memory context (fingerprint, revision, evidence), and the inputs carry the memory signal. Recognition never changes the threat row. |
| `asset_criticality` | `IMMUNE_ASSET_CRITICALITY` (a JSON map of host to level) for listed hosts (`configured_host`), else `IMMUNE_DEFAULT_ASSET_CRITICALITY` (`configured_default`). |
| `recent_alert_count` | The host's authoritative decisions of `alert` or stronger whose observation time lies in the `IMMUNE_RECENT_ALERT_WINDOW_SECONDS` *before* this anomaly's (`policy_decisions`). Only earlier observations count, never later ones. |

The shadow DQN's 16-component observation is built by `packages/dqn/observation.py`
with the encoding recorded in its artifact, the same preprocessing it was trained with
(parity-tested). Its additional inputs:

| Component | Source |
|---|---|
| `known_threat` | The rule decision's input: the analyst's mark or immune-memory recognition, as trained ("immune memory recognizes this activity"); `state.sources.known_threat` says which. |
| Failed-login, connection and event rates | The anomaly's feature vector: `failed_logins_5m / 5`, `connection_count_5m / 5`, `event_rate` (per minute). |
| `response_success_rate` | 0.5, the training environment's Laplace prior with no containment outcome (`no_executed_responses`). It was trained as the agent's own outcomes in the episode; immune memory's historical success ratios are a different quantity and are not fed in (that needs a new observation version and retraining; [IMMUNE_MEMORY.md](IMMUNE_MEMORY.md) §7). |
| Resource pressure, previous response | The DQN's *own* earlier shadow decisions for the host within `IMMUNE_DQN_HISTORY_WINDOW_SECONDS`, as in training, where they are the agent's own actions. Base pressure 0 (no defender-load measurement exists). |

## 4. Decisions

`adis.policy_decisions` holds one row per anomaly, policy type and policy version
(unique; replays find the existing row). Its columns:

- `anomaly_result_id`, `threat_id` (nullable) and `host_id`;
- `observed_at`, the feature vector's observation time;
- `policy_type` and `role`: `rule`/`authoritative` or `dqn`/`shadow` (a CHECK couples
  them);
- `policy_version` and `model_version_id` (required for `dqn`, FK to `model_versions`);
- `decision`, `disruptive` (CHECK: true exactly for block, isolate and deploy_honeypot)
  and `execution` (CHECK: `recommendation_only`);
- `reason_codes`: the rule policy's reason codes;
- `constraint_violations`: for DQN rows;
- `state_version` and `state`: the inputs, their sources, the fusion evidence, and, for
  the DQN, the observation vector and Q-values. Rule decisions are `rule-input-v2` since
  Phase 5: the inputs carry the memory signal, and the state adds `known_threat`
  (`analyst`, `immune_memory`) and `memory` (the memory context); `rule-input-v1` rows
  have neither;
- `trace_id` and `created_at`.

The table is append-only: a trigger refuses updates. A decision's anomaly result, threat
and model version cannot be deleted while it references them.

**The rule decision is authoritative.** A **shadow DQN decision** is added only when
`IMMUNE_DQN_ENABLED=true` and the registry has an *active* `dqn` version. Activation
requires the acceptance gates ([POLICY_EVALUATION.md](POLICY_EVALUATION.md)) and an
explicit operator step.

`constraint_violations` lists the operator gates the DQN's decision would break for the
same inputs (`packages/response/gates.py`):

- confidence minimums for containment, blocking and isolation;
- isolation corroboration and its criticality limit;
- the honeypot opt-in and its limits;
- `MORE_DISRUPTIVE_THAN_RULE_POLICY`.

A property test shows the rule policy never violates its own gates (20,000 random
states under each of two policies). A Phase 4 executor must never act on a DQN
decision with violations.

The DQN is loaded once at startup, never per event. If it is unavailable, invalid or
incompatible, the worker logs it, exposes `adis_immune_dqn_available 0`, and runs
rule-only (tested).

## 5. Delivery semantics

- **At least once, idempotent.** Offsets are committed only after the whole batch is
  committed to the database or dead-lettered. A crash replays the batch. The anomaly
  link and decisions already exist, so nothing is duplicated (tested with 1, 2 and 10
  deliveries, through the processor and through Kafka).
- **Concurrency.** The per-host lock and the unique keys serialize workers. Six
  concurrent workers on one anomaly create one threat and one decision. Five concurrent
  anomalies of one host share one threat (tested).
- **Transient failures.** Database outages, and broker outages while dead-lettering,
  are retried with backoff (`IMMUNE_MAX_TRANSIENT_ATTEMPTS`,
  `IMMUNE_OPERATION_TIMEOUT_SECONDS`). When the budget is exhausted, the worker stops
  with the batch uncommitted and a restart recovers it (tested). A real PostgreSQL
  outage during processing, and a Kafka outage at startup, both end in exactly one
  decision (E2E).
- **No stall on bad input.** Refused and quarantined records are dead-lettered, and the
  partition continues.

## 6. Observability

Prometheus, low-cardinality labels only; identities go in logs:

| Metric | Labels |
|---|---|
| `adis_immune_anomalies_total` | outcome (processed, duplicate, rejected, quarantined) |
| `adis_immune_rejected_total`, `adis_immune_quarantined_total` | reason |
| `adis_immune_threats_total` | relation (opened, joined, existing, below_threshold) |
| `adis_immune_decisions_total` | policy_type, decision |
| `adis_immune_gate_violations_total` | violation |
| `adis_immune_dqn_available`, `adis_immune_dqn_skipped_total` | —, reason |
| `adis_immune_processing_seconds` | — |
| `adis_immune_database_retries_total`, `adis_immune_kafka_retries_total`, `adis_immune_retry_exhausted_total` | —, —, dependency |

Immune memory adds the `adis_immune_memory_*` metrics (lookups, latency, cache events,
Redis fallbacks, recognition outcomes, policy influence, learning; no fingerprint labels;
[IMMUNE_MEMORY.md](IMMUNE_MEMORY.md) §8).

Structured logs include `anomaly_result_id`, `feature_vector_id`, `host_id`, `trace_id`,
`threat_id`, `threat_relation`, `policy_type`, `decision`, `dqn_decision`,
`gate_violations`, `memory_status`, `memory_recognition`, `memory_fingerprint`,
`memory_revision`, `memory_reason_codes`, `duplicate` and `latency_ms`. The service
serves `/health`, `/ready` (database, Kafka and the processor; it also reports whether
immune memory and its Redis cache are enabled, but Redis is not a readiness dependency:
lookups fall back to Supabase) and `/metrics` on `IMMUNE_HEALTH_PORT` (9108). Compose
runs it as `immune-engine`; Prometheus scrapes it; Grafana has an "Immune engine" row
and an "Immune memory" row.

## 7. Tests

- `tests/unit/immune`:
  - every intake refusal;
  - the evidence coverage, severity bands and rate sources;
  - every operator gate, and the property that the rule policy never violates its own
    gates;
  - the settings;
  - runtime safety: no acting imports, no activation anywhere in `apps/`.
- `tests/integration/immune_engine/test_processor.py` (28 tests on PostgreSQL 17 and the
  Supabase image):
  - low and high anomalies, lineage both ways;
  - 1, 2 and 10 deliveries, concurrent workers and concurrent anomalies;
  - the join, open and threshold rules, and closed threats;
  - known threats, repeated alerts, the alert window, criticality sources and degraded
    confidence;
  - quarantine cases;
  - shadow DQN decisions, violations, own history and replay;
  - append-only and CHECK enforcement, and deletion protection.
- `tests/integration/immune_engine/test_worker.py` (9 tests, real Kafka and PostgreSQL):
  - only final fused anomalies processed; three component scores and five malformed
    records dead-lettered;
  - Kafka redelivery (immune memory looked up once, logged with the decision);
  - transient retries, exhaustion and restart;
  - rule-only operation when the DQN is unavailable or invalid;
  - quarantine of an unstored result;
  - `/health`, `/ready` and `/metrics` on a running worker;
  - the background immune memory learner.
- Immune memory in the decision path: `tests/integration/immune_memory/test_policy.py`
  and `tests/e2e/test_phase5_pipeline.py` ([IMMUNE_MEMORY.md](IMMUNE_MEMORY.md) §7.1).
- `tests/e2e/test_phase3_pipeline.py` (3 tests):
  - real fusion and immune workers, from feature vectors to rule and shadow-DQN
    decisions, with a gated, explicitly activated DQN, redelivery and no records on
    `adis.responses`;
  - a PostgreSQL outage during processing;
  - a Kafka outage at startup.

## 8. Limitations

- Confidence is evidence coverage, not a calibrated probability, until Phase 2 or later
  provides one.
- Asset criticality is configuration; there is no asset inventory yet.
- Immune-memory recognition (Phase 5) matches fingerprints exactly: behavior that
  differs in one activity level is another fingerprint, and there is no similarity
  matching; clusters are never used to decide.
- Recommendations are persisted, not published: Phase 4 reads `policy_decisions`.
  Publishing to `adis.responses` or a recommendation topic is a Phase 4 decision (OD-33).
- A policy-version change records new decisions for replayed anomalies beside the old
  ones. Both remain explainable by their stored state.
