# Anomaly Fusion Engine — Phase 2 Step 2.7

Fusion combines three complementary anomaly measures into one authoritative Phase 2
result. Isolation Forest scores how easily a behavioral vector is isolated by its
learned trees. The Autoencoder scores reconstruction error relative to a normal-data
calibration. Statistics compares the host with its own recent causal history.
A weighted mean makes their contributions explicit; it does not turn these correlated
signals into an attack probability or authorize a response.

```text
Security Event → Feature Extraction → FeatureVector
                                      ↓
                            IF + AE + Statistical
                                      ↓
                                    Fusion
                                      ↓
                      anomaly_results (committed evidence)
                                      ↓
                     adis.anomalies / detector.anomaly_fused
```

## Runtime and contracts

`python -m apps.detector --fusion` uses the existing detector service lifecycle and
Kafka batch consumer, on a distinct group `adis-fusion`. It consumes canonical
`EventFeatureVector` envelopes from `adis.features`. It calls public `detect_async`
methods of the existing IF, AE and statistical runtimes; it does not consume/join
their independent Kafka output events or call model internals. IF/AE registry loading,
feature encoding and baseline history queries are reused unchanged. No training runs
online and no artifact is reloaded per vector.

Each returned result is revalidated and checked against the input's feature-vector ID,
source event ID, host and feature schema, and the runtime's loaded model version.
Statistical observation/knowledge timestamps must also agree. Scores must be numeric,
finite and within 0..1; booleans and strings are rejected, and no clipping is performed.
The existing result contracts are adapted into `Contribution` records. These retain
the complete bounded component result, result ID, exact model identity, score or an
explicit unavailability reason.

**`adis.anomalies` carries only final results**: `detector.anomaly_fused`, event
version 2 for levelled results (version 1 for `weighted-mean-v1`/`v2`), published by the
fusion worker (ADIS-P2-012). The standalone IF, statistical
and AE modes publish their independent component events (`detector.*_scored`) on
**`adis.detector.scores`**, which is diagnostic only: no later stage may treat a
component score as a final anomaly. Consumers of `adis.anomalies` still check the
event type, because records written before this split (when components shared the
topic) remain until retention removes them. The fusion worker reads `adis.features`,
so neither output topic can create a feedback loop.

## Weights and bounded scores

Central settings default to:

```text
IF weight = 0.4    AE weight = 0.4    Statistical weight = 0.2
final = 0.4 × IF + 0.4 × AE + 0.2 × Statistical
```

Each configured weight is finite, nonnegative and at most 1; their sum must equal 1
within absolute tolerance 1e-9. Invalid configuration fails startup. Effective weights
are normalized by their available sum, including insignificant representation error
in an approximately unit configured sum. The calculation uses `math.fsum` and divides
by the sum of representable effective weights. There is no score clipping.

A nonnegative weighted mean of values in [0,1] lies between their minimum and maximum,
so its final value is also in [0,1]. Runtime validation and boundary/randomized tests
check this invariant. The complete policy and actual effective weights are persisted.

## Strict and degraded policies

`FUSION_MODE=strict` is the default. Under the default algorithm `weighted-mean-v3` (whose
availability rules are those of `weighted-mean-v2`) every detector must return a valid score **or an expected abstention**. The only
expected abstention is statistical warm-up (`insufficient_history`: a host with fewer
than `STATISTICAL_MIN_HISTORY` spaced samples). A new host is therefore scored at once
by IF and AE, with the statistical weight renormalized away (defaults: IF 0.5, AE 0.5,
statistics 0), `degraded=true`, `missing_detectors=["statistical"]` and the reason
codes `DEGRADED_MODEL_SET` and `STATISTICAL_WARMUP` (ADIS-P2-001). Warm-up can never
end by waiting: later events cannot retroactively become causal baseline samples for an
earlier vector, so refusing it would stall every new host forever.

Strict mode still refuses everything that is a genuine failure: a missing, corrupt or
incompatible artifact (startup fails), a schema mismatch, a model runtime failure, an
invalid score (NaN, infinite, out of range, wrong type) or lineage, and invalid
historical provenance. Nothing is saved or published for a refused input.

Every input is classified explicitly:

| Class | Examples | Handling |
|---|---|---|
| Invalid input | undecodable envelope, invalid feature vector | Dead-lettered at once (original bytes, value-free reason); partition continues. |
| Expected abstention | statistical warm-up | Result fused from the remaining detectors, flagged as above. |
| Transient dependency failure | database or broker unavailable; statistical history unreachable | Retried **before any result is saved**: exponential backoff with jitter, a timeout per attempt, at most `FUSION_MAX_TRANSIENT_ATTEMPTS` (30) attempts per operation. Never converted into a degraded result (ADIS-P2-002). When the budget is exhausted the worker exits with the input uncommitted (replayable) for its supervisor to restart. |
| Source not yet committed | feature published before its transaction committed | Awaited up to `FUSION_SOURCE_COMMIT_TIMEOUT_SECONDS` (300 s), then quarantined. |
| Input-scoped integrity failure | input disagrees with stored truth; the host's history provenance is invalid | Quarantined: original record to `adis.deadletter` with `adis-dlq-*` headers (a value-free reason), metric and structured error log; the partition keeps flowing (ADIS-P2-004). |
| System-scoped failure | required detector failing in strict mode; storage rejecting a valid result | Worker stops with the input uncommitted. |

Historical results computed under `weighted-mean-v1` (whose strict mode refused warm-up)
keep validating under v1 rules; the algorithm is part of the policy and of
`fusion_version`, so v1 and v2 results never share an identity.

`FUSION_MODE=degraded` explicitly allows a subset:

- Missing/unavailable artifacts may leave a model slot absent at startup. Missing
  models are retried by restarting the worker after recovery; there is no hot reload.
- Explicit model execution errors mark that detector unavailable for that vector.
  Baseline-source unavailability is a transient failure in both modes (retried, never
  degraded; see the table above). Insufficient statistical history is abstention, so
  its independent warm-up zero is replaced by **null** in the fusion component score.
- Available positive weights are renormalized. Missing AE with defaults yields IF
  weight 2/3 and statistical weight 1/3. Two missing detectors may leave one positive
  contributor. If none of the available signals has positive configured weight, fusion
  fails. Zero-weight signals cannot supply evidence or agreement reason codes.
- Every degraded result includes `degraded=true`, `missing_detectors`, effective
  weights, null missing component scores and per-component unavailability reasons.
  A statistical warm-up result keeps its version/history snapshot for explanation.

Corrupt/incompatible artifacts, a configured version pin mismatch, invalid result
scores or lineage, and corrupt historical provenance fail even in degraded mode.
Explicit model execution failures (including the existing `InvalidScoreError`) may
be classified as `inference_failed`, counted and recorded as absent in degraded mode;
a returned invalid result is always rejected. Unexpected programming exceptions stop
processing. Degradation never bypasses final-result persistence: PostgreSQL is mandatory.

## Detection levels and dynamic thresholds

pentra.pdf §3 step 4 classifies the final score into levels with dynamic thresholds.
Under the default algorithm `weighted-mean-v3` (the `v2` score, unchanged, plus a level)
every result carries `detection_level` and its `level_evidence`
([`packages/fusion/levels.py`](../packages/fusion/levels.py), `adaptive-quantile-v1`).

| Level | Base start (`DETECTION_LEVEL_*`) | Specified action (taken by the rule policy, Phase 3) |
|---|---|---|
| `none` | below 0.3 | none |
| `low` | 0.3 | log and monitor |
| `medium` | 0.5 | enhanced monitoring and access restriction (`rate_limit`) |
| `high` | 0.7 | IP block (`block`) |
| `critical` | 0.9 | isolation (`isolate`) |

Starts are inclusive, like the response policy bands. The specification also pairs high
with isolation and critical with honeypots and forensics; a recommendation is one action
behind one safety gate ([RESPONSE_POLICY.md](RESPONSE_POLICY.md)), and deception stays
opt-in.

**Adaptation.** "Fixed thresholds fail when network patterns change": the starts move
with the host's own context, within bounds.

1. **History.** The host's earlier final scores under the same `fusion_version`, read
   causally from `anomaly_results` (observed before the current vector, whose source
   event was received before the current one) in one round trip of index range scans
   (`packages/database/repositories/score_history.py`): half of
   `DETECTION_LEVEL_MAX_SAMPLES` for the latest `DETECTION_LEVEL_HOST_HOURS`, the other
   half spread over the same UTC hour today and on each of the
   `DETECTION_LEVEL_HOST_HOUR_DAYS` earlier days. Scores at or above the base `high`
   start are excluded: an ongoing attack is never learned as normal.
2. **Context.** The same UTC hour over the last `HOST_HOUR_DAYS` days if it has
   `MIN_HOST_HOUR_SAMPLES` scores (a host busy every night at 02:00 is judged against its
   nights); else the last `HOST_HOURS` with `MIN_HOST_SAMPLES` scores; else **base**
   (warm-up: the base starts, no shift). There is no network-wide context: one noisy
   host would raise every host's starts, and it would cost a large query per vector
   (OD-40).
3. **Shift.** `q` = the `DETECTION_LEVEL_QUANTILE` (0.95) of the context's scores;
   `offset = clamp(q + MARGIN − low, −MAX_LOWER, +MAX_RAISE)` (defaults 0.05, 0.05,
   0.15). Each start `t` becomes `t + offset × (1 − t) / (1 − low)`: the low start moves
   by exactly the offset, higher starts proportionally less, order is kept and every
   start stays in (0, 1). With the defaults the critical start moves by at most 0.021.

A host whose routine scores reach 0.45 gets starts 0.45 / 0.607 / 0.764 / 0.921: its
routine 0.42 is `none` instead of `low`, its 0.55 `low` instead of `medium`, and a
critical score stays critical. A quiet host gets starts lowered by at most 0.05.

**Evidence.** `level_evidence` records the context (`host_hour`, `host`, `base`), the
hour, how many samples were read and used, the quantile, the offset, the four shifted
starts and a SHA-256 of the samples read. Validation recomputes the offset and starts
from the policy, and the level from the starts and the final score; a forged level or
threshold is refused. The level policy is part of `FusionPolicy`, hence of
`fusion_version`: changing a `DETECTION_LEVEL_*` value starts a new scoring version
whose hosts warm up again. The first committed result keeps its level on replay.

**Failures.** A score-history outage is transient (retried before anything is saved,
never replaced by base starts); an invalid stored score quarantines the input
(`history_integrity_failure`).

**Compatibility.** `weighted-mean-v1`/`v2` results have no level; they keep validating,
serialize exactly as before and keep their `fusion_version`. Levelled results are
`detector.anomaly_fused` **version 2**; the immune engine accepts versions 1 and 2.
`anomaly_results.detection_level` holds the level (NULL for earlier results), checked
against the payload.

## Danger escalation (`weighted-mean-v4`, default from 2026-10-27)

The weighted mean `S` measures how unusual a host is. On real traffic it missed blatant
attacks (a 1,000-port scan, a 400 MB upload, a 254-host sweep) whenever the models had
seen unusual data in training, and it says nothing when the models are out of their
domain ([review](PHASE2_REAL_NETWORK_REVIEW_20261027_AR.md)). `packages/fusion/danger.py`
adds explicit, model-free attack patterns over the host vector (pentra.pdf, Danger
Theory), configured by `FUSION_DANGER_RULES`:

| Signal | Feature (5 min unless noted) | medium / high / critical | Condition |
|---|---|---|---|
| `PORT_SCAN` | `unique_destination_ports_5m` | 50 / 150 / 500 | ≤ 1,000 bytes per connection |
| `PORT_SCAN` | `unique_destination_ports_5m` | 120 / 300 / 1,000 | none (scan diluted by heavy traffic) |
| `HOST_SWEEP` | `unique_destination_ips_5m` (2.0) | 50 / 150 / 400 | ≤ 1,000 bytes per connection |
| `HOST_SWEEP` | `unique_destination_ips_5m` (2.0) | 150 / 300 / 600 | none |
| `INBOUND_SCAN` | `external_inbound_ports_5m` (2.0) | 30 / 100 / 300 | ≤ 1,000 bytes per connection |
| `BRUTE_FORCE` | `failed_logins_1m` (1 min) | 5 / 15 / 60 | |
| `PASSWORD_SPRAY` | `failed_login_usernames_5m` (2.0) | 6 / 12 / 40 | |
| `EXFILTRATION` | `external_bytes_sent_5m` (2.0) | 100 MB / 300 MB / 1 GB | |
| `CONNECTION_FLOOD` | `connection_count_1m` (1 min) | 1,000 / 5,000 / 20,000 | |

A rule's value at `medium`/`high`/`critical` scores that level's base start (0.5 / 0.7 /
0.9), linearly in between and approaching 1 above `critical`. The danger score is the
highest rule score (0 when none fires). Then:

- `final_anomaly_score = max(S, danger)`; `anomaly_score` keeps `S` (the specification's
  formula, unchanged) and `danger` keeps every fired rule with its value;
- the level is the higher of the adapted level of the final score and the danger score's
  **base** level, so a host's own noisy history cannot hide an attack pattern;
- `DANGER_SIGNAL` joins the reason codes (at most seven).

Defaults sit above the benign maxima of the synthetic lab and of the owner's real
capture (where browsing reached 79 distinct ports and 101 addresses in 5 minutes, but at
about 9.5 KB per connection, hence the scan condition). A scan mixed into heavy ordinary
traffic dilutes the average connection size, so the unconditional tiers start at about
1.5 times those benign maxima (added after the first real-network run, which missed a
slow scan and a sweep for that reason). Rules on features the vector's feature set lacks
are skipped: with the default feature set 1.0 only `PORT_SCAN`, `BRUTE_FORCE` and
`CONNECTION_FLOOD` apply. Unknown features are refused at startup.

**Compatibility.** `v4` results are levelled `detector.anomaly_fused` version 2 events;
their payload adds `anomaly_score` and `danger`, which the immune engine's intake
validates with the same model. A policy without danger rules hashes exactly as before,
so every stored `v1`–`v3` version and its evidence are unchanged. Offline evaluations
(`ml.evaluation.detection.lab.default_policy`) pin `v3` so recorded results recompute
unchanged.

## Explainability and confidence

`FUSION_HIGH_SCORE` defaults to 0.7. Each positively weighted available score at or above
it contributes its corresponding reason:

- `HIGH_IF_SCORE`
- `HIGH_AE_RECONSTRUCTION_ERROR`
- `HIGH_STATISTICAL_DEVIATION`

Two or more such contributors also yield `MULTI_MODEL_AGREEMENT`. Any absent signal
adds `DEGRADED_MODEL_SET`; a statistical warm-up additionally adds `STATISTICAL_WARMUP`.
These six possible codes form a bounded deterministic set, with no generated prose. They describe component scores, not a statistically calibrated
confidence or a separate alert threshold. No final attack classification is invented.
Confidence is omitted from the event; the reserved nullable database column must remain
null until a later explicitly versioned contract can justify it.

## Policy version, model traceability and identity

`fusion_version` is `<operator revision>:<full SHA-256 of canonical policy JSON>`.
The JSON includes the algorithm revision (`weighted-mean-v3`; `weighted-mean-v1` and
`v2` remain valid for earlier evidence), weights, availability mode, explanation
threshold and, for `v3`, the level policy. Any behavior change therefore changes the version; worker
port/group changes do not. Change `FUSION_POLICY_REVISION` for a deliberate new scoring
pass under otherwise unchanged behavior. Future formula/reason changes must increment
the algorithm revision.

Result UUIDv5 is derived from **feature_vector_id + fusion_version**. A database unique
constraint enforces this pair. The **first committed result wins**, even if concurrent
workers compute different scores or a later deployment has different models, availability
or historical backfills. Replays read the saved result before inference. Model activation
affects newly scored inputs after a worker restart; it does not rewrite prior evidence.
Explicit rescoring uses a new fusion revision and an operator-controlled feature replay.

`model_versions` records exact IF/AE version names and registry UUIDs, and statistical
algorithm, policy and baseline fingerprints. `detector_results` retains each original
result snapshot, including AE raw error/threshold and statistical bounded explanations.
The statistical snapshot also stores the policy values behind its fingerprint
(history horizon, minimum history, sample bound, z threshold and saturation, scale
floors, top-feature bound; ADIS-P2-010). The canonical input fingerprint detects
conflicting duplicates. This is enough to recompute the fusion arithmetic without
retraining models; recomputing a component additionally needs its registry artifact
and, for statistics, the retained history (the stored baseline fingerprint proves that
the same samples were selected). The pre-Phase-3 verification recomputed every score
of a stored row this way, bit-identically.

## PostgreSQL schema

Alembic revision `d8f7a6b5c4e3`, after `c29a471f0d62`, creates private
`adis.anomaly_results`. Supabase platform/Storage migrations do not change.

| Columns | Purpose |
|---|---|
| `id`, `feature_vector_id`, `event_id`, `host_id` | Deterministic final identity and original lineage. |
| `feature_schema_version`, `fusion_version` | Input and fusion behavior versions. |
| `if_score`, `ae_score`, `stat_score`, `final_score` | Nullable absent component scores; mandatory finite bounded final score. |
| `confidence` | Reserved null; no confidence claim. |
| `detection_level` | Level under dynamic thresholds (`none` … `critical`, `weighted-mean-v3`); NULL for earlier algorithms; a CHECK keeps it equal to the payload's value (migration `26057945f6eb`). |
| `degraded`, `missing_detectors`, `reason_codes` | Explicit availability and bounded explanations. |
| `effective_weights`, `model_versions` | Exact arithmetic and detector identities, JSONB. |
| `payload` | Complete final result evidence, including policy, input fingerprint and component snapshots. |
| `trace_id`, `producer`, `created_at` | Original immutable output envelope metadata. |
| `published_at` | Null while delivery is pending; set only after Kafka acknowledgement. |

Scores have database range constraints. JSON container constraints, lineage foreign
keys and unique feature/policy identity supplement application validation. A trigger
prevents changes to saved evidence and makes completed delivery metadata immutable.
RLS is enabled without client policies, following the other private ADIS tables.

Indexes support actual operations: `(host_id, created_at)` for host history; BRIN on
`created_at` for time/retention scans; partial `(created_at, id) WHERE published_at IS NULL`
for bounded delivery recovery. No speculative final-score index is added.

Both source foreign keys use `ON DELETE RESTRICT`. Retention must remove/archive
published anomaly results before their referenced feature vectors/security events.
Pending results must not be deleted. No retention job or deletion tool is introduced.

## Durable order and recovery

For new input:

1. Verify the published canonical feature and source event are committed and consistent.
   Upstream publication precedes commit, so an absent row is retried with uncommitted
   input. Conflicting stored content fails explicitly.
2. Run detectors and fuse. In one transaction insert the complete result with delivery
   pending. `ON CONFLICT DO NOTHING` plus a subsequent read returns the concurrent winner.
3. Publish that **committed row's** original envelope to Kafka with host routing.
4. After broker acknowledgement, commit its `published_at` receipt.
5. Return to the existing batch consumer, which can then commit input offsets.

The result row also acts as the transactional outbox. Each poll (including idle polls)
drains up to 100 pending rows across all policy versions. This supports recovery after
input retention or policy changes. No Redis state or cross-system transaction is needed.
Normal input replay skips already delivered results; a pending result is published
unchanged without rerunning inference.

| Failure boundary | Recovery |
|---|---|
| Before result commit | No output; input remains uncommitted and may be recomputed. |
| After result commit, before Kafka acknowledgement | Durable pending row is republished by recovery. |
| Kafka accepted but acknowledgement/receipt was lost | Identical envelope may be published again; downstream deduplicates by final UUID. |
| After delivery receipt, before input offset commit | Replay sees completed row and skips publication/inference. |
| Database or Kafka outage (including during the statistical history read) | Bounded retries with backoff and jitter before anything is saved; after the budget the worker exits with pending work/offsets recoverable. |
| Invalid feature envelope | Existing DLQ acknowledgement is required before input commit. |
| Source never committed; input or history integrity failure | Quarantined to the dead-letter topic (acknowledged before the offset commit); the partition continues. |
| Model, policy, storage or unexpected code failure | Stop with affected input uncommitted; valid telemetry is not dead-lettered as a model workaround. |

Database rows are one per logical result; Kafka delivery is **at least once**, not
distributed exactly once. Concurrent recovery workers can publish the same immutable
envelope; downstream must deduplicate. Recovery requires a running fusion worker and
its startup requirements. An incompatible deployment can require repair before it runs.

## Observability and verification

The existing health server exposes port 9107 by default. Readiness requires the
database and Kafka, plus policy-appropriate runtime dependencies. Per-host history
insufficiency is a result/strict-processing outcome, not a global health probability.

Metrics use a per-instance registry: `adis_anomalies_total` (delivery outcomes/replays),
`adis_detection_latency_seconds` (dequeue to acknowledged final event, buckets around the
150 ms target of pentra.pdf §3), `adis_fusion_stage_seconds{stage}` (`find`, `detect`,
`score_history`, `save`, `publish`, `mark_published`, retries included),
`adis_model_inference_seconds{detector}`,
`adis_fusion_degraded_total`, `adis_fusion_detector_failures_total{detector,reason}`
(reason `history_retry` counts statistical history outages being retried),
`adis_fusion_statistical_warmup_total`, `adis_fusion_quarantined_total{reason}`,
`adis_fusion_retry_exhausted_total{dependency}`, and fusion-prefixed score, processing
and retry metrics. Counts reflect operations,
not globally deduplicated business totals. Detector/reason labels are bounded; IDs,
host IDs and model versions appear only in structured logs. Raw vectors are not logged.

The compose `app` profile runs the worker as service `fusion` (restart policy, health
check on 9107, no published port); Prometheus scrapes it as `adis-fusion` and the
provisioned Grafana dashboard has a fusion row (final results by outcome, warm-up,
degraded and quarantined inputs, delivery latency p95, retries and exhausted budgets).

[The Step 2.7 verification report](PHASE2_7_VERIFICATION_REPORT.md) records exact suite results,
including the security-event → real feature worker → registry-loaded IF/AE/statistics
→ fusion → PostgreSQL → Kafka test, durable duplicate/crash recovery and earlier phases.

The [pre-Phase-3 completion report](PRE_PHASE3_COMPLETION_REPORT.md) records the
remediation of the Phase 2 audit findings, including new-host, database-outage,
crash-recovery and quarantine tests against real services.

These are implementation checks on synthetic fixtures. Default fusion weights and
reason thresholds need representative labeled evaluation; three agreeing correlated
signals are not three independent scientific confirmations. Hosted deployment, GPU
performance, drift evaluation and production capacity testing remain separate work.
Phase 3, clustering, immune memory, DQN and response actions are not implemented here.
