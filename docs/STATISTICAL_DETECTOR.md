# Statistical anomaly detector — Phase 2 Step 2.5

The statistical detector answers whether a host's current counts, rates or byte totals
depart from its own recent behavior. It complements the trained Isolation Forest:
Isolation Forest measures unusual combinations relative to its training population;
statistics measures individual feature deviations relative to recent host history.
Neither score is a calibrated attack probability. They remain independent outputs.

```text
FeatureVector → Historical Baseline → Statistical Deviation → statistical_score 0..1
```

## Canonical input and features

`packages.statistical.baseline.StatisticalDetector` exposes a pure
`score(current: FeatureVector, history: Sequence[FeatureVector])` uses the existing
canonical schema, with no new telemetry representation. The worker accepts the same
strict `EventFeatureVector` envelope as Isolation Forest. `BaselineSource` separates
history retrieval from scoring so future baseline scopes can be added deliberately.
This step implements only `(host_id, feature_schema_version)` scope.

The 12 windowed numeric features come from the authoritative feature catalog:

| Window | Features |
|---|---|
| 1 minute | `failed_logins_1m`, `connection_count_1m` |
| 5 minutes | `failed_logins_5m`, `successful_logins_5m`, `unique_source_ips_5m`, `unique_destination_ports_5m`, `connection_count_5m`, `bytes_sent_5m`, `bytes_received_5m`, `process_spawn_count_5m`, `unique_processes_5m`, `event_rate` |

`hour_of_day` and `day_of_week` are cyclic calendar coordinates, so ordinary numerical
distance is unsuitable and they are excluded. Values retain their catalog units and
native windows; `event_rate` is events per minute averaged over five minutes. No new
aggregation of raw telemetry occurs in the detector.

## What a historical baseline means

For observation `(as_of, known_at)`, eligible vectors must belong to the same host and
schema and satisfy both:

- `as_of - history_seconds <= historical.as_of <= as_of - MAX_AGGREGATION_WINDOW`;
- `historical.known_at < current.known_at`.

`MAX_AGGREGATION_WINDOW` comes from the catalog and is currently five minutes. The gap
keeps every baseline window disjoint from the current feature windows. A vector with
an earlier event time but equal/later receipt time is excluded, as are current and
future vectors. Neither selection nor scoring uses the wall clock.

One latest eligible observation per UTC five-minute bucket is considered. Walking
backwards through those buckets also enforces at least five minutes between actual
selected timestamps; adjacent buckets alone would not prevent overlapping windows.
This avoids treating thousands of overlapping per-event vectors as thousands of
independent baseline samples. Equal observation/receipt times are ordered by vector ID
in SQL; canonical vectors at the same observation should agree. The pure API rejects
conflicting equal observations rather than averaging them.

Defaults use the previous 24 hours, at most 288 samples and at least 20 samples. Query
results are bounded to twice the sample cap before the spacing pass; final samples are
ordered chronologically. A continuously active host needs at least 100 minutes of
eligible spaced history. Sparse hosts can take longer or remain insufficient. Missing
time buckets are omitted, never filled with invented zero vectors.

## State and point-in-time reads

Supabase PostgreSQL remains authoritative. `DatabaseBaselineSource` uses existing
`adis.feature_vectors` joined to source-event projections for `received_at` (the
canonical `known_at`), host and timestamp. It reads no raw telemetry payloads. No new
table, migration, mutable rolling cache, model artifact or Redis dependency is added.
Restarting the worker rebuilds the baseline from persisted history.

Each inference reads the current stored vector and historical candidates in one
read-only `REPEATABLE READ` transaction. The feature generator publishes before its
database transaction commits: the statistical worker waits/retries until the current
vector is committed and equal to its published record. It cannot mistake that race for
an empty history. Concurrent backfill cannot change a snapshot already being scored.

Historical `known_at` establishes when telemetry was known, not the physical insertion
time of a derived vector. Later backfills of causally eligible observations can change
a later replay's sample set. A baseline fingerprint records the exact selected vectors;
result identity includes this fingerprint. Exact replay needs retained identical history
and policy. This step does not persist immutable historical baseline snapshots.

## Score and explanations

For each feature, compute population mean `mean` and population standard deviation
`stddev` over the selected samples. The effective scale and score are:

```text
scale = max(stddev, absolute_floor, mean * relative_floor)
z = min(abs(current_value - mean) / scale, z_saturation)
feature_score = clamp((z - z_threshold) / (z_saturation - z_threshold), 0, 1)
statistical_anomaly_score = max(feature_score across the 12 features)
```

Defaults: threshold 3, saturation 10, absolute floor 1 for counts/rates, 1024 for byte
totals, and relative floor 0.05. A constant baseline of 2 failed logins and current 80
therefore saturates to 1; current 2 scores 0. This floor also makes zero variance safe.
Using the maximum preserves a single strong feature deviation; it is internal feature
aggregation, not fusion with another detector. Both rises and falls can be anomalous.

The calculation rescales before summing/squaring to avoid overflow with large finite
values. Reported `z_score` is capped at the configured saturation, so it need not equal
the uncapped number of standard deviations. Values outside the canonical contract,
missing fields, NaN, infinity or float64 overflow are rejected; none becomes a score.

If fewer than the configured minimum samples exist, the result is score `0.0`,
`insufficient_history=true`, reason `insufficient_history`, and empty explanations.
This is abstention during warm-up, not evidence that a host is normal. With sufficient
history, output contains at most 12 feature explanations (mean, stddev, effective scale,
capped z, score, floor flag and reason), the highest contributing names (default 3),
sample count, bounds and policy/baseline fingerprints. No full history arrays are emitted.

Every result also carries `policy`: the values its `policy_fingerprint` hashes
(`history_seconds`, `min_history`, `max_samples`, `z_threshold`, `z_saturation`,
`min_scale`, `min_byte_scale`, `relative_scale`, `top_features`). A stored result can
therefore be explained, and recomputed from retained history, without the configuration
that was active when it was produced (ADIS-P2-010). Validation rejects a result whose
values disagree with its fingerprint. Storing the values does not change fingerprints,
so result identities are unchanged.

## Worker and independent output

Run the existing service in two separate processes:

```sh
python -m apps.detector                 # Approved registry-backed Isolation Forest
python -m apps.detector --statistical   # Host baseline statistics; no trained model
```

`make statistical-detector` is equivalent to the second command. Statistical settings
compose application, Kafka, database and shared worker controls plus `StatisticalSettings`.
Only database and Kafka credentials are needed. `--statistical` and `--local-artifact`
are mutually exclusive. Configuration is listed in [DEVELOPMENT.md](DEVELOPMENT.md).

The default statistical consumer group is `adis-statistical-detector`; it must differ
from `DETECTOR_CONSUMER_GROUP` (default `adis-detector`) so both workers receive each
feature. Use distinct groups for additional independent policies. Shared batch, poll,
publish-timeout and Kafka backoff settings still apply. Statistical health defaults to
port 9105; Isolation Forest stays on 9104. Worker/policy changes take effect on restart.

Both publish component scores to **`adis.detector.scores`**, keyed by host with the
original trace ID. That topic is diagnostic: final anomalies come only from the fusion
worker, on `adis.anomalies` (ADIS-P2-012).

| Detector | Envelope event type | Score field |
|---|---|---|
| Isolation Forest | `detector.isolation_forest_scored` | existing `anomaly_score` |
| Statistical | `detector.statistical_scored` (version 1) | `statistical_anomaly_score` |

The Python statistical result also exposes `.statistical_score`. Consumers identify the
detector by event type; the Isolation Forest contract is unchanged. Statistical output
includes input event/vector IDs, host, schema, observation/knowledge time and inference
time. Its UUID5 combines input vector ID, algorithm version (`host-zscore-v1`), policy
fingerprint and baseline fingerprint. Fixed inputs/history/policy yield the same score
and ID on retries; inference timestamps can differ. Changed backfills/policies get a new
ID instead of conflicting same-ID scores. Delivery remains at least once.

This deterministic, unfitted algorithm needs no model registry entry. Its revision and
policy fingerprint supply algorithm/policy identity. The single existing registry still
governs fitted Isolation Forest artifacts; no second registry is introduced. There is
no fusion or combined threat score. Step 2.6 adds a separate
[Autoencoder](AUTOENCODER.md) through the same independent worker interface.

## Availability and observability

- Missing history for a committed valid host: publish explicit warm-up result.
- Database outage: retry with Kafka backoff, readiness 503, no zero prediction, no DLQ,
  no offset commit. Recovery clears the unavailable state on successful scoring.
  Shutdown interrupts backoff safely.
- Current feature not yet committed or no longer retained: retried the same way for at
  most `DETECTOR_SOURCE_COMMIT_TIMEOUT_SECONDS` (300 s), then quarantined: the original
  record goes to `adis.deadletter` with a value-free reason
  (`BaselineSourceNotCommittedError`) and the partition continues (ADIS-P2-004).
- Missing/corrupt selected source provenance or persisted/published disagreement: the
  input is quarantined the same way (`BaselineIntegrityError`), never scored and never
  counted as invalid input; the worker keeps consuming. Repair the source data, then
  replay the quarantined record if needed.
- Quarantines are counted by `adis_statistical_quarantined_total{reason}` and logged
  with action `detector_input_quarantined`.
- Invalid current envelope/vector: existing sanitized dead-letter path; commit only
  after the broker acknowledges the DLQ record.
- Publish outage: existing bounded-attempt timeout and retry loop; commit only after
  every output in the batch is acknowledged.
- Redis outage: no direct statistical dependency or fallback is involved. Upstream
  services may have their own Redis dependencies.

If retention permanently removes the current vector, it is quarantined after the bounded
wait above rather than blocking its partition. Keep source events and feature history
aligned; orphaned data is never scored silently. Liveness remains 200 while readiness reflects
Kafka and authoritative-history availability.

Structured success logs include `detector=statistical`, feature/event ID, host, score,
history size, insufficiency and latency. Logs omit raw feature values and baseline
arrays. Prometheus metrics use `adis_statistical_` prefixes: `inferences_total` with
bounded `scored`, `insufficient_history`, `failed` outcomes; `anomaly_score`,
`inference_duration_seconds` (includes history retrieval), `history_size`,
`history_retries_total`, `publish_retries_total`, `invalid_vectors_total`. There are no
host/vector labels. The worker exposes `/health`, `/ready`, `/metrics` using existing
service infrastructure; IF metric names remain intact.

## Limitations

Defaults are initial heuristics, not production calibration. Mean/stddev is sensitive
to outliers and baseline contamination; prolonged or gradual malicious activity can
become baseline behavior. Max-feature scoring increases opportunities for false alerts.
There is no seasonality, feature correlation, missing-telemetry confidence, cohort
fallback, robust quantile model or representative labeled evaluation yet. Existing
zero-for-no-events features cannot distinguish inactivity from missing telemetry.

The implementation is lightweight statistically but queries PostgreSQL per vector.
The host/window index narrows history; SQL still scans/ranks eligible rows within that
lookback, so bounded output does not bound database work. Profile at production rates
before adding incremental state or a disposable Redis cache. Event-driven sampling
favors active periods and can miss quiet-period behavior. Source-event retention and
immutable replay snapshots remain operational debt. Scores are transported in Kafka;
durable score storage, dashboards, fusion and later detectors remain separate work.

Executed verification: [PHASE2_5_VERIFICATION_REPORT.md](PHASE2_5_VERIFICATION_REPORT.md).

## Seasonal statistics of entity windows (`entity-seasonal-v1`, Step 2.21-b)

Feature set 5.0 entity windows have their own statistical detector
(`packages/statistical/seasonal.py`, runtime `apps/detector/seasonal.py`). Fusion runs it
inside the window worker; it is not a standalone worker.

- **Reference.** For a window at `t`, the reference is the entity's own complete windows
  (tick trigger, `state_complete`) within `STATISTICAL_SEASON_MARGIN_MINUTES` of
  `t − w weeks`, for `w = 1 … STATISTICAL_SEASON_WEEKS` (4). That is the same time of
  week, so the weekly rhythm of lectures, nights and weekends is the baseline.
- **Bounds.** Each week keeps its newest `MAX_SAMPLES / WEEKS` windows. The reference is
  read in one query from `feature_vectors (host_id, window_end)`
  (`SeasonalHistoryRepository`).
- **Score.** For ten volume features (outbound flows, peers, bytes, failures, flows per
  hour, external bytes per hour, inbound flows, sources and bytes, DNS flows):
  `z = max(0, x − median) / max(1.4826·MAD, floor, relative·median)`, capped at the
  saturation. The score rises linearly from the threshold to saturation, and the
  detector's score is the highest feature score.
- **Only rises count**, because a quiet hour is not evidence of an attack.
- **Warm-up.** Fewer than `STATISTICAL_SEASON_MIN_HISTORY` reference windows is warm-up:
  an expected abstention, never a zero that means normal. A new address therefore has
  no seasonal statistics for its first week.
- **Contract.** The result is a `StatisticalResult` with
  `algorithm_version = "entity-seasonal-v1"` and a `SeasonalPolicy`, whose fingerprint
  hashes every `STATISTICAL_SEASON_*` value. A deviation's `baseline_mean` and
  `baseline_stddev` are the reference's median and `1.4826·MAD`. `host-zscore-v1` and
  its stored results are unchanged.

Not built yet:
- the fallback to role quantiles for addresses without their own weeks (plan 2.21-b);
- calendar periods (holidays, exams) left out of the reference.
