# Threat Clustering

Threat clustering groups similar final anomalies into **possible common campaigns**:
the same unusual behavior seen on several hosts, or repeatedly on one. It is part of
Phase 3 (immune memory). It uses DBSCAN, which finds dense groups of any shape, needs no
preset number of clusters, and leaves isolated anomalies as noise instead of forcing
them into a group.

Clustering **describes; it never acts**:

- a run publishes nothing to Kafka, calls no response policy and has no decision field;
- its only effect on threats is `threats.cluster_id`;
- tests fail if clustering code imports response, Kafka or network code.

Whether a campaign needs a response stays with later, separately governed stages.

```text
anomaly_results + feature_vectors (derived only)
        ↓  latest result per vector, score ≥ CLUSTER_MIN_ANOMALY_SCORE, detection window
cluster-features-v1  (12 axes: log10(1 + windowed behavioral feature))
        ↓  DBSCAN (eps, min_samples), deterministic order
clusters: ids · metadata · explanations · quality · stability
        ↓  one transaction
cluster_runs / clusters / cluster_members   +   threats.cluster_id
```

Run it with `python -m apps.immune_engine cluster` (see
[DEVELOPMENT.md](DEVELOPMENT.md#threat-clustering)). The code lives in:

- `packages/clustering` (representation, contracts, engine);
- `packages/database/repositories/clusters.py`;
- `apps/immune_engine/clustering.py` (the service).

## What is clustered, and what never is

- **Items.** Final fused anomaly results (`adis.anomaly_results`) detected in the
  window `[since, until)`, using the existing BRIN index on detection time. Only the
  latest result per feature vector counts, so one event is never counted twice under
  two fusion policies, and only when its final score is at least
  `CLUSTER_MIN_ANOMALY_SCORE`.
- **Representation `cluster-features-v1`.** The 12 windowed behavioral features of
  feature set 1.0, each as `log10(1 + value)`: login failures and successes, source
  addresses, destination ports, connections, bytes sent and received, process spawns
  and names, event rate. Distances count orders of magnitude. The transform is
  data-independent, so `CLUSTER_EPS` means the same in every run and no scaler is
  fitted or stored.
- **Excluded on purpose:**
  - calendar features, since a campaign spans hours and days (its time range is
    metadata instead);
  - host and every other identifier, because the same behavior on different hosts
    should group together;
  - raw telemetry and payloads: user names, addresses, command lines and other
    possible secrets.

  The loader reads only `anomaly_results` and `feature_vectors`. From the result
  payload it reads just the statistical detector's top-feature names, never
  `security_events`, and a test pins that SQL. `AnomalyPoint` accepts exactly the 12
  numeric features, finite and non-negative; any other field is refused.
- **Bound.** More than `CLUSTER_MAX_ITEMS` qualifying anomalies (default 20,000) refuse
  the run rather than silently sampling. At that size one run took 3.3 s, or 18.8 s
  with 10 stability rounds (single process, development machine).

## DBSCAN run

- `CLUSTER_EPS` (default 1.0) is an inclusive radius. `CLUSTER_MIN_SAMPLES` (default 3)
  counts the point itself and is also the smallest possible cluster. The metric is
  Euclidean.
- **Deterministic.** Inputs are ordered by anomaly id before fitting. The same set of
  anomalies therefore yields the same labels, core points and border assignments in
  any arrival order. Bootstrap and silhouette sampling use `CLUSTER_SEED`.
- **Defaults.** Synthetic campaigns (brute force, port scan and exfiltration, each over
  several hosts, plus scattered one-off anomalies) were recovered exactly for `eps` from
  0.75 to 2.0 over 10 seeds: adjusted Rand index 1.0, no mixed cluster, and no one-off
  pulled into a cluster. 1.0 sits in the middle of that range. This calibrates the
  defaults on synthetic data only; tune them on real telemetry, for example with a
  k-distance plot.

## Identity: runs and cluster IDs

- **Run id.** A UUIDv5 of the parameters (algorithm, feature set, eps, min_samples,
  thresholds, seed), the window and the SHA-256 of the sorted input ids. Re-running an
  identical run stores nothing new (the repository reports `stored: false`).
- **Cluster id.** A UUIDv5 of the run id and the cluster's sorted member ids. The DBSCAN
  label is kept as `label`.
- **Snapshots.** A run is an immutable snapshot of one window; clusters are not merged
  across runs. A campaign seen in consecutive windows gets one cluster per run. Linking
  them across runs (lineage) is future work (OD-30).

## Metadata and explanations

Every cluster stores:

- its size and core point count;
- how many distinct hosts it spans;
- `first_seen` and `last_seen`, the observation times of its members;
- the mean and maximum final score;
- its centroid in the clustering space;
- its radius (mean distance of the members to the centroid);
- its stability;
- each member's distance to the centroid and whether it is a core point.

The **explanation** uses derived, bounded terms only:

- `distinguishing_features`: the features whose cluster median differs most from the
  median of all anomalies in the run. Each entry gives a direction (`higher`, `lower`,
  or `similar` when within 0.05 orders of magnitude), the effect in orders of
  magnitude, and both medians in feature units.
- `reason_code_share`: the share of members carrying each fusion reason code.
- `statistical_top_feature_share`: how often the statistical detector named each
  feature.
- `codes`, from a fixed vocabulary:
  - `MULTI_HOST` or `SINGLE_HOST`;
  - `HIGH_DETECTOR_AGREEMENT`, when at least half the members carry
    `MULTI_MODEL_AGREEMENT`;
  - `STATISTICAL_WARMUP_DOMINANT`, when at least half were scored before their host had
    a baseline;
  - `STABLE`, `UNSTABLE` or `STABILITY_NOT_EVALUATED`.

The operator summary printed by the CLI contains counts, quality and cluster codes,
never member identities.

## Quality (no labels)

ADIS has no labelled campaigns, so quality is measured without ground truth and nothing
here is an accuracy claim. Each run stores:

- counts: input, clustered, noise, noise ratio, and cluster sizes (min, median, max);
- **silhouette**, **Davies–Bouldin** and **Calinski–Harabasz** over clustered points
  only, excluding noise. They need at least 2 clusters and are `null` otherwise. The
  silhouette uses a seeded sample of at most `CLUSTER_SILHOUETTE_SAMPLE_SIZE` points;
- mean cluster radius and the minimum distance between centroids;
- **clusterwise bootstrap stability** (Hennig, 2007). DBSCAN is refitted on
  `CLUSTER_STABILITY_ROUNDS` seeded subsamples of `CLUSTER_STABILITY_FRACTION` of the
  anomalies, and a cluster's stability is its mean best Jaccard similarity with the
  refitted clusters. Below `CLUSTER_MIN_STABILITY` a cluster is flagged `UNSTABLE`. The
  run records the mean stability and the number of unstable clusters.

Silhouette favours convex clusters and so understates DBSCAN's density-shaped clusters.
Read it together with stability and noise ratio.

## Persistence

Alembic revision `1f2c3adc231c` adds three private tables (RLS, no client access):

| Table | Holds |
|---|---|
| `cluster_runs` | Algorithm, feature set, parameters, window, input SHA-256, input, clustered, noise and cluster counts, quality. |
| `clusters` | One row per cluster: run, label, size, core and host counts, seen range, scores, radius, stability, centroid, explanation. |
| `cluster_members` | `(cluster_id, anomaly_result_id)`, the run, core flag and distance to the centroid. |
| `cluster_noise` | `(run_id, anomaly_result_id)` for every anomaly DBSCAN left as noise in the run (revision `9c4e2b7a1d35`). |

Guarantees enforced in the database:

- **Immutable.** A trigger refuses updates to all three tables.
- **Consistent counts.** `input_count = clustered_count + noise_count`, and similar
  checks for sizes, scores and stability.
- **One cluster per run.** `cluster_members.run_id` must match its cluster's run
  (composite foreign key), and `(run_id, anomaly_result_id)` is unique, so an anomaly
  belongs to at most one cluster per run.
- **Retention order.** Anomaly results in a cluster cannot be deleted (`RESTRICT`).
  Retention deletes whole runs first; that cascades to clusters and members and sets
  referencing `threats.cluster_id` to null.

Noise points are stored row by row in `cluster_noise`, so every input anomaly of a run
is either a member or noise. The rows and the run's `noise_count` are written together
from the same list, in one transaction. Like the other clustering tables, the rows are
immutable (an update trigger). `ClusterRepository.noise(run_id)` lists a run's noise, and
`noise_runs(anomaly_result_id)` lists the runs that left an anomaly unclustered. This
fixes audit finding ADIS-P3-008 ([PHASE_3_AUDIT.md](PHASE_3_AUDIT.md)).

## Threat references

`threats.cluster_id` now has a foreign key to `clusters.id` (`ON DELETE SET NULL`) and
an index (OD-30). The migration clears any earlier values, which could not refer to
anything. With `CLUSTER_ASSIGN_THREATS=true` (default), after storing a run each threat
containing clustered events is pointed at the run's cluster holding most of them. Ties
go to the smallest cluster id. Two rules protect existing references:

- a threat already pointing at a cluster of a **newer** run (later window end, then
  later creation) keeps it, so older windows never overwrite newer evidence;
- threats with only noise events are left alone.

Only `cluster_id` changes, never status, severity, `known_threat` or scores. Analysts
may still set or clear a threat's cluster, and the threat repository refuses unknown
clusters.

## Tests

- `tests/unit/clustering` (71 tests), checking:
  - the representation and refusal of anything but the 12 derived features;
  - exact recovery of synthetic campaigns over 8 seeds;
  - order-independence and content-addressed ids;
  - DBSCAN boundaries: `eps` inclusive at exactly one order of magnitude, the
    `min_samples` threshold, empty input;
  - metadata, explanations and the majority rule;
  - quality measures and their undefined cases, seeded stability and a fragile cluster
    flagged `UNSTABLE`;
  - that a run can never request a response;
  - static checks that clustering code imports nothing that could act, that the loader
    reads only derived tables, and that threat assignment writes only `cluster_id`.
- `tests/integration/database/test_clusters.py`: latest-result and score-threshold
  loading, idempotent storage, threat references (dominant cluster, newer-run
  protection, noise-only threats), immutability, one cluster per run, retention and
  `SET NULL`.
- `tests/integration/immune_engine`: the service end to end, rerun idempotency, the
  oversized-window refusal, disabled threat references, and the CLI as a real
  subprocess.
- A mutation check broke each of 10 behaviors (sort order, seeding, majority, run
  identity, noise handling, stability flag, explanation reference, latest-result SQL,
  dominant-cluster vote, newer-run protection); a test failed each time.

## Limitations and next steps

- Defaults are calibrated on synthetic data only. Real campaigns need tuning and, once
  labels exist, external validation (for example adjusted Rand index against analyst
  labels).
- A campaign in consecutive windows gets one cluster per run. Cross-run lineage, for
  example by member overlap, is not implemented (OD-30).
- Runs are one-shot jobs; nothing schedules them yet. A future immune engine service
  would run them periodically.
- The behavioral space treats all 12 features equally. Feature weighting and additional
  signals (such as the statistical top features as axes) would need a new feature-set
  version.
