# Execution eligibility (pre-Phase-4 interlock)

A rule decision says what the evidence suggests. Acting on it changes a host or the
network, so before Phase 4 executes anything, the immune engine records, for every
authoritative rule decision, **whether a response executor may act on it at all** and
every reason it may not. The verdict is stored once per decision in
`adis.execution_eligibility` and never changes. The response engine
([RESPONSE_ENGINE.md](RESPONSE_ENGINE.md)) reads it; it is one of the gates in front of
every active response.

This interlock was added on 2026-10-01, after the
[audit follow-up](AUDIT_FOLLOW_UP_REPORT.md) and before Phase 4, together with
ground-truth labels and detection calibration. It executes nothing.

## 1. The verdict

`packages/response/eligibility.py::assess` (pure, versioned `eligibility-v1`). Only the
**active responses** (`rate_limit`, `deploy_honeypot`, `block`, `isolate`) can be
eligible. Passive decisions (`no_action`, `monitor`, `alert`) have nothing to execute:
they are recorded as not eligible, with no blocker and without querying anything.

An active response is eligible only if **all** of these hold; each failure is recorded as
a blocker:

| Condition | Blocker |
|---|---|
| An approved calibration exists for the anomaly's fusion version in `IMMUNE_CALIBRATION_ENVIRONMENT` | `DETECTION_NOT_CALIBRATED` |
| It was measured on the same detectors (registry versions, statistical policy) as the anomaly | `CALIBRATION_MODEL_MISMATCH` |
| The decision's tier (`rate_limit`; `block` and `deploy_honeypot` count as `block`; `isolate`) has a calibrated threshold | `NO_CALIBRATED_THRESHOLD` |
| The final anomaly score reaches that threshold | `SCORE_BELOW_CALIBRATED_THRESHOLD` |
| All three detectors contributed (not degraded) | `DEGRADED_DETECTION` |
| The feature window has evidence | `NO_EVIDENCE` |
| Every event of the window came from a source trusted for the host | `UNTRUSTED_SOURCE_IN_EVIDENCE` |

**Trusted evidence.** The ingestion API records, per event, the submitting client and its
*host scope* (`adis-ingest-host-scope` header, then `metadata.adis_ingestion.host_scope`,
which producers cannot supply):

- `exclusive`: the client may write this host only (`API_INGEST_CLIENT_HOSTS` lists exactly
  one host), typically the host's own agent;
- `shared`: the client may write several listed hosts (a network sensor). Its events are
  trusted only if the client is in `IMMUNE_ACTION_TRUSTED_CLIENTS`;
- `unbound`: the client may write any host, or the event has no provenance.

Windowed features aggregate every event of the host, so one untrusted event could have
shaped the score. Requiring all of them to be trusted means no client that can write other
hosts' telemetry can drive an action against this one (OD-34).

The record (`execution_eligibility`) holds the decision, the verdict, the blockers, the
calibration relied on, the assessment version and the evidence (score, degradation, source
counts by trust and the listed clients, window, tier and threshold). CHECK constraints
make `eligible` true exactly for an active response without blockers, and require a
calibration for every eligible verdict. A trigger refuses updates.

## 2. Ground truth and calibration

Calibration answers, per fusion version and exact detector set: *from which final anomaly
score may each response tier act, so that on labelled benign observations its
false-positive rate stays below the operator's target?* The bound is a one-sided
Clopper-Pearson upper limit, so small samples cannot pass by luck; a more disruptive tier
never gets a lower threshold than a less disruptive one.

The bound needs independent samples, and consecutive observations of one host are not:
they share their aggregation windows. `compute` therefore counts **independence units**,
one host within one UTC hour of the event's time (`cp-fpr-v2`): a benign unit is a false
positive when any of its observations reaches the threshold, and the bound is computed
over units. With 480 benign units (four lab days of five hosts) the 0.5 % `isolate` target
is unreachable even with zero false positives, so `isolate` gets no threshold and stays
blocked until enough units are labelled (about 600). `cp-fpr-v1`, which counted every
observation as independent, exceeded its targets on every Phase 7 locked test
(ADIS-P7-001); it remains readable for calibrations stored before the change. The
guarantee still assumes that the labelled period represents the period the calibration is
used in: a shift in benign behavior is not covered by either version.

Operator workflow (all synthetic, lab-only labels come from the generator itself):

```bash
python -m ml.datasets.lab_scenarios generate --out lab-run --run-id run-1 --start 2026-10-01T00:00:00Z
LAB_INGEST_TOKENS=... python -m ml.datasets.lab_scenarios post lab-run/events.jsonl --url http://127.0.0.1:8000
python -m ml.datasets.labels lab-run/labels.jsonl --labelled-by alice
python -m ml.evaluation.calibration compute --fusion-version '<revision>:<sha256>' --environment lab
python -m ml.evaluation.calibration approve <calibration-id> --actor alice --reason "lab run 1 reviewed"
```

- `event_labels` holds one label per stored event (append-only; never read by feature
  extraction or training). Imports are all or nothing.
- `detection_calibrations` holds measured candidates; measurements are immutable, the
  lifecycle only moves forward (`candidate → approved → retired`), and at most one
  calibration per fusion version and environment is approved (partial unique index).
- A calibration measured on lab traffic authorizes the lab environment only
  (`IMMUNE_CALIBRATION_ENVIRONMENT`, `lab` in development and test, explicit elsewhere).

## 3. Settings

| Variable | Default | Meaning |
|---|---|---|
| `IMMUNE_CALIBRATION_ENVIRONMENT` | `lab` (development/test only) | The environment whose approved calibrations the immune engine honors. |
| `IMMUNE_ACTION_TRUSTED_CLIENTS` | empty | Multi-host clients whose events count as trusted evidence. |
| `IMMUNE_CALIBRATION_CACHE_SECONDS` | 30 | How long an approved calibration is cached per fusion version. |
| `API_INGEST_CLIENT_HOSTS` | empty | `client=host[|host...]`; one host makes the client `exclusive`. |

## 4. Observability

`adis_immune_execution_eligibility_total{outcome}` (eligible, blocked, passive) and
`adis_immune_execution_blockers_total{blocker}`; each processed anomaly's log carries
`execution_eligible` and `execution_blockers`.

## 5. Tests

`tests/unit/response/test_eligibility.py` (the verdict), `tests/unit/calibration`
(threshold computation, lab scenarios, labels), `tests/unit/normalizer/test_host_scope.py`
(the host scope is carried from the API to the stored event),
`tests/integration/database/test_calibration.py` (labels, calibration lifecycle, sealed
measurements, the eligibility CHECKs). The immune engine's recording of real verdicts
(evidence query, calibration lookup) is exercised by the Phase 4 integration and
end-to-end tests ([RESPONSE_ENGINE.md](RESPONSE_ENGINE.md#9-tests)).

## 6. Limits

- No real labelled data exists; the lab scenarios are synthetic and describe the lab only.
- The calibration's false-positive bound holds for the labelled population; drift after
  approval is not detected (re-calibrate per model deployment).
- Host scope is as good as `API_INGEST_CLIENT_HOSTS`: a client listed with one host is
  trusted for it.
