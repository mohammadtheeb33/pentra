# Reproduce and roll back the 2026-10-22 improvement experiments

Results and limitations: [Arabic report](ADIS_IMPROVEMENT_20261022_AR.md).
The preregistered protocol and immutable freezes live in
`ml/experiments/improvement_20261022/`. This is an offline evaluation, with no model
activation or response API calls. The active registry, default fusion policy, DRY_RUN,
approval requirements and response safety gates are unchanged.

## Public datasets

Use Python 3.12 and the project's installed environment. Set
`ADIS_PUBLIC_DATASETS_DIR` to the supplied dataset directory. Limit OpenMP/MKL threads
for repeatable resource use. Choose a **new output directory** when repeating a run;
the original results cannot be overwritten.

```powershell
$env:ADIS_PUBLIC_DATASETS_DIR = 'C:\Users\MO\Desktop\bockmark\data'
$env:OMP_NUM_THREADS = '2'
$env:MKL_NUM_THREADS = '2'
.venv\Scripts\python.exe -m ml.evaluation.detection.improvement train nsl_kdd --out ml/experiments/my_new_run
.venv\Scripts\python.exe -m ml.evaluation.detection.improvement train cicids2017 --out ml/experiments/my_new_run
# Inspect the freezes before opening the evaluation partitions.
.venv\Scripts\python.exe -m ml.evaluation.detection.improvement test nsl_kdd --out ml/experiments/my_new_run
.venv\Scripts\python.exe -m ml.evaluation.detection.improvement test cicids2017 --out ml/experiments/my_new_run
.venv\Scripts\python.exe -m ml.evaluation.detection.improvement test cse_cic_ids2018 --out ml/experiments/my_new_run
```

`train cse_cic_ids2018` is intentionally refused. All nine 2018 files stay external
evaluation data; no target-domain adaptation or threshold fitting was performed.
NSL difficulty, dataset labels, source file and row identifiers never enter the model.
Every evaluation includes all flows, including nonfinite feature rows, without changing
labels. The legacy finite cohort is reported separately for comparison.

Development splits group exact input duplicates; source identifiers and test labels do
not affect assignment. Training alone is sampled to bound cost, preserving rare
families. SELECT and CAL remain separate, and every test row is scored. The public
holdouts have been used previously and rerunning this protocol cannot make them new
independent data. Existing development-to-test duplicate overlap is reported without
removing rows or claiming a clean independent experiment.

The selected models and thresholds are immutable. `--resume` resumes an interrupted
pre-freeze training command from its saved models; it refuses a frozen run. The loaders
allow only explicit sklearn tree types and verify artifact checksums at evaluation.

## Synthetic lab

```powershell
.venv\Scripts\python.exe -m ml.evaluation.detection.improvement_lab validate --out ml/experiments/my_new_run
.venv\Scripts\python.exe -m ml.evaluation.detection.improvement_lab test --out ml/experiments/my_new_run
```

Validation selects fusion weights including single-component ablations, with disjoint
host-hour groups for selection and threshold calibration. Test first reads the reused
LAB-v2 scores, then generates the configuration fixed in `protocol.json`. The main
result includes every event; first-day warm-up and the later period are also reported.
The original generator, shared host identities and synthetic semantics limit the
generalization claim. No synthetic result is evidence of performance on a real network.
The selected threshold is a detection operating point, not a replacement response-tier
calibration or a guarantee on correlated host-hour false alarms. Do not activate it as
an authorization for rate limiting, blocking or isolation.
`test --resume` supports a pre-metric infrastructure/loader repair only, preserving the
same freeze; it cannot overwrite a completed fresh holdout.

## Runtime verification

The single-row IsolationForest scorer builds read-only traversal arrays once when a
model loads. Batch scoring and artifact formats are unchanged. Startup checks the
optimized score against sklearn on a probe. Unit tests compare bootstrap, feature
subsampling, constant leaves, small training sets, thresholds, outliers and concurrent
calls. Both optimized and batch inference keep explicit failure handling.

Run the affected unit suites:

```powershell
.venv\Scripts\python.exe -m pytest tests/unit/detection tests/unit/autoencoder tests/unit/fusion tests/unit/calibration tests/unit/detection_evaluation tests/unit/benchmarks tests/unit/response/test_safety.py tests/unit/execution/test_safety_gate.py
```

This machine's verification harness is under `.verification/improvement-20261022/`.
It creates an isolated Compose project `adis-improve-20261022`, binding PostgreSQL,
Kafka and Redis only to loopback ports 55434, 19092 and 16379. Generated credentials
remain in ignored local files. The live tests operate with DRY_RUN, lab mode off and no
high-impact responses. The before-latency harness substitutes sklearn's reference
single-row scorer, with the same test, models and assertions.

## Preserved artifacts and rollback

Previous `phase7` and `phase7r` models, reports and locked-test ledgers were not replaced.
`previous-artifacts-sha256.json` and `evidence-integrity.json` in the verification
directory record their before/after identity. The new models and prediction arrays
are saved separately in the experiment's ignored `cache/` directories; JSON evidence
is reviewable in the working tree.

The complete source/report patch is saved at
`.verification/improvement-20261022/changes.patch`. Review it before rollback, especially
if further work has happened since this run. From `D:\pentra`, check applicability first:

```powershell
git apply --reverse --check .verification/improvement-20261022/changes.patch
# Only if that check succeeds and these changes are the intended rollback:
git apply --reverse .verification/improvement-20261022/changes.patch
```

This avoids resetting unrelated work or rewriting history. Original experiment models
remain available regardless of source rollback. A failed applicability check should be
resolved by reviewing the affected files rather than forcing a reset. The new model
caches can be retained as rejected-candidate evidence; no cleanup deletes them.
