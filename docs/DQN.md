# Deep Q Network

ADIS's first learned response policy: a Deep Q Network (DQN) trained offline in the
reinforcement-learning environment ([REINFORCEMENT_LEARNING.md](REINFORCEMENT_LEARNING.md)).
Trained models are sealed in the model registry ([MODEL_REGISTRY.md](MODEL_REGISTRY.md))
and become **candidates** only by passing the acceptance gates of the policy evaluation
([POLICY_EVALUATION.md](POLICY_EVALUATION.md)).

The DQN is **recommendation-only**. It returns a decision with its Q-values and never
executes anything. The immune engine ([IMMUNE_ENGINE.md](IMMUNE_ENGINE.md)) can load an
explicitly activated version as a **shadow** policy. Its decisions are stored beside
the authoritative rule decision, with the operator gates they would violate, and they
are never acted on.

| Part | Location | Role |
|---|---|---|
| Policy package | `packages/dqn` | Observation/action contract and encoding, Q network, artifact format, recommendation-only inference. Loaded by the immune engine; imports no `ml` code. |
| Registry adapter | `packages/model_registry/dqn.py` | Validator for the `dqn` family, installed by `create_registry`. |
| Training | `ml/training/dqn` | Replay buffer, epsilon schedule, trainer, checkpoints, metrics, registry publication and CLI. |

## 1. Recommendation-only, by construction

- **The artifact cannot claim more.** `DQNMetadata.execution` accepts only
  `recommendation_only`. An artifact declaring anything else fails validation and never
  loads (tested with an edited manifest).
- **The policy can only read and recommend.** `DQNPolicy` exposes `metadata`, `weights`,
  `weights_sha256`, `policy_version`, `q_values()` and `recommend()`, and nothing else
  (tested). Every `DQNRecommendation` carries `execution="recommendation_only"` and
  `disruptive=true` for `block`, `isolate` and `deploy_honeypot`.
- **Nothing that can act is imported.** `packages/dqn` may import only the standard
  library, NumPy, PyTorch, Pydantic, `packages.config` and `packages.response` (import
  allowlist test).
  `ml/training/dqn` never imports `apps`, Kafka or HTTP clients. Its training core
  (trainer, replay, metrics, checkpoints) does not import the registry or the database
  either.
- **Training is offline only.** The trainer accepts only a `ResponseEnvironment`, and
  only over the simulator or a historical replay (`DQNTrainingError` otherwise; tested
  with a duck-typed "live" environment and with a custom source claiming
  `kind="simulated"`).
- **Training never promotes a model.** `train_registered` stops at a sealed artifact in
  `training`. Only the acceptance gates of `python -m ml.evaluation.policies` can make it
  a candidate, and activation remains an explicit operator action
  (`python -m packages.model_registry activate ...`).
- **Even an active DQN only shadows.** The immune engine loads it only with
  `IMMUNE_DQN_ENABLED=true`, and only the registry's *active* version. Its decisions are
  stored with `role = 'shadow'` and `execution = 'recommendation_only'` (database
  CHECKs), and the rule decision stays authoritative. A test pins the modules under
  `apps/` that may import `packages.dqn` to the reviewed wiring
  (`apps/immune_engine/processor.py` and `service.py`). Another test fails if any module
  under `apps/` imports `ml`.

The Phase 4 response engine executes only authoritative rule decisions, behind its central
safety gate and audit trail ([RESPONSE_ENGINE.md](RESPONSE_ENGINE.md)); it never reads a
shadow DQN decision. Each shadow decision records the operator gates it would violate
(`packages/response/gates.py`), and any future executor of learned recommendations must
never act on a decision with violations (OD-32).

## 2. Algorithm

| Element | Implementation (defaults) |
|---|---|
| Q network | MLP: 16 inputs → ReLU hidden layers `(64, 64)` → 7 linear outputs, one Q-value per action. Initialized from `seed` with a local generator (no global RNG use). |
| Target network | A copy of the Q network, never trained directly. Every `target_sync_interval` (500) gradient updates it is overwritten with the online weights (hard update). |
| Experience replay | Ring buffer of `replay_capacity` (50,000) transitions `(s, a, r, s', terminated)`. Learning starts once `warmup_steps` (1,000) are stored. Minibatches of `batch_size` (64) are drawn uniformly with replacement. |
| Epsilon-greedy | ε decays linearly from `epsilon_start` (1.0) to `epsilon_end` (0.05) over `epsilon_decay_steps` (10,000) environment steps. Exact greedy ties go to the least disruptive action. |
| Batch training | Every `train_every` (1) steps after warmup: Huber loss (`huber_delta` 1.0) between `Q(s, a)` and the TD target, Adam (`learning_rate` 5·10⁻⁴), gradient norm clipped at `gradient_clip_norm` (10). A non-finite loss stops training. |
| TD target | `r + γ · (1 − terminated) · Q_target(s', a')`, γ = `gamma` (0.95). With `double_dqn` (default), `a'` is the online network's greedy action. Otherwise it is the target network's maximum. A truncated episode still bootstraps; a terminated one does not. The environment ends every episode by truncation, never termination ([REINFORCEMENT_LEARNING.md](REINFORCEMENT_LEARNING.md) §2). |
| Model selection | Every `evaluation_interval` (25) episodes and after the last one, the greedy policy plays `evaluation_episodes` (20) validation episodes. The weights with the best mean reward are shipped. |
| Held-out test | After training, the shipped policy, the baseline policy (`packages.response`, default thresholds) and a random agent each play `test_episodes` (100) test episodes. |

All values are `DQNParameters` fields: strict, validated, and recorded in the registry
and the artifact. Validation also enforces `batch_size ≤ warmup_steps ≤
replay_capacity`, `epsilon_end ≤ epsilon_start`, γ < 1 and a budget of at most 2
million network parameters.

## 3. Seed control

One `seed` drives everything through independent `numpy.random.SeedSequence` streams:

| Stream | Used for |
|---|---|
| network | weight initialization (`torch.Generator`) |
| 0 | the scenario of training episode *i* |
| 1 | validation episodes (model selection) |
| 2 | test episodes (final comparison) |
| 3 | exploration and replay sampling |
| 4 | the random reference agent |

Training, validation and test therefore never share an episode (tested over 1,000
seeds per stream). Two runs with the same parameters produce bit-identical weights,
histories and test results (tested); a different seed gives different ones. This holds
on CPU. CUDA kernels may not be bitwise deterministic.

## 4. Checkpoints

With a checkpoint directory, the trainer writes `checkpoint.pt` every
`checkpoint_every` episodes and after the last. It contains:

- the online, target and best weights;
- the Adam state and the replay buffer;
- the exploration generator's state;
- the counters and the full history.

Writes are atomic (temporary file, `fsync`, rename). The file holds tensors and plain
values only and is read back with PyTorch's restricted `weights_only` loader, under a
size bound derived from the parameters.

- **Resuming is exact.** A run stopped after any checkpoint and resumed produces the same
  weights, history and evaluations as an uninterrupted run (tested, also through the
  registry). Resuming a finished run reproduces the identical artifact bytes. The
  registry needs exactly that to recover from an upload failure.
- **Nothing is replaced silently.** A new run refuses a directory that already holds a
  checkpoint, and resuming requires `resume=True` and an existing checkpoint.
- **Only the same run resumes.** A checkpoint records a fingerprint of the parameters,
  the environment (reward and scenario source included), and the model name and
  version. A mismatch is refused (`DQNArtifactError`), as is a corrupt or foreign file.

## 5. Tracked metrics

Every training episode records `EpisodeStats`:

| Metric | Definition |
|---|---|
| episode reward | Sum of the step rewards. |
| average reward | Mean reward of the last `average_window` (20) episodes. |
| action distribution | Count of each action (as fractions in summaries). |
| false-positive penalty | Sum of the reward's `false_positive` component: alerts and rate limits/honeypots on benign activity (≤ 0). |
| unsafe-action penalty | Sum of the reward's `high_impact` component: `block`/`isolate` on benign activity (≤ 0). |
| also | ε at episode end, mean loss, false positives, unsafe actions, attack/missed/benign steps, attacked and mitigated flags. |

Validation and test runs are summarized as `EvaluationSummary`:

- mean and standard deviation of the reward, and the action distribution;
- the mean false-positive and unsafe-action penalties per episode;
- false-positive and unsafe-action counts;
- false-positive rate and detection rate;
- attacked and mitigated episodes.

Validations are logged (`dqn_validation`), as are checkpoints and the end of training.

## 6. Registry

| Registry field | DQN value |
|---|---|
| `model_type` | `dqn` |
| `feature_schema_version` | `adis-rl-observation-v1`: the 16-component observation contract (`packages/dqn/contract.py`, kept identical to `ml.rl` by a test). |
| `preprocessing_version` | `dqn-identity-v1`: observations enter the network unchanged. |
| `metadata.artifact_metadata.observation_encoding` | The encoding the model was trained with: the rate caps, the pressure window and capacity, and each action's pressure impact. The runtime encoder (`packages/dqn/observation.py`) builds observations from it. It is parity-tested against `ml.rl.encode_observation` on 500 random inputs. Manifests written before the remediation default to the environment's encoding, which was then fixed. |
| `training_dataset` | The environment configuration (reward included) and the scenario source. The simulation config for the simulator; episode and step counts plus a SHA-256 of the records for a historical replay. |
| `hyperparameters` | `DQNParameters`. |
| `metadata.artifact_metadata` | `DQNMetadata`. |
| `metrics` | Training summary, a learning curve of at most 200 points (reward, average, ε, both penalties), the last 100 validations, the test comparison and `execution: recommendation_only`. The full per-episode history goes to the CLI report, keeping the registry record under its 256 KiB bound (tested for long runs). |

`train_registered` does the following:

1. reserves the version (`register_training_run`);
2. trains in a worker thread;
3. uploads and seals the artifact (`register_model_version`); the version stays in
   `training`.

It does not create a candidate. That is the acceptance gate's decision
(`gate_version`, [POLICY_EVALUATION.md](POLICY_EVALUATION.md)), which evaluates the
sealed artifact against the rule policy. (Before the policy evaluation existed,
`train_registered` marked the version a candidate itself.)

A training error marks the version `failed`. An interruption, or an upload or database
failure after training, leaves it in `training`. Such a run can be resumed with
`resume=True`: the reservation must record the same parameters and environment, and
only a version still in training resumes. Resuming a sealed run from its final checkpoint
regenerates identical bytes and metrics, so the registration is recognized as the same
(tested).

**Artifact.** A zip holding `manifest.json` (the `DQNMetadata` and the weights' SHA-256)
and `weights.pt` (a CPU state_dict). The registry checks its whole-artifact SHA-256
first. `DQNValidator` then checks the family and contract versions, the format and
observation contract, the requested version and the installed torch, NumPy and Python
versions (`CompatibilityError`). The weights' checksum is verified *before* they are
loaded (tested), then restricted `weights_only` loading requires exactly the
architecture's finite float32 tensors. The manifest must agree with the registry's
hyperparameters and metadata, and a probe forward pass must be finite
(`IntegrityError`). Serialization is deterministic: a loaded artifact re-serializes to
the same bytes.

## 7. Command line

```sh
python -m ml.training.dqn --model-version 20260927-v1 --report reports/dqn-20260927-v1.json
# options: --model-name (default dqn), --parameters DQNParameters.json,
#          --environment EnvironmentConfig.json, --simulation SimulationConfig.json
#          or --historical episodes.jsonl, --checkpoint-dir (default
#          MODEL_LOCAL_CACHE/dqn/<name>/<version>), --checkpoint-every 50, --resume
python -m packages.model_registry show --model-type dqn --model-name dqn --version 20260927-v1
```

The CLI needs the registry settings (database, `SUPABASE_URL`, backend key, bucket).
It writes a new report (never overwritten) with the metadata, policy version, full
history, validations, test comparison and registry entry (status `training`). Exit code
0 means success, 2 means a configuration, training, registry or I/O failure. The next
step is `python -m ml.evaluation.policies --model-version ...`
([POLICY_EVALUATION.md](POLICY_EVALUATION.md)).

## 8. Reference run (simulator only)

Default parameters, seed 42, default simulator and reward, after the Phase 3
remediation (episode ends truncated, `known_threat` no longer a label proxy): 500
episodes took 47–52 s on the development machine's CPU. The weights come from episode
475 (best validation reward 2.58). Results on the 100 held-out test episodes:

| Agent | Mean reward | Std | Detection rate | FP rate | FP penalty / episode | Unsafe penalty / episode | Unsafe actions | Mitigated / attacked episodes |
|---|---|---|---|---|---|---|---|---|
| dqn | 1.53 | 2.72 | 0.87 | 0.011 | −0.33 | −0.45 | 10 | 49/49 |
| baseline | 1.10 | 3.57 | 0.96 | 0.033 | −1.09 | −0.07 | 2 | 49/49 |
| random | −63.29 | 27.41 | 0.72 | 0.714 | −16.10 | −45.52 | 844 | 16/16 |

Before the remediation, the same run gave the DQN 1.95 (detection 0.81, 4 unsafe
actions) and the baseline 1.18. Those numbers came from a simulator whose `known_threat`
flag revealed the truth and an environment that cut off bootstrapping at the horizon
([PHASE_3_AUDIT.md](PHASE_3_AUDIT.md)). Rerunning with the same seed reproduces the new
numbers exactly.

Read this with care:

- It describes the simulator and the designed reward, not real incidents.
- The DQN's higher reward comes mostly from fewer false positives. It acknowledges
  fewer attack steps than the baseline (detection rate 0.87 against 0.96). Whether the
  reward weighs missed steps against false alarms appropriately is a review question
  (OD-32), not something this run settles.
- The DQN took 10 unsafe actions against the baseline's 2.
- It recommends `deploy_honeypot` in about 2% of steps, although the baseline's
  deception is off by default (`RESPONSE_POLICY_HONEYPOT_ENABLED=false`). At runtime
  such a shadow decision carries `HONEYPOT_NOT_ENABLED`.

The artifact must not be approved for anything beyond offline comparison. Reviewing
these trade-offs, and reward changes that value detection more, are open (OD-32). The
formal evaluation against the rule policy rejects this model under the default
acceptance gates, because it misses more attack steps
([POLICY_EVALUATION.md](POLICY_EVALUATION.md) §6).

## 9. Tests

- `tests/unit/dqn` (166 tests, about 30 s):
  - contract parity with `ml.rl`, parameter and metadata validation (including the
    fixed execution mode), seeded local initialization, tie-breaking, and the
    policy's input checks, outputs and public surface;
  - artifact round trips, incompatibility, tampering (including checksum before
    loading) and the registry validator;
  - replay semantics, the ε schedule, disjoint seed streams, metric accounting against
    the reward, and summaries;
  - trainer mechanics: warmup, `train_every`, target synchronization and lag, TD
    targets for terminal and Double-DQN cases, exploration, and best-weights selection
    with the validation and test streams;
  - reproducibility, exact resumption, checkpoint refusals, bounded registry metrics,
    divergence, historical training, and a learning sanity check (trained ≫ untrained,
    random and always-isolate on held-out simulated episodes);
  - the observation encoding: runtime/training parity on 500 random inputs, the
    encoding recorded in the artifact, old manifests, and invalid encodings and inputs;
  - a **toy task with a known optimum** (ADIS-P3-007): a deterministic replay of quiet
    hosts and unmitigable severe attacks at γ = 0.95. For two seeds the DQN must learn
    the required response exactly: every attack step acknowledged with `isolate`, and
    no alerts, rate limits, blocks, honeypots or false positives. Before the truncation
    fix this test failed. The horizon as a terminal state biased the learned values.
  - safety: import allowlists, the pinned shadow wiring, and no service importing `ml`.
- `tests/integration/database/test_dqn_registry.py` (9 tests on PostgreSQL 17 and the
  Supabase image):
  - a sealed, inactive artifact with its journal, which cannot be activated;
  - one-time versions and failures marked `failed`;
  - interrupted runs resumed to the identical artifact, and sealed runs reproduced
    from their final checkpoint;
  - configuration mismatch, and resumption limited to runs still in training.
- `tests/integration/storage/test_dqn_artifacts.py`: the CLIs end to end with private
  Supabase Storage:
  - a sealed artifact in the private bucket, with its checkpoint;
  - a loadable recommendation-only artifact;
  - a second run of the same version refused without overwriting;
  - report-only evaluation, then gating to a candidate, and a failing gate (exit 1,
    version failed).
- A mutation check made 20 deliberate changes. The tests caught all 20:
  - tie-breaking, the disruptive flag, the weights checksum, the version check and
    the validator's hyperparameter check;
  - the input bound, terminal handling, Double DQN, target synchronization and
    exploration;
  - the validation stream, best-weights selection, generator restore, the checkpoint
    fingerprint, the environment and source guards, and both penalties;
  - checkpoint clobbering and resumption from other states.

  The remediation's mutation check added an unrecorded training encoding and a
  terminal horizon; both were caught.

## 10. Limitations and open points

- **OD-32**, partly resolved by the Phase 3 remediation:
  - Resolved: how the runtime builds the observation. The immune engine takes the rates
    from the feature vector and the history from the DQN's own shadow decisions, using
    the artifact's encoding ([IMMUNE_ENGINE.md](IMMUNE_ENGINE.md) §3). Since Phase 5,
    the `known_threat` component receives the rule decision's memory-informed value (the
    analyst's mark or immune-memory recognition), which is what it was trained as; no
    component changed meaning, position or scale, so `adis-rl-observation-v1` and its
    artifacts are unchanged. Memory's historical success ratios are not fed into
    `response_success_rate` (a different quantity: that would need a new observation
    version, retraining and the candidate lifecycle;
    [IMMUNE_MEMORY.md](IMMUNE_MEMORY.md) §7).
  - Resolved: which operator gates apply. `gate_violations` checks every decision
    against the confidence minimums, the isolation limits, the honeypot opt-in and the
    rule decision.
  - Resolved: comparison and audit. Both decisions are stored per anomaly with their
    inputs, sources and Q-values.
  - Open: whether the reward weighs missed attack steps appropriately. The reference
    DQN fails the default acceptance gates on unsafe actions and missed attack steps
    ([POLICY_EVALUATION.md](POLICY_EVALUATION.md) §6).
  - Open: the response success rate. Nothing is executed before Phase 4, so it is the
    training prior of 0.5.
- Trained on simulated data only so far. Historical training works mechanically (tested
  on handwritten records), but no labelled dataset or exporter exists (OD-31).
- No experiment tracking (MLflow) and no hyperparameter search.
- CPU determinism only; CUDA is supported but not verified here.
- One network per run. No prioritized replay, dueling heads or n-step returns.
