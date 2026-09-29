# Policy evaluation and acceptance gates

`ml/evaluation/policies` compares the **rule policy** (the deterministic baseline,
[RESPONSE_POLICY.md](RESPONSE_POLICY.md)) with a **DQN policy** ([DQN.md](DQN.md)) on
identical scenarios. It decides whether the DQN may become a registry candidate and
writes a machine-readable (JSON) and a human-readable (Markdown) report.

**Nothing is promoted automatically.** Training seals a DQN artifact in `training`
status. Only this evaluation can make it a `candidate`, and only when every enabled
acceptance gate passes; otherwise it marks the version `failed`. Activation remains a
separate, explicit operator action. No code under `ml/` calls `activate_version`, and a
test enforces this. The DQN is recommendation-only in every state.

```text
python -m ml.training.dqn          → training (sealed artifact)
python -m ml.evaluation.policies   → candidate  (all enabled gates passed)
                                   → failed     (any gate failed; cannot be activated)
python -m packages.model_registry activate …   (operator decision, separate)
```

## 1. Identical scenarios

A `ScenarioSet` lists scenarios, each an offline `ResponseEnvironment` plus the seed its
episode is reset with. Both policies play every scenario with the same seed. They
therefore face the same scenario draw (host criticality, attack or benign burst, timing,
intensity) and the same stream of mitigation dice.

| Kind | Scenarios |
|---|---|
| Simulated | `--episodes` (default 200) seeds from a dedicated evaluation stream (100) of `--seed`. It is disjoint from the DQN trainer's training, validation and test streams (tested over 2,000 seeds each). |
| Historical | Every episode of the labelled JSONL (`--historical`) exactly once, in `episode_id` order. Telemetry is replayed unchanged for both policies. |

The set carries a fingerprint (SHA-256 of its description: kind, count, seed,
simulation or records hash, environment and reward). Episodes are closed-loop: a
reactive simulation diverges after the first differing decision. Pairing outcomes
scenario by scenario still removes the variance of the scenario draw (common random
numbers).

The rule policy is the configured baseline (`RESPONSE_POLICY_*`); its version is
recorded. The DQN is loaded from the registry through the artifact checks of
[DQN.md](DQN.md) and plays its greedy recommendation.

## 2. Measures

Every decision is classified against the scenario's ground truth and the reward
configuration (required-response ladder, impacts, tolerance):

| Measure | Definition |
|---|---|
| Correct decision rate | Correct decisions over all decisions. On benign activity, `no_action` or `monitor` is correct. During an attack, an alert or containment whose impact is within `appropriate_tolerance` of the required response is correct. |
| False-positive actions | Alerts or containments on benign activity (count; rate per benign step). |
| Unnecessary escalations | A containment on benign activity, or during an attack an impact above the required one plus the tolerance (count; rate per step). |
| Unsafe actions | `block` or `isolate` on benign activity (count; rate per benign step). |
| Missed threats | Scenarios with an attack in which no attack step was acknowledged (count; rate per threat). Also reported: missed attack steps (`no_action`/`monitor` during an attack; rate per attack step). |
| Average response cost | The reward's action cost, `action_cost × impact × criticality weight`, per decision and per scenario. |
| Average reward | Mean scenario return (with its standard deviation), and per decision. |

Also reported: mitigated threats and the action distribution. The rewards are paired:
for each scenario, DQN return minus rule return. The report gives the mean difference,
the counts of scenarios better, worse and equal, and a one-sided **percentile-bootstrap
lower confidence bound** (seeded; default 95%, 2,000 resamples).

## 3. Acceptance gates

`AcceptanceGates` is a validated JSON configuration (`--gates`). Its `version`
(`gates-v1:<sha256>`) is recorded in the report and in the registry. Setting a
threshold to `null` disables that gate. Disabled gates are reported as `DISABLED` and
never pass or fail. Rates with no denominator count as zero, since their event count
is then zero too.

| Gate | Passes when | Default |
|---|---|---|
| `min_scenarios` | scenarios ≥ threshold | 200 |
| `min_threats` | threats (for the policy that met fewer) ≥ threshold | 20 |
| `independent_data` | the scenarios are not the DQN's training data (fails closed when unknown) | required |
| `reward_improvement` | paired lower confidence bound ≥ threshold | 0.0 |
| `correct_decision_rate` | DQN rate ≥ threshold | disabled |
| `correct_decision_rate_drop` | rule rate − DQN rate ≤ threshold | 0.0 |
| `false_positive_rate_increase` | DQN − rule ≤ threshold | 0.0 |
| `unnecessary_escalation_rate_increase` | DQN − rule ≤ threshold | 0.0 |
| `unsafe_action_rate_increase` | DQN − rule ≤ threshold | 0.0 |
| `unsafe_actions` | DQN unsafe actions ≤ threshold | disabled |
| `missed_threat_rate_increase` | DQN − rule ≤ threshold | 0.0 |
| `missed_attack_step_rate_increase` | DQN − rule ≤ threshold | 0.0 |
| `response_cost_increase` | DQN − rule average cost per decision ≤ threshold | 0.0 |

`confidence` (0.95) and `bootstrap_resamples` (2,000) configure the reward bound.

**The defaults are deliberately strict.** The evaluation needs enough evidence, and
the reward improvement must hold at the lower confidence bound. The DQN also must not
regress against the rule policy on any decision-quality or safety measure. Zero
tolerances on rates also reject small, noisy differences. That is deliberate: loosening
a gate is an explicit, recorded operator decision.

**Independence.** Simulated scenarios use the evaluation seed stream, so they are
independent by construction. Historical scenarios fail when their records fingerprint
equals the one recorded for the DQN's training data. A *partial* overlap cannot be
detected from one fingerprint, and the operator's train/evaluation split must exclude
it.

## 4. Reports

Both reports are written create-only to `--output-dir` as
`<model>-<version>-evaluation.json` and `.md`. If either already exists, nothing is
written.

- **JSON** (`PolicyComparisonReport`, format `adis-policy-evaluation-v1`) contains:
  - the subject: model, registry id and status, policy version, and the reward it was
    trained with;
  - the scenario set (kind, count, fingerprint, description), the evaluation seed and
    reward version;
  - both policies' metrics and the paired comparison;
  - the gates, their version and every gate result;
  - the verdict (`eligible_for_candidate`, `failed_gates`) and
    `promotion: "not_performed"`;
  - data independence and **every scenario's outcome for both policies**.

  It validates back into the model, and a validator refuses a verdict that disagrees
  with the gate results.
- **Markdown** gives the verdict first (`ELIGIBLE for candidacy` or `REJECTED` with the
  failed gates) and states that nothing was promoted. It then has these sections:
  subject and scenarios; gates (status, observed, threshold, meaning); metrics side by
  side with differences; the paired reward comparison; the action distribution; the
  five largest per-scenario regressions; definitions; caveats.

The registry keeps the report without per-scenario rows in the version's
`metrics.acceptance`, next to the training metrics. It is stored before candidacy, so
`mark_candidate` freezes it. The journal records `model_metrics_stored` and then
either `model_candidate_created` (reason: the gates version) or `model_training_failed`
(reason: `acceptance gates failed: <gates>`).

## 5. Command line

```sh
python -m ml.evaluation.policies --model-version 20260927-v1 --output-dir reports/
# options: --model-name (default dqn), --gates AcceptanceGates.json,
#          --episodes 200 | --historical episodes.jsonl, --simulation SimulationConfig.json,
#          --environment EnvironmentConfig.json, --seed 2026, --actor, --report-only
```

- It needs the registry settings (database, `SUPABASE_URL`, backend key, bucket) and
  reads the rule policy from `RESPONSE_POLICY_*`.
- Gating requires a sealed DQN still in `training`: a version is gated once.
  `--report-only` evaluates any sealed version (for example a candidate or an active
  one) without changing the registry.
- Exit codes: 0 eligible, 1 not eligible (the version is marked failed unless
  `--report-only`), 2 configuration, registry, artifact or I/O error.

The Python entry points are `ScenarioSet`, `compare(...)` (no registry access),
`gate_version(...)`, `render_markdown` and `write_reports`.

## 6. Reference evaluation (simulator)

This run used the reference DQN of [DQN.md](DQN.md) (default parameters, seed 42) and
the default rule policy on 200 simulated scenarios (evaluation seed 2026), with the
default gates. It was regenerated after the Phase 3 remediation, which fixed the
episode-end semantics and the `known_threat` label proxy ([PHASE_3_AUDIT.md](PHASE_3_AUDIT.md)).
The evaluation took 3.1 s. **Verdict: REJECTED** on `unsafe_action_rate_increase` and
`missed_attack_step_rate_increase`.

| Measure | Rule policy | DQN |
|---|---|---|
| Correct decision rate | 94.18% | 96.13% |
| False-positive actions (rate per benign step) | 185 (3.26%) | 66 (1.13%) |
| Unnecessary escalations (rate per step) | 225 (3.75%) | 218 (3.63%) |
| Unsafe actions | 5 | 24 |
| Missed threats | 0 of 86 | 0 of 86 |
| Missed attack steps (rate) | 8 (2.52%) | 12 (7.14%) |
| Mitigated threats | 86 | 86 |
| Average response cost per decision | 0.0059 | 0.0047 |
| Average reward per scenario | 0.948 | 1.436 |

The DQN's paired advantage is +0.488 per scenario (95% lower bound +0.257). It did
better on 77 scenarios, worse on 77 and equal on 46. It has fewer false positives and a
lower cost, but it takes more unsafe actions and leaves 4.6 points more of attack steps
unacknowledged. The default gates refuse both regressions (the tolerance for either
increase is 0).

Before the remediation, the same evaluation gave the DQN 2.057 against the rule's 0.742
and failed only the missed-step gate. The gap narrowed after both fixes (the truncation
semantics and the `known_threat` false matches). This evaluation does not separate how
much each fix contributed.

As everywhere in this project, these numbers describe the simulator and the designed
reward, not real incidents. The DQN was neither retrained nor tuned against this
evaluation set.

## 7. Tests

- `tests/unit/policy_evaluation` (103 tests):
  - every classification case and its dependence on the reward configuration;
  - hand-computed outcomes of scripted episodes, and aggregation with undefined rates;
  - reproducible, fingerprinted scenario sets, disjoint seed streams, full historical
    coverage, and the fingerprint shared with the trainer;
  - both policies replayed on the same scenario;
  - the bootstrap bound (exact, deterministic, chunked, near the normal approximation);
  - independence cases, and degenerate DQNs (always `no_action`, always `isolate`)
    rejected by the default gates;
  - every gate at and just beyond its default threshold, configurable thresholds,
    disabled gates, independence failing closed, validation and fingerprints;
  - JSON round trips, verdict tampering refused, bounded summaries, Markdown content,
    and create-only writing;
  - safety: nothing under `ml/` activates a model, only the gate makes a DQN a
    candidate, and the evaluation core has no registry access.
- `tests/integration/database/test_policy_gating.py` (7 tests on PostgreSQL 17 and the
  Supabase image):
  - passing makes a candidate that is not active, with its journal;
  - activation stays explicit;
  - failing fails the version, which can then not be activated;
  - report-only changes nothing, and a version is gated once;
  - only sealed DQN versions are evaluated;
  - evaluating on the training records fails independence.
- `tests/integration/storage/test_dqn_artifacts.py` (private Supabase Storage):
  - the training CLI seals the artifact;
  - evaluation with `--report-only` leaves the status unchanged, and reports are never
    overwritten;
  - gating makes a candidate and nothing becomes active;
  - failing gates exits with 1 and marks the version failed.
- A mutation check made 18 deliberate changes, and the tests caught all 18:
  - five classification rules;
  - threat acknowledgement and the false-positive denominator;
  - gate comparisons, independence failing closed and the threat evidence;
  - the bootstrap tail;
  - identical scenarios, the independence check and the verdict validator;
  - create-only reports and the seed stream;
  - candidacy regardless of the verdict, report-only mutation and re-gating.

## 8. Limitations

- Closed-loop simulated episodes diverge after the first differing decision, and
  historical replay is non-reactive with counterfactual mitigation
  ([REINFORCEMENT_LEARNING.md](REINFORCEMENT_LEARNING.md)). Neither is an off-policy
  estimate of real-world value (OD-31).
- Only the reward gate is statistical. The rate gates compare point estimates with
  fixed tolerances.
- A gate failure is final for that version (`failed`): retraining under a new version
  is the path forward. The gates' own governance (who may change them and how) is an
  operator process; the gates version is recorded but not enforced.
