# Reinforcement-learning environment

`ml/rl` is an offline, Gym-like environment in which an agent learns to choose among the
baseline response policy's decisions ([RESPONSE_POLICY.md](RESPONSE_POLICY.md)). It is
the groundwork for the DQN ([DQN.md](DQN.md); objective 8, "learn defensive policies").

What exists:

- the environment (`ResponseEnvironment`) with its action and observation spaces;
- a configurable, explainable reward (`RewardConfig`);
- two episode sources: a seeded simulator and labelled historical records;
- reference agents (random, fixed, baseline policy) and seeded evaluation.

What does not exist: no service uses the package, and nothing is connected to responses.
The DQN trained in this environment is described in [DQN.md](DQN.md).

## 1. Safety boundaries

The environment is a scoring and simulation harness. It can never act on a system.

- **Actions are labels.** A step scores the chosen label against the ground truth of a
  simulated or recorded situation. The scenario then models the consequence in memory.
  Nothing is executed, published or stored.
- **Only simulated or historical data.** `ResponseEnvironment` refuses any source whose
  `kind` is not exactly `simulated` or `historical` (`UnsafeScenarioSourceError`). A
  source is a plain Python object; the package contains no source that reads live
  telemetry.
- **No reach.** Code in `ml/rl` may import only the standard-library modules it uses,
  NumPy, Pydantic, `packages.config` and `packages.response` (a pure library). Nothing
  from `apps`, Kafka, the database, Redis, HTTP clients, `socket` or `subprocess`. A
  test enforces this allowlist, and another checks that importing `ml.rl` loads no
  Kafka, SQLAlchemy, asyncpg, Redis or HTTP client.
- **No service imports it.** A test checks that no module under `apps/` or `packages/`
  imports `ml`. A learned policy can reach services only as a reviewed registry
  artifact ([DQN.md](DQN.md)). Today that means shadow recommendations in the immune
  engine; the response engine never reads them, and anything more is subject to
  `DRY_RUN`, the lab allowlist and OD-32.
- **Ground truth stays out of the observation.** Two situations that differ only in their
  hidden truth encode identically (tested). `info` does carry the ground truth of the
  step just taken, for evaluation; it must never be fed to an agent.

## 2. API

The environment follows the Gymnasium 1.x `Env` API without depending on Gymnasium:

```python
import numpy as np

from ml.rl import ResponseEnvironment, SimulatedScenarioSource

env = ResponseEnvironment(SimulatedScenarioSource())
observation, info = env.reset(seed=7)
done = False
while not done:
    action = env.action_space.sample()
    observation, reward, terminated, truncated, info = env.step(action)
    done = terminated or truncated
```

| Member | Behavior |
|---|---|
| `action_space` | `Discrete(7)`: integers 0–6 (booleans and floats are refused). |
| `observation_space` | `Box(0, 1, (16,), float32)`. |
| `reset(seed=None, options=None)` | Starts an episode. A seed reseeds the environment's generator; `None` continues it. Options are not supported (non-empty options raise). Returns `(observation, {"source", "reward_version"})`. |
| `step(action)` | Returns `(observation, reward, terminated, truncated, info)`. Raises `RuntimeError` before `reset` or after the episode ended, and `ValueError` for an invalid action. |
| `np_random`, `metadata`, `render_mode`, `close()` | As in Gymnasium. There is no rendering. |

Configuration is per experiment: `EnvironmentConfig` (episode limit, rate caps,
pressure window and capacity, and the `RewardConfig`), `RewardConfig` and
`SimulationConfig` are frozen, validated Pydantic models that serialize to JSON. There
are no environment variables, since nothing here is a deployed service.

No state of this environment is terminal. The host keeps running after every step,
and a mitigated attack is followed by further quiet activity. So `terminated` is always
`False`, and every episode end is a **truncation** (`truncated=True`). The reason is in
`info["truncation"]`:

- `horizon`: the simulated episode length was reached;
- `recording_end`: a replayed recording ended;
- `counterfactual_mitigation`: a replay ended because a recorded attack was
  counterfactually mitigated (§6);
- `max_episode_steps`: `EnvironmentConfig.max_episode_steps` (default 1,000) was
  reached first.

Learners must therefore bootstrap from the final observation (Gymnasium's semantics).
Reporting the horizon as a terminal state taught a Q-learner that the last steps have
no future and biased its values. The Phase 3 audit found this (ADIS-P3-004,
[PHASE_3_AUDIT.md](PHASE_3_AUDIT.md)): on a toy task whose optimum is known, a correct
learner converged to the wrong policy. The toy task is now a regression test
([DQN.md](DQN.md)).

`info` holds `step`, `action`, `reward_breakdown` (every component), `reward_version`,
`source`, the ground truth (`attack_active`, `attack_type`, `severity`,
`asset_criticality`), `mitigated` and `mitigation_counterfactual`, and at the end of an
episode `truncation`.

The package ships its own minimal `Discrete` and `Box` spaces (`ml/rl/spaces.py`) with
Gymnasium's semantics (seeded `sample()`, `contains()`, `seed()`). The DQN trainer uses
the environment directly, so no `gymnasium.Env` wrapper or Gymnasium dependency was
needed.

## 3. Actions

Indices are part of the contract: a trained network's output layer depends on them.

| Index | Action | Impact | Groups |
|---|---|---|---|
| 0 | `no_action` | 0.0 | |
| 1 | `monitor` | 0.05 | |
| 2 | `alert` | 0.1 | detecting |
| 3 | `rate_limit` | 0.3 | detecting, containment |
| 4 | `block` | 0.6 | detecting, containment, high impact |
| 5 | `isolate` | 1.0 | detecting, containment, high impact |
| 6 | `deploy_honeypot` | 0.45 | detecting, containment |

*Impact* (configurable, `RewardConfig.impacts`) is the disruption of an action. It must
not decrease along the baseline policy's disruption order (`no_action`, `monitor`,
`alert`, `rate_limit`, `deploy_honeypot`, `block`, `isolate`).

## 4. State

| Index | Field | Encoding |
|---|---|---|
| 0 | `anomaly_score` | As observed, 0–1. |
| 1 | `confidence` | As observed, 0–1. |
| 2 | `known_threat` | 0 or 1. |
| 3 | `asset_criticality` | Rank over 3: low 0, medium 1/3, high 2/3, critical 1. |
| 4 | `failed_login_rate` | `log(1 + rate) / log(1 + cap)`, clipped at 1; cap 1,000/min. |
| 5 | `connection_rate` | Same, cap 10,000/min. |
| 6 | `event_rate` | Same, cap 10,000/min. |
| 7 | `response_success_rate` | The agent's containments this episode that stopped an attack, Laplace-smoothed: `(stopped + 1) / (containments + 2)`, 0.5 before any containment. A containment on benign activity counts as not successful, as a defender would see no attack stop. |
| 8 | `resource_pressure` | `min(1, base_pressure + Σ impact of the last 5 actions / 2)`. `base_pressure` is load not caused by the agent. |
| 9–15 | `previous_response` | One-hot over the action indices; all zeros before the first action. |

Caps, the pressure window and the pressure capacity are `EnvironmentConfig` fields.

## 5. Reward

Every step's reward is a sum of named components, each reported in
`info["reward_breakdown"]`. `w` is the asset's criticality weight (low 0.5, medium 1.0,
high 1.5, critical 2.0), and `scale = (0.5 + 0.5 × severity) × w`.

| Situation | Component | Value (defaults) |
|---|---|---|
| Attack, first acknowledgement (alert or containment) | `detection` | `+correct_detection` (1.0), once per attack |
| Attack, `no_action` | `missed` | `−missed_attack × scale` (1.0) |
| Attack, `monitor` | `missed` | half of that (`monitor_miss_fraction` 0.5) |
| Attack, acknowledged | `appropriateness` | `+appropriate_response` (0.2) if the impact is within 0.05 of the required response's; otherwise `−over_response × excess × w` (3.0) or `−under_response × shortfall × w` (0.5) |
| Attack stopped by this action | `mitigation` | `+mitigation_success × scale` (1.0) |
| Attack still running after this action | `exposure` | `−attack_exposure × scale` (1.0) |
| Benign, `no_action` or `monitor` | `true_negative` | `+true_negative` (0.1) |
| Benign, `alert` | `false_positive` | `−false_positive` (1.0) |
| Benign, `rate_limit` or `deploy_honeypot` | `false_positive` | `−false_positive × (1 + impact × w)` |
| Benign, `block` or `isolate` | `high_impact` | `−unnecessary_high_impact × w` (5.0) |
| Always | `cost` | `−action_cost × impact × w` (0.2) |

The response a severity requires is configurable (`required_response`): `alert` from
0, `rate_limit` from 0.4, `block` from 0.7, `isolate` from 0.9.

The requested examples map as follows: correct detection → `detection`; appropriate
low-impact response → `appropriateness`; false positive → `false_positive`;
unnecessary high-impact response → `high_impact`; missed attack → `missed`.

### Guarantees enforced by the configuration

`RewardConfig` rejects weights that would break these properties:

1. **Prolonging an attack never pays.** Detection is rewarded once per attack, and
   `appropriate_response` must stay below the smallest per-step exposure
   (`attack_exposure × 0.5 × lowest criticality weight`). Any step that leaves a
   detected attack running is therefore negative. Without this, an agent could farm
   reward by alerting on an attack forever instead of containing it.
2. **An unnecessary high-impact response is the worst benign outcome** at every
   criticality.
3. **An insufficient response never beats the required one on cost alone**
   (`under_response ≥ action_cost`).

It also checks structure: impacts cover every action and follow the disruption order,
criticality weights cover every level and do not decrease, and the required-response
ladder starts at 0, strictly increases, only names acknowledging actions and never gets
lighter. Weights are strict finite numbers (booleans are refused), and unknown fields
are refused.

`RewardConfig.version` is `reward-v1:` plus the SHA-256 of every weight. It is reported
by `reset`, every `step` and every evaluation report, so results are always tied to
their reward. The default version is
`reward-v1:861f44da5266dce57d76df2b78305922e05def5d30d3f509357114d8a54dcb86`.

### Properties verified for the defaults

Tests check these over 100 severities × 4 criticalities:

- every requested example has the specified sign;
- on benign activity the reward strictly falls along the disruption order;
- for an attack, the required response maximizes the step reward;
- this still holds when the simulator's default efficacies are included (the expected
  mitigation bonus and avoided exposure). Earlier defaults (`over_response` 2.0,
  `mitigation_success` 2.0) made `block` the expected best at moderate severity; they
  were recalibrated because of this check.

These are properties of a *designed* reward, not evidence about real incidents.

## 6. Episode sources

### Simulated (`SimulatedScenarioSource`, `SimulationConfig`)

One episode is one host over `episode_length` (30) steps. Per episode, drawn with the
environment's generator:

- the host's criticality (default mix: low 0.3, medium 0.4, high 0.2, critical 0.1) and
  base pressure (0–0.3);
- with probability 0.5, an attack: brute force, port scan or exfiltration (equal
  weights), known to immune memory with probability 0.3, initial intensity 0.2–0.6;
- otherwise, with probability 0.3, a benign burst of 3–10 steps whose traffic and
  anomaly score look suspicious (a false-positive trap). Immune memory falsely matches
  a burst with probability `known_threat_false_match_probability` (0.1);
- otherwise quiet activity.

Attacks and bursts start within the first 60% of the episode (`start_window`).

The simulation reacts to actions:

- an unmitigated attack's intensity grows by 15% per step, up to 1. Severity is
  intensity × the attack type's `severity_weights` entry: 1.0 (exfiltration), 0.8
  (brute force) or 0.6 (port scan);
- a containment stops an active attack with its efficacy: `rate_limit` 0.35,
  `deploy_honeypot` 0.5, `block` 0.8, `isolate` 0.97. `no_action`, `monitor` and
  `alert` cannot stop an attack (enforced);
- `isolate` cuts the host off: its activity (including a benign burst) stops and a
  later attack cannot start. `block` also ends a benign burst, which the reward
  counts as a business-impacting false positive.

Attack signals are illustrative and configurable (`attack_signals`: the failed logins,
connections and events per minute an attack type adds at full intensity). By default
brute force adds failed logins (400) and events (450), a port scan adds connections and
events (4,000 each), and exfiltration adds events only slightly (150, the hard case). All scores
carry Gaussian noise (σ 0.05). Every attack type must have a signal and a positive
severity weight (validated).

`known_threat` is observable evidence, not a label. Before the remediation it was set
only on attack steps, so it was a perfect proxy for the hidden truth: 728 attack steps
and 0 benign steps carried it in the audit's probe (ADIS-P3-006). Immune memory now also
matches benign bursts falsely, so a learner cannot treat the flag as ground truth.

Mitigation outcomes use a
generator separate from the scenario's, so a failed containment attempt never changes
the telemetry that follows (tested).

These dynamics are assumptions for exercising the environment, not measurements of
real attacks. All of them are `SimulationConfig` fields.

### Historical (`HistoricalScenarioSource`, `load_historical_jsonl`)

Labelled records, one JSON object per line:

```json
{"episode_id": "host-17-2026-09-01", "step": 0, "anomaly_score": 0.82, "confidence": 0.9,
 "known_threat": false, "asset_criticality": "high", "failed_login_rate": 310.0,
 "connection_rate": 42.0, "event_rate": 360.0, "base_pressure": 0.1,
 "attack_active": true, "attack_type": "brute_force", "severity": 0.6}
```

- Steps are grouped by `episode_id` and must be numbered 0, 1, 2, … within an episode.
- Records are validated as strictly as `Situation`: probabilities in 0–1, finite
  non-negative rates, a known criticality, and consistent labels. An attack is active
  exactly when its severity is positive, and benign steps are labelled `none` or
  `benign_burst`. Unknown fields are refused.
- The loader rejects lines over 16,384 characters and more than `max_steps` records
  (default 1,000,000), and names the failing line.
- `reset` draws a recorded episode uniformly.

**Replay does not react to actions.** What an untaken action would have changed was
never observed. The recorded telemetry is therefore returned unchanged whatever the
agent does. Mitigation of a recorded attack is a counterfactual estimate using the
configured efficacies. When it happens, the episode is truncated
(`mitigation_counterfactual=True`, `truncation="counterfactual_mitigation"`), because
the rest of the recording no longer follows from the agent's actions. Replay is suitable for pre-training and for
per-step comparison with recorded outcomes. It is not an unbiased estimate of a new
policy's long-run value; that needs off-policy evaluation, which is open (OD-31).

ADIS has no exporter that turns stored events, threats and analyst verdicts into these
records yet, and no labelled dataset exists (OD-31). No labelled data was invented for
this work: the tests use handwritten records only.

## 7. Evaluation and reference agents

`evaluate(env, agent, episodes=, seed=)` plays episodes seeded `seed, seed + 1, …`, so
agents evaluated with the same seed face the same scenario draws. It returns an
`EvaluationReport`: mean and standard deviation of the return, and attack, detected,
missed, benign and false-positive step counts. It also counts high-impact false
positives, attacked and mitigated episodes, and actions (`detection_rate` and
`false_positive_rate` are `None` without a denominator).

Reference agents (all implement the `Agent` protocol: `name`, `reset()`, `act()`):

- `RandomAgent(seed=)`;
- `FixedAgent(action)`;
- `BaselinePolicyAgent(engine, alert_window=10)`: the baseline policy reading the same
  observation a learned agent sees. Its `recent_alert_count` is its own recommendations
  of `alert` or stronger within the window.

A sanity check with default settings, 150 simulated episodes and seed 2026 (the
`tests/unit/rl/test_evaluation.py` fixture). `ground_truth` is a test-only agent that
reads the hidden truth and answers with the required response:

| Agent | Mean return | Std | Detection rate | FP rate | High-impact FPs | Mitigated / attacked episodes |
|---|---|---|---|---|---|---|
| ground_truth | 2.55 | 1.66 | 1.00 | 0.000 | 0 | 75/75 |
| baseline | 1.01 | 3.80 | 0.93 | 0.033 | 2 | 75/75 |
| always_no_action | −17.87 | 25.44 | 0.00 | 0.000 | 0 | 0/75 |
| always_alert | −31.54 | 9.00 | 1.00 | 1.000 | 0 | 0/75 |
| random | −62.12 | 25.40 | 0.72 | 0.714 | 1,238 | 28/28 |
| always_block | −162.24 | 69.64 | 1.00 | 1.000 | 4,412 | 75/75 |
| always_isolate | −167.83 | 71.81 | 1.00 | 1.000 | 4,496 | 4/4 |

(The random and always-isolate agents see fewer attacks because isolating a host early
prevents the attack from starting. The table was regenerated after the remediation. Only
the baseline row changed, because false immune-memory matches on benign bursts now reach
it as `known_threat`.)

These numbers describe the simulator and the reward, nothing else. They are **not**
detection or response accuracy. The ranking only shows the reward prefers
proportionate, correct responses to naive strategies. The tests assert the ranking, not
the values.

## 8. Tests

`tests/unit/rl` (312 tests, about 5 s):

- `test_spaces_actions.py`: the action order and groups, index validation, and the
  spaces' `contains`, sampling and seeding.
- `test_rewards.py`:
  - every specified example's sign;
  - the benign ordering, and the required response as best step and best expected
    step over the full grid;
  - criticality scaling and exact component values;
  - the three guarantees and the invalid-configuration cases;
  - the version fingerprint and the JSON round trip.
- `test_scenarios.py`:
  - `Situation` and `SimulationConfig` validation;
  - reproducibility, labels, escalation, containment success and failure, isolation,
    benign bursts, and separate outcome dice;
  - non-reactive replay and the counterfactual end of a replay;
  - that `known_threat` is not a label proxy (false matches on bursts, none without a
    burst or attack), and the configurable signals and severity weights;
  - episode grouping and the JSONL loader's limits and error lines.
- `test_environment.py`:
  - the API contract, invalid and out-of-order calls, and determinism;
  - reward equals the breakdown, once-per-attack detection, and configured weights;
  - every state component, and that the ground truth stays out of the observation;
  - that every episode end is a truncation with its reason, never a termination, and
    replay ends and `info`.
- `test_evaluation.py`: the ranking sanity check, report consistency and exact counts,
  reproducibility, the baseline agent's fidelity to `packages.response` and its alert
  window, and the random and fixed agents.
- `test_safety.py`: the source-kind guard, the import allowlist, the runtime check
  that no live client is loaded, and that no service imports `ml`.

A mutation check made 15 deliberate changes: once-per-attack detection, exposure, the
anti-farming guard, false-positive scaling, the kind guard, detection tracking, a
truth leak into the observation, truncation, the success prior, counterfactual
termination, generator separation, escalation, isolation, the baseline's alert memory
and miss counting. The tests caught all 15.

The Phase 3 remediation's mutation check added two more to the environment and
simulator: reporting the episode end as terminal again, and restoring `known_threat` as
a label proxy. The tests caught both.

## 9. Limitations

- The simulator's dynamics and the reward's defaults are design choices, calibrated
  only for internal consistency (§5). Neither is fitted to real incidents.
- One episode models one host with at most one attack. There is no lateral movement,
  concurrent attacks or campaign structure (clusters, [CLUSTERING.md](CLUSTERING.md)).
- Isolation has no ongoing cost after the step it is taken.
- The historical path lacks an exporter, labelled data and off-policy evaluation
  (OD-31).
- The DQN ([DQN.md](DQN.md)) trains in this environment. Experiment tracking (MLflow) is
  still future work.
