# Baseline Response Policy

`packages/response` is ADIS's deterministic baseline policy. It turns one assessed
threat into a **recommendation** with explainable reason codes. It is a pure library:
no I/O, clock, randomness or state, and **it executes nothing**. That includes the
disruptive decisions `block`, `isolate` and `deploy_honeypot`. The immune engine
([IMMUNE_ENGINE.md](IMMUNE_ENGINE.md)) calls it for every final anomaly and stores the
recommendation as the authoritative decision in `adis.policy_decisions`, with its inputs
and their sources. Nothing publishes or executes it, and `DRY_RUN` is untouched. The
learned DQN policy ([DQN.md](DQN.md)) is also recommendation-only. It takes the
reinforcement-learning observation instead of `PolicyInput` and is compared against this
baseline, offline and in shadow at runtime.

This is step 3.1 of Phase 3. Executing a decision is the Phase 4 response engine's work,
behind its central safety gate: `DRY_RUN`, lab mode and the lab allowlist (ARCHITECTURE
§6), the eligibility verdict and a human approval ([RESPONSE_ENGINE.md](RESPONSE_ENGINE.md)).

```python
from packages.config import ResponsePolicySettings, load_settings
from packages.response import BaselinePolicyEngine, PolicyInput

engine = BaselinePolicyEngine.from_settings(load_settings(ResponsePolicySettings))
recommendation = engine.recommend(
    PolicyInput(
        anomaly_score=0.93,
        confidence=0.9,
        known_threat=True,
        asset_criticality="medium",
        recent_alert_count=2,
    )
)
recommendation.decision  # "isolate"
recommendation.reason_codes  # ("SCORE_IN_ISOLATE_BAND", "ISOLATION_CORROBORATED_BY_KNOWN_THREAT")
recommendation.execution  # "recommendation_only" (always)
```

## Inputs

| Field | Type | Meaning |
|---|---|---|
| `anomaly_score` | float 0..1 | The final fused anomaly score (`detector.anomaly_fused`). |
| `confidence` | float 0..1 | Confidence in the assessment. It is required and has no default. Fusion deliberately publishes no confidence, so the caller (the future immune engine) must supply one explicitly. |
| `known_threat` | bool | Whether the threat is known: marked by an analyst (`threats.known_threat`) or recognized by immune memory (Phase 5, `recognition-v1`, [IMMUNE_MEMORY.md](IMMUNE_MEMORY.md) §6). |
| `asset_criticality` | `low` / `medium` / `high` / `critical` | Ordinal criticality of the affected asset. |
| `recent_alert_count` | int 0..1,000,000 | Alerts recently raised for the same asset or source. |
| `memory` | `MemorySignal` or `null` | What immune memory reported: `recognized`, `false_positive_history` (never both). `null` when memory was not consulted (decisions recorded before Phase 5, memory disabled, behavior that cannot be fingerprinted). |
| `detection_level` | `none` / `low` / `medium` / `high` / `critical` or `null` | The anomaly's level under dynamic thresholds (fusion `weighted-mean-v3`, [FUSION.md](FUSION.md#detection-levels-and-dynamic-thresholds)). `null` for anomalies of earlier fusion algorithms and simulated inputs; `baseline-rules-v2` then takes the level of `anomaly_score` under its base level starts. `baseline-rules-v1` ignores it. |

Inputs are strict and frozen: NaN, infinity, out-of-range values, booleans passed as
numbers, numeric strings, unknown levels, missing and extra fields are rejected, never
guessed. `memory` and `detection_level` are the only optional inputs, and an input whose memory recognized the
threat but whose `known_threat` is false is refused: recognition always travels in
`known_threat`. Validation errors never echo the offending value. The engine revalidates
inputs built without validation.

## Decisions

From least to most disruptive: `no_action`, `monitor`, `alert`, `rate_limit`,
`deploy_honeypot`, `block`, `isolate`. `block`, `isolate` and `deploy_honeypot` are
**disruptive**. They would change hosts or the network if they were ever executed, and
each recommendation marks them with `disruptive=true`.

## Rules

The rules run in a fixed order. Every step that shapes the decision appends its reason
code, so the codes read as the decision's derivation.

1. **Starting band.** `baseline-rules-v2` (the services' default,
   `RESPONSE_POLICY_ALGORITHM`) starts from the anomaly's **detection level**, one action
   per level as pentra.pdf §3 step 4 specifies:

   | Level (base start) | Band | Reason code |
   |---|---|---|
   | `none` (< 0.3) | `no_action` | `SCORE_BELOW_MONITOR_THRESHOLD` |
   | `low` (0.3) | `monitor` | `SCORE_IN_MONITOR_BAND` |
   | `medium` (0.5) | `rate_limit` | `SCORE_IN_RATE_LIMIT_BAND` |
   | `high` (0.7) | `block` | `SCORE_IN_BLOCK_BAND` |
   | `critical` (0.9) | `isolate` | `SCORE_IN_ISOLATE_BAND` |

   The level's starts adapt to the host (fusion), so the same score can start in
   different bands on a noisy and a quiet host. `alert` is reached only through
   escalation (from `monitor`) or the containment cap (step 3). The specification pairs
   `high` with isolation and `critical` with honeypots and forensics too; a
   recommendation is one action, and every Phase 4 plan has at most one gated external
   effect (`packages/execution/plans.py`), so those combinations are not made: isolation
   still needs step 4's gates and deception stays opt-in (step 6).

   `baseline-rules-v1` starts from the score instead; band starts are inclusive
   (`score >= threshold`):

   | Score | Band | Reason code |
   |---|---|---|
   | `< monitor` | `no_action` | `SCORE_BELOW_MONITOR_THRESHOLD` |
   | `[monitor, alert)` | `monitor` | `SCORE_IN_MONITOR_BAND` |
   | `[alert, rate_limit)` | `alert` | `SCORE_IN_ALERT_BAND` |
   | `[rate_limit, block)` | `rate_limit` | `SCORE_IN_RATE_LIMIT_BAND` |
   | `[block, isolate)` | `block` | `SCORE_IN_BLOCK_BAND` |
   | `>= isolate` | `isolate` | `SCORE_IN_ISOLATE_BAND` |

   **Immune memory** (Phase 5) is shown right after the band code and decides nothing
   by itself: `IMMUNE_MEMORY_RECOGNIZED` when memory recognized the threat (it then
   acts only through `known_threat` in steps 2, 4 and 6, exactly like an analyst's
   mark), `IMMUNE_MEMORY_FALSE_POSITIVE_HISTORY` when the behavior's history is
   dominated by false positives (no step reads it: a false-positive history never lowers
   a decision, so imitating a benign pattern buys no weaker response).

2. **Escalation, at most one step.** Each factor that applies is listed, but several
   factors still raise the decision by only one step. Escalation never reaches
   `isolate`: isolation needs the score itself.
   - a known threat → `ESCALATED_KNOWN_THREAT` (also from `no_action` to `monitor`);
   - at least `repeat_alert_count` recent alerts → `ESCALATED_REPEATED_ALERTS` (also
     from `no_action`);
   - an asset at or above `escalate_min_criticality` → `ESCALATED_CRITICAL_ASSET`. This
     applies from `monitor` upwards only; noise-level scores are never escalated by
     criticality alone.
3. **Containment confidence.** `rate_limit` and anything stronger need
   `containment_min_confidence`. Below it, the decision is capped at `alert`
   (`CONTAINMENT_CONFIDENCE_NOT_MET`). `monitor` and `alert` are never confidence-gated.
4. **Isolation gates.** `isolate` also needs all of the following:
   - `isolate_min_confidence`;
   - corroboration by a known threat or at least `isolate_min_recent_alerts` recent
     alerts;
   - an asset no more critical than `isolate_max_criticality`.

   Otherwise the decision becomes `block`. Every failing gate is reported:
   `ISOLATION_CONFIDENCE_NOT_MET`, `ISOLATION_NOT_CORROBORATED`,
   `ISOLATION_WITHHELD_CRITICAL_ASSET`. A passing isolation reports its corroboration:
   `ISOLATION_CORROBORATED_BY_KNOWN_THREAT` and/or
   `ISOLATION_CORROBORATED_BY_REPEATED_ALERTS`.
5. **Block confidence.** `block` needs `block_min_confidence`; otherwise the decision is
   `rate_limit` (`BLOCK_CONFIDENCE_NOT_MET`). This also applies to an isolation that was
   lowered to `block`.
6. **Deception (opt-in, off by default).** This step runs only when `honeypot_enabled`
   is set. An **unknown** threat whose decision is `rate_limit` or `block` is diverted to
   `deploy_honeypot` (`UNKNOWN_THREAT_DIVERTED_TO_HONEYPOT`) when both hold:
   - the asset is no more critical than `honeypot_max_criticality`;
   - the confidence is at least `honeypot_min_confidence`.

   Known threats and passing isolations are never diverted.

Every threshold is a `RESPONSE_POLICY_*` setting (defaults and meanings:
[DEVELOPMENT.md](DEVELOPMENT.md#baseline-response-policy)). Score thresholds must
strictly increase and confidence gates must not decrease; violations fail at start-up.
With the defaults, critical assets are never recommended for isolation (disruption
risk). They get `block` instead, so criticality is deliberately not monotonic. More
score, confidence, recent alerts or a known threat never weaken a recommendation
(deception aside, since it substitutes an alternative).

## Examples (`baseline-rules-v2`, default settings)

| Level | Confidence | Known | Asset | Alerts | Decision | Reason codes |
|---|---|---|---|---|---|---|
| `low` | 0.9 | no | low | 0 | `monitor` | `SCORE_IN_MONITOR_BAND` |
| `medium` | 0.9 | no | low | 0 | `rate_limit` | `SCORE_IN_RATE_LIMIT_BAND` |
| `medium` | 0.4 | no | low | 0 | `alert` | `SCORE_IN_RATE_LIMIT_BAND`, `CONTAINMENT_CONFIDENCE_NOT_MET` |
| `medium` | 0.9 | yes | low | 0 | `block` | `SCORE_IN_RATE_LIMIT_BAND`, `ESCALATED_KNOWN_THREAT` |
| `high` | 0.9 | no | low | 0 | `block` | `SCORE_IN_BLOCK_BAND` |
| `high` | 0.65 | no | low | 0 | `rate_limit` | `SCORE_IN_BLOCK_BAND`, `BLOCK_CONFIDENCE_NOT_MET` |
| `critical` | 0.9 | no | low | 0 | `block` | `SCORE_IN_ISOLATE_BAND`, `ISOLATION_NOT_CORROBORATED` |
| `critical` | 0.9 | yes | low | 0 | `isolate` | `SCORE_IN_ISOLATE_BAND`, `ISOLATION_CORROBORATED_BY_KNOWN_THREAT` |
| `critical` | 0.9 | yes | critical | 9 | `block` | `SCORE_IN_ISOLATE_BAND`, `ISOLATION_WITHHELD_CRITICAL_ASSET` |

A recommended `rate_limit` or stronger is still only executed by the response engine
after the execution interlock: a `medium` anomaly scoring 0.55 is recommended
`rate_limit`, but is not eligible while the approved calibration's `rate_limit`
threshold is higher ([EXECUTION_ELIGIBILITY.md](EXECUTION_ELIGIBILITY.md)).

## Examples (`baseline-rules-v1`, default thresholds)

| Score | Confidence | Known | Asset | Alerts | Decision | Reason codes |
|---|---|---|---|---|---|---|
| 0.10 | 0.9 | no | low | 0 | `no_action` | `SCORE_BELOW_MONITOR_THRESHOLD` |
| 0.10 | 0.9 | yes | low | 0 | `monitor` | `SCORE_BELOW_MONITOR_THRESHOLD`, `ESCALATED_KNOWN_THREAT` |
| 0.35 | 0.9 | no | critical | 0 | `alert` | `SCORE_IN_MONITOR_BAND`, `ESCALATED_CRITICAL_ASSET` |
| 0.60 | 0.9 | no | low | 4 | `rate_limit` | `SCORE_IN_ALERT_BAND`, `ESCALATED_REPEATED_ALERTS` |
| 0.75 | 0.4 | no | low | 0 | `alert` | `SCORE_IN_RATE_LIMIT_BAND`, `CONTAINMENT_CONFIDENCE_NOT_MET` |
| 0.75 | 0.9 | yes | low | 0 | `block` | `SCORE_IN_RATE_LIMIT_BAND`, `ESCALATED_KNOWN_THREAT` |
| 0.85 | 0.65 | no | low | 0 | `rate_limit` | `SCORE_IN_BLOCK_BAND`, `BLOCK_CONFIDENCE_NOT_MET` |
| 0.95 | 0.9 | no | low | 0 | `block` | `SCORE_IN_ISOLATE_BAND`, `ISOLATION_NOT_CORROBORATED` |
| 0.95 | 0.9 | yes | low | 0 | `isolate` | `SCORE_IN_ISOLATE_BAND`, `ISOLATION_CORROBORATED_BY_KNOWN_THREAT` |
| 0.95 | 0.9 | yes | critical | 9 | `block` | `SCORE_IN_ISOLATE_BAND`, `ISOLATION_WITHHELD_CRITICAL_ASSET` |
| 0.95 | 0.6 | yes | low | 0 | `rate_limit` | `SCORE_IN_ISOLATE_BAND`, `ISOLATION_CONFIDENCE_NOT_MET`, `BLOCK_CONFIDENCE_NOT_MET` |

With `RESPONSE_POLICY_HONEYPOT_ENABLED=true`, an unknown threat scoring 0.85 with
confidence 0.9 on a `low` asset gets `deploy_honeypot`
(`SCORE_IN_BLOCK_BAND`, `UNKNOWN_THREAT_DIVERTED_TO_HONEYPOT`).

With immune memory, a threat scoring 0.75 (confidence 0.9, `low` asset, no alerts) that
memory recognizes gets `block` (`SCORE_IN_RATE_LIMIT_BAND`, `IMMUNE_MEMORY_RECOGNIZED`,
`ESCALATED_KNOWN_THREAT`); one whose history is dominated by false positives gets
`rate_limit` (`SCORE_IN_RATE_LIMIT_BAND`, `IMMUNE_MEMORY_FALSE_POSITIVE_HISTORY`),
exactly what it would get without memory.

## Output and identity

`Recommendation` holds `decision`, `reason_codes` (1–16 codes from a bounded vocabulary,
no repeats, band code first), `disruptive`, `execution` (always `recommendation_only`),
`algorithm` (`baseline-rules-v1`), `policy_version` and the validated `inputs`.
Validation refuses any other `execution` value and a `disruptive` flag that disagrees
with the decision. `policy_version` is `<RESPONSE_POLICY_REVISION>:<SHA-256 of every
policy value>`, so any behavior change changes it; a test pins the default version.
Identical inputs and policy always yield an identical recommendation.

## Operator gates for any decision

`gate_violations(decision, inputs, policy, rule_decision=None)` (`packages/response/gates.py`)
lists, in order, the operator gates a decision would violate for the same inputs:

| Violation | When |
|---|---|
| `CONTAINMENT_CONFIDENCE_NOT_MET` | A containment (`rate_limit`, `deploy_honeypot`, `block`, `isolate`) below `containment_min_confidence`. |
| `BLOCK_CONFIDENCE_NOT_MET` | `block` below `block_min_confidence`. |
| `ISOLATION_CONFIDENCE_NOT_MET`, `ISOLATION_NOT_CORROBORATED`, `ISOLATION_ASSET_TOO_CRITICAL` | `isolate` below its confidence minimum, without a known threat or enough recent alerts, or above `isolate_max_criticality`. |
| `HONEYPOT_NOT_ENABLED`, `HONEYPOT_CONFIDENCE_NOT_MET`, `HONEYPOT_ASSET_TOO_CRITICAL` | `deploy_honeypot` with deception off, below its confidence minimum, or above its criticality limit. |
| `MORE_DISRUPTIVE_THAN_RULE_POLICY` | With `rule_decision`: more disruptive than the rule policy's recommendation. |

The immune engine records these with every shadow DQN decision. A property test shows
that this engine never violates its own gates (20,000 random states under each of two
policies, the default and a permissive one). The gates therefore never flag a decision
the rules themselves would make. A Phase 4 executor must never act on a decision with
violations.

## Verification

`tests/unit/response` (271 tests), plus the gate tests in `tests/unit/immune`:

- **Boundaries.** Every score threshold, confidence gate, alert count and criticality
  limit is probed at the largest float below it, exactly at it and the smallest float
  above it. This runs under the default policy and under a policy that changes every
  value.
- **Decision table.** A golden table covers the default rules.
- **Invariants.** They are restated independently of the engine and checked over
  exhaustive boundary grids (8,976 combinations for the default policy, with and without
  deception, and 13,328 for the custom policy; every reachable
  decision exercised) and over 22,500 random inputs under 150 random valid policies.
- **Monotonicity.** More evidence never weakens a recommendation.
- **Configuration.** Covers validation, a pinned version and environment loading.
- **Safety.** The package imports nothing able to act, importing it loads no
  Kafka/database/Redis/HTTP client, and the engine exposes recommendation only.
- **Immune memory** (`test_memory.py`). Over a boundary grid for both policies, a
  recognized memory decides exactly as an analyst's known-threat mark, a false-positive
  history changes no decision (known or not), and an unknown memory adds nothing.

A mutation check changed each of 18 comparisons and rule steps (boundary inclusivity,
escalation limits, gate order, deception conditions); the suite detected every one.

## Limitations

- The defaults are engineering choices, not values calibrated on labelled incidents.
  Tune them with evaluation data before relying on them.
- `confidence` at runtime is the fusion evidence coverage (the share of configured
  fusion weight whose detectors contributed), because ADIS fusion stores no calibrated
  confidence. It is an availability measure, not a probability
  ([IMMUNE_ENGINE.md](IMMUNE_ENGINE.md) §3).
- Recommendations are persisted with their inputs, sources and reason codes; there is
  no Kafka contract for them (OD-33). Executing one is the Phase 4 response engine's
  work, behind its safety gate ([RESPONSE_ENGINE.md](RESPONSE_ENGINE.md)).
