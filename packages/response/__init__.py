"""Response policies: turn an assessed threat into an explainable recommendation.

The deterministic baseline (``BaselinePolicyEngine``) applies configured thresholds
(``RESPONSE_POLICY_*``) and returns a ``Recommendation`` with bounded reason codes. It is
advice only: this package performs no I/O and executes nothing, including the disruptive
decisions ``block``, ``isolate`` and ``deploy_honeypot``. Acting on a recommendation is a
later responsibility of ``apps.response_engine`` behind ``DRY_RUN`` and the lab
allowlist. ``gate_violations`` reports which operator gates another policy's decision
(for example the DQN's, ``packages.dqn``) would break. ``assess`` is the execution
interlock: whether an executor may act on a decision at all (calibrated detection, trusted
evidence). See docs/RESPONSE_POLICY.md and docs/EXECUTION_ELIGIBILITY.md.
"""

from packages.response.contracts import (
    CRITICALITY_LEVELS,
    DECISIONS,
    DISRUPTIVE_DECISIONS,
    RESPONSE_TIERS,
    Decision,
    MemorySignal,
    PolicyInput,
    ReasonCode,
    Recommendation,
    ResponseTier,
    criticality_rank,
    disruption_rank,
)
from packages.response.eligibility import (
    ACTIVE_RESPONSES,
    ASSESSMENT_VERSION,
    TIER_OF,
    Blocker,
    CalibrationView,
    Eligibility,
    EvidenceSources,
    assess,
)
from packages.response.engine import (
    BaselinePolicyEngine,
    ResponsePolicyEngine,
    input_level,
    recommend,
    score_band,
    starting_band,
)
from packages.response.gates import GateViolation, gate_violations
from packages.response.policy import BASELINE_ALGORITHM, LEVEL_ALGORITHM, ResponsePolicy

__all__ = [
    "ACTIVE_RESPONSES",
    "ASSESSMENT_VERSION",
    "BASELINE_ALGORITHM",
    "CRITICALITY_LEVELS",
    "DECISIONS",
    "DISRUPTIVE_DECISIONS",
    "LEVEL_ALGORITHM",
    "RESPONSE_TIERS",
    "TIER_OF",
    "BaselinePolicyEngine",
    "Blocker",
    "CalibrationView",
    "Decision",
    "Eligibility",
    "EvidenceSources",
    "GateViolation",
    "MemorySignal",
    "PolicyInput",
    "ReasonCode",
    "Recommendation",
    "ResponsePolicy",
    "ResponsePolicyEngine",
    "ResponseTier",
    "assess",
    "criticality_rank",
    "disruption_rank",
    "gate_violations",
    "input_level",
    "recommend",
    "score_band",
    "starting_band",
]
