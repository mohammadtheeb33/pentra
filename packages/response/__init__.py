"""Response policies: turn an assessed threat into an explainable recommendation.

The deterministic baseline (``BaselinePolicyEngine``) applies configured thresholds
(``RESPONSE_POLICY_*``) and returns a ``Recommendation`` with bounded reason codes. It is
advice only: this package performs no I/O and executes nothing, including the disruptive
decisions ``block``, ``isolate`` and ``deploy_honeypot``. Acting on a recommendation is a
later responsibility of ``apps.response_engine`` behind ``DRY_RUN`` and the lab
allowlist. ``gate_violations`` reports which operator gates another policy's decision
(for example the DQN's, ``packages.dqn``) would break. See docs/RESPONSE_POLICY.md.
"""

from packages.response.contracts import (
    CRITICALITY_LEVELS,
    DECISIONS,
    DISRUPTIVE_DECISIONS,
    Decision,
    PolicyInput,
    ReasonCode,
    Recommendation,
    criticality_rank,
    disruption_rank,
)
from packages.response.engine import (
    BaselinePolicyEngine,
    ResponsePolicyEngine,
    recommend,
    score_band,
)
from packages.response.gates import GateViolation, gate_violations
from packages.response.policy import BASELINE_ALGORITHM, ResponsePolicy

__all__ = [
    "BASELINE_ALGORITHM",
    "CRITICALITY_LEVELS",
    "DECISIONS",
    "DISRUPTIVE_DECISIONS",
    "BaselinePolicyEngine",
    "Decision",
    "GateViolation",
    "PolicyInput",
    "ReasonCode",
    "Recommendation",
    "ResponsePolicy",
    "ResponsePolicyEngine",
    "criticality_rank",
    "disruption_rank",
    "gate_violations",
    "recommend",
    "score_band",
]
