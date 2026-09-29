"""Which operator gates a recommendation would violate (audit ADIS-P3-010).

The baseline rules apply the operator's gates while deciding: confidence minimums for
containment, blocking and isolation; isolation corroboration and its criticality limit;
the deception opt-in and its limits. A learned policy (the DQN) chooses freely among the
seven decisions. :func:`gate_violations` states which gates a decision breaks for the
same inputs, so a learned recommendation that the rules would never make is recorded as
such, and never silently treated as permitted. It changes no decision.
"""

from typing import Final, Literal

from packages.response.contracts import (
    Decision,
    PolicyInput,
    criticality_rank,
    disruption_rank,
)
from packages.response.policy import ResponsePolicy

GateViolation = Literal[
    "CONTAINMENT_CONFIDENCE_NOT_MET",
    "BLOCK_CONFIDENCE_NOT_MET",
    "ISOLATION_CONFIDENCE_NOT_MET",
    "ISOLATION_NOT_CORROBORATED",
    "ISOLATION_ASSET_TOO_CRITICAL",
    "HONEYPOT_NOT_ENABLED",
    "HONEYPOT_CONFIDENCE_NOT_MET",
    "HONEYPOT_ASSET_TOO_CRITICAL",
    "MORE_DISRUPTIVE_THAN_RULE_POLICY",
]
"""The bounded vocabulary of gate violations."""

CONTAINMENT: Final[frozenset[Decision]] = frozenset(
    {"rate_limit", "deploy_honeypot", "block", "isolate"}
)


def gate_violations(
    decision: Decision,
    inputs: PolicyInput,
    policy: ResponsePolicy,
    *,
    rule_decision: Decision | None = None,
) -> tuple[GateViolation, ...]:
    """The operator gates ``decision`` violates for ``inputs`` under ``policy``, in order.

    ``rule_decision``, when given, also flags a decision more disruptive than the rule
    policy's recommendation for the same inputs.
    """
    violations: list[GateViolation] = []
    confidence = inputs.confidence
    criticality = criticality_rank(inputs.asset_criticality)
    if decision in CONTAINMENT and confidence < policy.containment_min_confidence:
        violations.append("CONTAINMENT_CONFIDENCE_NOT_MET")
    if decision == "block" and confidence < policy.block_min_confidence:
        violations.append("BLOCK_CONFIDENCE_NOT_MET")
    if decision == "isolate":
        if confidence < policy.isolate_min_confidence:
            violations.append("ISOLATION_CONFIDENCE_NOT_MET")
        if not (
            inputs.known_threat or inputs.recent_alert_count >= policy.isolate_min_recent_alerts
        ):
            violations.append("ISOLATION_NOT_CORROBORATED")
        if criticality > criticality_rank(policy.isolate_max_criticality):
            violations.append("ISOLATION_ASSET_TOO_CRITICAL")
    if decision == "deploy_honeypot":
        if not policy.honeypot_enabled:
            violations.append("HONEYPOT_NOT_ENABLED")
        if confidence < policy.honeypot_min_confidence:
            violations.append("HONEYPOT_CONFIDENCE_NOT_MET")
        if criticality > criticality_rank(policy.honeypot_max_criticality):
            violations.append("HONEYPOT_ASSET_TOO_CRITICAL")
    if rule_decision is not None and disruption_rank(decision) > disruption_rank(rule_decision):
        violations.append("MORE_DISRUPTIVE_THAN_RULE_POLICY")
    return tuple(violations)
