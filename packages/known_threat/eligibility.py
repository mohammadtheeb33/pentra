"""Whether a known-threat model may raise a level (pre-registration annex F-c).

All four must hold; otherwise the model is shadow evidence, recorded and never raising a
level, with the unmet conditions named:

1. ``KNOWN_THREAT_MIN_CONFIRMED`` distinct confirmed malicious groups in FIT and SELECT;
2. ``KNOWN_THREAT_MIN_TEST_CONFIRMED`` confirmed malicious groups in TEST;
3. the TEST false-positive rate at its operating point within ``KNOWN_THREAT_FPR_MAX``;
4. **added value**: at least ``KNOWN_THREAT_MIN_ADDED_SHARE`` of TEST's confirmed malicious
   vectors are found by the model and fired on by no danger rule. Below it the model only
   reproduces the rules.

Synthetic labels never count here: they are reported separately.
"""

from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True, slots=True)
class EligibilityRules:
    """Annex F-c thresholds (settings ``KNOWN_THREAT_*``)."""

    min_confirmed: int
    min_test_confirmed: int
    fpr_max: float
    min_added_share: float


@dataclass(frozen=True, slots=True)
class HoldoutEvidence:
    """What TEST showed about the model at its operating point."""

    confirmed_groups_trained: int
    confirmed_groups_test: int
    negatives: int
    false_positives: int
    confirmed_positives: int
    found_not_by_rules: int


def eligibility(rules: EligibilityRules, evidence: HoldoutEvidence) -> dict[str, Any]:
    """The verdict, the measured values and the reasons it is not eligible."""
    fpr = evidence.false_positives / evidence.negatives if evidence.negatives else 1.0
    added = (
        evidence.found_not_by_rules / evidence.confirmed_positives
        if evidence.confirmed_positives
        else 0.0
    )
    reasons = []
    if evidence.confirmed_groups_trained < rules.min_confirmed:
        reasons.append(
            f"{evidence.confirmed_groups_trained} confirmed threats to learn from "
            f"(needs {rules.min_confirmed})"
        )
    if evidence.confirmed_groups_test < rules.min_test_confirmed:
        reasons.append(
            f"{evidence.confirmed_groups_test} confirmed threats in TEST "
            f"(needs {rules.min_test_confirmed})"
        )
    if not evidence.negatives:
        reasons.append("TEST holds no benign vector")
    elif fpr > rules.fpr_max:
        reasons.append(f"TEST false-positive rate {fpr:.3%} above {rules.fpr_max:.3%}")
    if added < rules.min_added_share:
        reasons.append(
            f"only {added:.1%} of TEST's confirmed attacks are found beyond the danger rules "
            f"(needs {rules.min_added_share:.0%})"
        )
    return {
        "eligible": not reasons,
        "reasons": reasons,
        "test_fpr": fpr,
        "added_share": added,
        "evidence": {
            "confirmed_groups_trained": evidence.confirmed_groups_trained,
            "confirmed_groups_test": evidence.confirmed_groups_test,
            "negatives": evidence.negatives,
            "false_positives": evidence.false_positives,
            "confirmed_positives": evidence.confirmed_positives,
            "found_not_by_rules": evidence.found_not_by_rules,
        },
    }
