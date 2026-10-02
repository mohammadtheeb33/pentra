"""What memory may learn from a threat, and what its responses actually achieved (no I/O).

Learning eligibility (docs/IMMUNE_MEMORY.md §4.1): a threat is learned only once an analyst
classified it (``resolved`` or ``false_positive``) and none of its Phase 4 responses is
still unfinished; a learned threat that is no longer classified (reopened) is retracted.

Response effectiveness, ``action-outcome-v1`` (§4.2): only containment responses are
evaluated, and only the *decisive* one (the last containment response executed for
real) can be a sample. Executed is not effective: success needs Phase 4's verified,
standing effect (``successful`` without dry-run); every failure, compensating rollback,
operator rollback and failed rollback counts against the action; dry-run simulations and
responses that never executed are recorded but never sampled. A false positive's
response is never a sample.

:func:`conclude` turns a threat and its responses into the evidence of one encounter and
its hash: the same facts always give the same hash, so a replayed or repeated resolution
is recognized and counted once.
"""

import hashlib
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from datetime import datetime
from typing import Final, Literal
from uuid import UUID

from pydantic import JsonValue

from packages.immune_memory.fingerprint import Fingerprint, canonical_json
from packages.immune_memory.memory import (
    CONTAINMENT_ACTIONS,
    OUTCOME_RULE,
    ActionOutcome,
    Classification,
    ContainmentAction,
    Severity,
)

FINAL_STATUSES: Final = frozenset({"resolved", "false_positive"})
"""Threat statuses that are an analyst's final classification."""

UNFINISHED_RESPONSE_STATUSES: Final = frozenset(
    {"recommended", "pending_approval", "approved", "executing", "rollback_pending", "rolling_back"}
)
"""Response statuses whose outcome is not known yet: their threat waits."""

EXECUTION_FAILURES: Final = frozenset({"execution_failed", "attempts_exhausted"})
COMPENSATIONS: Final = frozenset({"verification_failed", "partial_effect"})
MAX_LISTED_RESPONSES: Final = 32

Skip = Literal["not_classified", "responses_unfinished", "not_settled", "no_behavior_evidence"]
"""Why a threat is not learned now (it may be later)."""


@dataclass(frozen=True, slots=True)
class ThreatFacts:
    """The authoritative threat, as learning reads it."""

    id: UUID
    host_id: str
    status: str
    severity: Severity
    threat_type: str
    first_seen: datetime
    last_seen: datetime
    updated_at: datetime


@dataclass(frozen=True, slots=True)
class ResponseFacts:
    """One Phase 4 response of the threat, as learning reads it."""

    id: UUID
    action_type: str
    status: str
    status_reason: str | None
    dry_run: bool
    started_at: datetime | None
    created_at: datetime
    updated_at: datetime
    rollback_requested_by: str | None

    @property
    def containment(self) -> bool:
        """Whether this is a containment action (the only kind memory evaluates)."""
        return self.action_type in CONTAINMENT_ACTIONS

    @property
    def unfinished(self) -> bool:
        """Whether its outcome is not known yet."""
        return self.status in UNFINISHED_RESPONSE_STATUSES


@dataclass(frozen=True, slots=True)
class Conclusion:
    """What memory concludes about one threat now: the content of one encounter."""

    classification: Classification
    response: ResponseFacts | None
    action: ContainmentAction | None
    outcome: ActionOutcome | None
    evidence: dict[str, JsonValue]
    evidence_sha256: str


def classification_of(status: str) -> Classification:
    """``resolved`` → verified threat, ``false_positive`` → false positive, else retracted."""
    if status == "resolved":
        return "verified_threat"
    if status == "false_positive":
        return "false_positive"
    return "retracted"


def outcome_of(response: ResponseFacts) -> ActionOutcome:
    """``action-outcome-v1``: what a containment response achieved (see the module doc)."""
    if response.dry_run:
        return "simulated"
    if response.started_at is None:
        return "not_executed"
    status, reason = response.status, response.status_reason
    if status == "successful":
        return "verified_success"
    if status == "failed":
        return "execution_failed" if reason in EXECUTION_FAILURES else "not_executed"
    if status == "rolled_back":
        return "compensated" if reason in COMPENSATIONS else "rolled_back"
    if status == "rollback_failed":
        return "rollback_failed"
    return "not_executed"  # cancelled (never applied); unfinished ones are never concluded


def decisive_response(responses: Iterable[ResponseFacts]) -> ResponseFacts | None:
    """The last containment response executed for real, else the last containment one."""
    containment = [response for response in responses if response.containment]
    executed = [r for r in containment if not r.dry_run and r.started_at is not None]
    if executed:
        return max(executed, key=lambda r: (r.started_at, r.created_at, str(r.id)))
    if containment:
        return max(containment, key=lambda r: (r.created_at, str(r.id)))
    return None


def blocker(
    threat: ThreatFacts,
    responses: Sequence[ResponseFacts],
    *,
    now: datetime,
    settle_seconds: float,
    learned: bool,
) -> Skip | None:
    """Why the threat cannot be concluded now, or ``None``.

    ``learned``: the threat has a current, non-retracted encounter (a reclassification
    away from ``resolved``/``false_positive`` must then be retracted).
    """
    if (now - threat.updated_at).total_seconds() < settle_seconds:
        return "not_settled"
    if threat.status not in FINAL_STATUSES:
        return None if learned else "not_classified"
    if any(response.unfinished for response in responses):
        return "responses_unfinished"
    return None


def _iso(moment: datetime) -> str:
    return moment.isoformat()


def conclude(
    threat: ThreatFacts, responses: Sequence[ResponseFacts], fingerprint: Fingerprint
) -> Conclusion:
    """The encounter memory draws from the threat and its finished responses."""
    classification = classification_of(threat.status)
    ordered = sorted(responses, key=lambda r: (r.created_at, str(r.id)))
    listed: list[JsonValue] = [
        {
            "id": str(response.id),
            "action": response.action_type,
            "status": response.status,
            "status_reason": response.status_reason,
            "dry_run": response.dry_run,
            "executed": response.started_at is not None,
        }
        for response in ordered[:MAX_LISTED_RESPONSES]
    ]
    decisive = None if classification == "retracted" else decisive_response(ordered)
    action: ContainmentAction | None = None
    outcome: ActionOutcome | None = None
    if decisive is not None:
        action = next(a for a in CONTAINMENT_ACTIONS if a == decisive.action_type)
        outcome = outcome_of(decisive)
    evidence: dict[str, JsonValue] = {
        "outcome_rule": OUTCOME_RULE,
        "fingerprint": {
            "type": fingerprint.fingerprint_type,
            "version": fingerprint.fingerprint_version,
            "value": fingerprint.value,
        },
        "classification": classification,
        "threat": {
            "status": threat.status,
            "severity": threat.severity,
            "threat_type": threat.threat_type,
            "first_seen": _iso(threat.first_seen),
            "last_seen": _iso(threat.last_seen),
        },
        "decisive_response": (
            None
            if decisive is None
            else {"id": str(decisive.id), "action": action, "outcome": outcome}
        ),
        "responses": listed,
        "response_count": len(ordered),
    }
    return Conclusion(
        classification=classification,
        response=decisive,
        action=action,
        outcome=outcome,
        evidence=evidence,
        evidence_sha256=hashlib.sha256(canonical_json(evidence)).hexdigest(),
    )
