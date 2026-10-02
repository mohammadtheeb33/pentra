"""Immune memory aggregates: what one fingerprint's current encounters add up to (no I/O).

An *encounter* is what memory concluded about one threat (docs/IMMUNE_MEMORY.md §3). Each
threat has one **current** encounter per memory; it contributes:

- one encounter of its classification, ``verified_threat`` or ``false_positive``
  (``retracted`` contributes nothing: the threat was reopened);
- for a verified threat, its severity rank on :data:`SEVERITY_SCALE`;
- for a verified threat whose decisive response was an effectiveness sample, one sample
  of that action, and one success if it worked.

:class:`Aggregate` holds those sums as integers and refuses any impossible state
(negative counts, more successes than samples, sums that disagree), so rates are derived
from counts and never drift. :func:`best_action` is ``best-action-v1``. Updating an
aggregate is ``remove(old current encounter) + add(new one)``; recomputing it from the
current encounters gives the same result (tested), which makes memory auditable.
"""

from collections.abc import Iterable, Mapping
from datetime import datetime
from fractions import Fraction
from typing import Annotated, Final, Literal, Self
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, StrictBool, StrictInt, model_validator

from packages.immune_memory.fingerprint import Fingerprint

ContainmentAction = Literal["rate_limit", "deploy_honeypot", "block", "isolate"]
"""Actions whose effectiveness memory evaluates (``monitor`` and ``alert`` cannot stop a
threat; they record ADIS's own work)."""

CONTAINMENT_ACTIONS: Final[tuple[ContainmentAction, ...]] = (
    "rate_limit",
    "deploy_honeypot",
    "block",
    "isolate",
)
"""Least to most disruptive (the order of ``packages.response.DECISIONS``)."""

Classification = Literal["verified_threat", "false_positive", "retracted"]
CLASSIFICATIONS: Final[tuple[Classification, ...]] = (
    "verified_threat",
    "false_positive",
    "retracted",
)

ActionOutcome = Literal[
    "verified_success",
    "execution_failed",
    "compensated",
    "rolled_back",
    "rollback_failed",
    "simulated",
    "not_executed",
]
"""What happened to a threat's decisive containment response (``action-outcome-v1``)."""

ACTION_OUTCOMES: Final[tuple[ActionOutcome, ...]] = (
    "verified_success",
    "execution_failed",
    "compensated",
    "rolled_back",
    "rollback_failed",
    "simulated",
    "not_executed",
)
SAMPLE_OUTCOMES: Final[frozenset[ActionOutcome]] = frozenset(
    {"verified_success", "execution_failed", "compensated", "rolled_back", "rollback_failed"}
)
"""Outcomes of a real execution: effectiveness samples (the others never are)."""

OUTCOME_RULE: Final = "action-outcome-v1"

Severity = Literal["info", "low", "medium", "high", "critical"]
SEVERITY_SCALE: Final = "severity-rank-v1"
SEVERITY_RANKS: Final[Mapping[Severity, int]] = {
    "info": 0,
    "low": 1,
    "medium": 2,
    "high": 3,
    "critical": 4,
}
MAX_SEVERITY_RANK: Final = 4

BEST_ACTION_RULE: Final = "best-action-v1"
BEST_ACTION_MIN_SAMPLES: Final = 3
"""Samples an action needs before it can be the best action (part of ``best-action-v1``:
the result is stored, so it must not depend on deployment configuration)."""

Count = Annotated[StrictInt, Field(ge=0, le=2_147_483_647)]


class ActionStats(BaseModel):
    """Effectiveness samples of one action and how many succeeded."""

    model_config = ConfigDict(frozen=True, extra="forbid")
    samples: Count = 0
    successes: Count = 0

    @model_validator(mode="after")
    def _possible(self) -> Self:
        if self.successes > self.samples:
            raise ValueError("an action cannot succeed more often than it was sampled")
        return self

    @property
    def ratio(self) -> Fraction | None:
        """The exact success ratio, or ``None`` without samples (not a probability)."""
        return None if self.samples == 0 else Fraction(self.successes, self.samples)


class Contribution(BaseModel):
    """What one current encounter adds to its memory's aggregate."""

    model_config = ConfigDict(frozen=True, extra="forbid")
    classification: Classification
    severity: Severity
    action: ContainmentAction | None = None
    action_success: StrictBool | None = None

    @model_validator(mode="after")
    def _consistent(self) -> Self:
        if self.action_success is not None and (
            self.classification != "verified_threat" or self.action is None
        ):
            raise ValueError("only a verified threat's decisive action is a sample")
        return self


def sample_success(classification: Classification, outcome: ActionOutcome | None) -> bool | None:
    """Whether an encounter is an effectiveness sample, and if so whether it succeeded.

    Only a verified threat's decisive response with a real execution outcome is a sample;
    it succeeded exactly when the outcome is ``verified_success``. The database enforces
    the same rule (CHECK ``action_success_rule``).
    """
    if classification != "verified_threat" or outcome not in SAMPLE_OUTCOMES:
        return None
    return outcome == "verified_success"


def _no_actions() -> dict[ContainmentAction, ActionStats]:
    return {action: ActionStats() for action in CONTAINMENT_ACTIONS}


class Aggregate(BaseModel):
    """The counters of one memory; every invariant holds or construction fails."""

    model_config = ConfigDict(frozen=True, extra="forbid")
    encounter_count: Count = 0
    verified_threat_count: Count = 0
    false_positive_count: Count = 0
    severity_rank_sum: Count = 0
    actions: dict[ContainmentAction, ActionStats] = Field(default_factory=_no_actions)

    @model_validator(mode="after")
    def _invariants(self) -> Self:
        if set(self.actions) != set(CONTAINMENT_ACTIONS):
            raise ValueError("an aggregate covers every containment action")
        if self.encounter_count != self.verified_threat_count + self.false_positive_count:
            raise ValueError("encounters must equal verified threats plus false positives")
        if self.response_sample_count > self.verified_threat_count:
            raise ValueError("each verified encounter has at most one sample")
        if self.severity_rank_sum > MAX_SEVERITY_RANK * self.verified_threat_count:
            raise ValueError("the severity sum exceeds its scale")
        return self

    @property
    def response_sample_count(self) -> int:
        """Effectiveness samples over every action."""
        return sum(stats.samples for stats in self.actions.values())

    @property
    def best_action(self) -> ContainmentAction | None:
        """``best-action-v1`` over these counts."""
        return best_action(self.actions)

    @property
    def false_positive_ratio(self) -> Fraction | None:
        """False positives over encounters, or ``None`` without encounters."""
        if self.encounter_count == 0:
            return None
        return Fraction(self.false_positive_count, self.encounter_count)

    @property
    def mean_severity_rank(self) -> Fraction | None:
        """The verified encounters' mean rank on :data:`SEVERITY_SCALE`, or ``None``."""
        if self.verified_threat_count == 0:
            return None
        return Fraction(self.severity_rank_sum, self.verified_threat_count)

    def _shift(self, contribution: Contribution, sign: int) -> Self:
        if contribution.classification == "retracted":
            return self
        values = self.model_dump()
        actions = dict(self.actions)
        values["encounter_count"] += sign
        if contribution.classification == "false_positive":
            values["false_positive_count"] += sign
        else:
            values["verified_threat_count"] += sign
            values["severity_rank_sum"] += sign * SEVERITY_RANKS[contribution.severity]
            if contribution.action is not None and contribution.action_success is not None:
                stats = actions[contribution.action]
                actions[contribution.action] = ActionStats(
                    samples=stats.samples + sign,
                    successes=stats.successes + sign * int(contribution.action_success),
                )
        values["actions"] = actions
        return type(self).model_validate(values)

    def replace(self, old: Contribution | None, new: Contribution | None) -> Self:
        """The aggregate after a threat's current encounter changes from ``old`` to ``new``.

        Raises:
            pydantic.ValidationError: The result would be impossible (``old`` was never
                counted): a bug or tampered storage, never a state to persist.
        """
        result = self
        if old is not None:
            result = result._shift(old, -1)
        if new is not None:
            result = result._shift(new, 1)
        return result

    @classmethod
    def of(cls, contributions: Iterable[Contribution]) -> Self:
        """Recompute from the current encounters (the reference for incremental updates)."""
        result = cls()
        for contribution in contributions:
            result = result._shift(contribution, 1)
        return result


def best_action(actions: Mapping[ContainmentAction, ActionStats]) -> ContainmentAction | None:
    """``best-action-v1``: the evidence-based best containment action, or ``None``.

    A candidate has at least :data:`BEST_ACTION_MIN_SAMPLES` samples and a majority of
    successes. Candidates rank by higher success ratio (exact fractions), then more
    samples, then the less disruptive action. Recommendations never enter: only verified
    outcomes of executed responses are samples.
    """
    candidates = [
        (stats.ratio, stats.samples, -CONTAINMENT_ACTIONS.index(action), action)
        for action, stats in actions.items()
        if stats.samples >= BEST_ACTION_MIN_SAMPLES and 2 * stats.successes > stats.samples
    ]
    if not candidates:
        return None
    return max(candidates)[3]


class MemorySnapshot(BaseModel):
    """One memory as stored: identity, revision, seen interval and aggregate."""

    model_config = ConfigDict(frozen=True, extra="forbid")
    memory_id: UUID
    fingerprint: Fingerprint
    revision: Annotated[StrictInt, Field(ge=1)]
    first_seen: datetime
    last_seen: datetime
    aggregate: Aggregate
    best_action: ContainmentAction | None

    @model_validator(mode="after")
    def _consistent(self) -> Self:
        if self.first_seen > self.last_seen:
            raise ValueError("first_seen must not be after last_seen")
        if self.best_action != self.aggregate.best_action:
            raise ValueError("the stored best action disagrees with its evidence")
        return self
