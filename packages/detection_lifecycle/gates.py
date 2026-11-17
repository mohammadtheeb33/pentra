"""Single-look acceptance gates of a network's TEST period (Step 2.12-d).

docs/PHASE2_DEV_PREREGISTRATION.md §3 (frozen). Each level has a **design** chosen before
its TEST starts: a duration ``T`` and the most incidents ``k_max`` that may be observed.
The decision is taken **once**, at the end of ``T``:

* ``failed`` as soon as more than ``k_max`` incidents are observed (stopping early for a
  failure never raises the chance of a wrong pass);
* ``pending`` before ``T`` otherwise: there is no early pass;
* at ``T``, ``passed`` when the observed count is at most ``k_max`` **and** the Poisson
  upper bound (widened when daily counts are overdispersed) is within the budget; the
  design guarantees the second for Poisson counts, so it only bites on overdispersion.

The vector alert share of the medium and high levels is checked at the same look, with
the clustered bound of :func:`packages.calibration.rare_events.share_upper`; the critical
share is reported only (pre-registration §2).
"""

from collections.abc import Mapping, Sequence
from typing import Annotated, Final, Literal, Self

from pydantic import BaseModel, ConfigDict, Field, model_validator

from packages.calibration.rare_events import (
    DEFAULT_CONFIDENCE,
    ShareBound,
    dispersion,
    poisson_upper,
    quasi_poisson_upper,
)

GateLevel = Literal["medium", "high", "critical"]
GATE_LEVELS: Final[tuple[GateLevel, ...]] = ("medium", "high", "critical")
ALLOWED_DESIGNS: Final[dict[GateLevel, tuple[tuple[int, int], ...]]] = {
    "medium": ((3, 8),),
    "high": ((3, 0), (5, 1), (7, 2)),
    "critical": ((21, 0), (34, 1), (45, 2)),
}
"""The pre-registered ``(days, k_max)`` designs, shortest first (§3)."""
Verdict = Literal["pending", "passed", "failed"]
Rate = Annotated[float, Field(gt=0, allow_inf_nan=False)]


class GateDesign(BaseModel):
    """One pre-registered design of one level's gate."""

    model_config = ConfigDict(frozen=True, extra="forbid")
    level: GateLevel
    days: Annotated[int, Field(ge=1, le=365)]
    max_incidents: Annotated[int, Field(ge=0, le=100)]

    @model_validator(mode="after")
    def _registered(self) -> Self:
        if (self.days, self.max_incidents) not in ALLOWED_DESIGNS[self.level]:
            raise ValueError(
                f"({self.days} days, <= {self.max_incidents}) is not a pre-registered "
                f"{self.level} design"
            )
        return self

    def longer(self) -> "GateDesign | None":
        """The next longer pre-registered design of this level, if any."""
        designs = ALLOWED_DESIGNS[self.level]
        index = designs.index((self.days, self.max_incidents))
        if index + 1 == len(designs):
            return None
        days, maximum = designs[index + 1]
        return GateDesign(level=self.level, days=days, max_incidents=maximum)


class IncidentBudgets(BaseModel):
    """False incidents allowed on a presumed-clean period (pre-registration §2)."""

    model_config = ConfigDict(frozen=True, extra="forbid")
    medium_per_day: Rate = 5.0
    high_per_day: Rate = 1.0
    critical_per_week: Rate = 1.0

    def per_day(self, level: GateLevel) -> float:
        """The budget of ``level`` per day."""
        if level == "medium":
            return self.medium_per_day
        if level == "high":
            return self.high_per_day
        return self.critical_per_week / 7


class VectorBudgets(BaseModel):
    """Alerting share of vectors allowed on a presumed-clean period (§2)."""

    model_config = ConfigDict(frozen=True, extra="forbid")
    medium: Annotated[float, Field(gt=0, lt=0.05, allow_inf_nan=False)] = 0.01
    high: Annotated[float, Field(gt=0, lt=0.05, allow_inf_nan=False)] = 0.001


class GatePlan(BaseModel):
    """The designs of the three gates of one TEST period."""

    model_config = ConfigDict(frozen=True, extra="forbid")
    medium: GateDesign
    high: GateDesign
    critical: GateDesign

    @model_validator(mode="after")
    def _levels(self) -> Self:
        for level in GATE_LEVELS:
            if self.design(level).level != level:
                raise ValueError(f"the {level} gate needs a {level} design")
        return self

    def design(self, level: GateLevel) -> GateDesign:
        """The design of ``level``."""
        design: GateDesign = getattr(self, level)
        return design

    def check(self, budgets: IncidentBudgets, *, confidence: float = DEFAULT_CONFIDENCE) -> None:
        """Refuse a design whose acceptance would not bound the budget.

        Raises:
            ValueError: ``poisson_upper(k_max, T)`` exceeds a level's budget.
        """
        for level in GATE_LEVELS:
            design = self.design(level)
            bound = poisson_upper(design.max_incidents, design.days, confidence=confidence)
            if bound > budgets.per_day(level) * (1 + 1e-9):
                raise ValueError(
                    f"the {level} design ({design.days} days, <= {design.max_incidents}) bounds "
                    f"{bound:.3f}/day, above the budget of {budgets.per_day(level):.3f}/day"
                )


class IncidentGate(BaseModel):
    """One level's incident gate at one evaluation."""

    model_config = ConfigDict(frozen=True, extra="forbid")
    level: GateLevel
    design: GateDesign
    observed: Annotated[int, Field(ge=0)]
    elapsed_days: Annotated[float, Field(ge=0, allow_inf_nan=False)]
    daily_counts: tuple[int, ...]
    dispersion: float
    upper_per_day: float | None
    budget_per_day: float
    verdict: Verdict
    reason: str


def evaluate_incidents(
    design: GateDesign,
    *,
    observed: int,
    elapsed_days: float,
    daily_counts: Sequence[int],
    budget_per_day: float,
    confidence: float = DEFAULT_CONFIDENCE,
) -> IncidentGate:
    """The single-look verdict of one level (see the module documentation)."""
    spread = dispersion(daily_counts)

    def gate(verdict: Verdict, reason: str, upper: float | None = None) -> IncidentGate:
        return IncidentGate(
            level=design.level,
            design=design,
            observed=observed,
            elapsed_days=elapsed_days,
            daily_counts=tuple(daily_counts),
            dispersion=spread.factor,
            upper_per_day=upper,
            budget_per_day=budget_per_day,
            verdict=verdict,
            reason=reason,
        )

    if observed > design.max_incidents:
        return gate("failed", f"{observed} incidents exceed the design's {design.max_incidents}")
    if elapsed_days < design.days:
        return gate("pending", f"{design.days - elapsed_days:.2f} days left before the one look")
    upper = quasi_poisson_upper(observed, design.days, spread.factor, confidence=confidence)
    if upper > budget_per_day * (1 + 1e-9):
        return gate(
            "failed",
            f"daily counts are overdispersed (x{spread.factor:.2f}): the bound "
            f"{upper:.3f}/day exceeds the budget",
            upper,
        )
    return gate(
        "passed", f"{observed} <= {design.max_incidents} incidents in {design.days} days", upper
    )


class VectorGate(BaseModel):
    """One level's vector-share check at the look."""

    model_config = ConfigDict(frozen=True, extra="forbid")
    level: GateLevel
    alerts: int
    vectors: int
    point: float
    upper: float
    method: str
    budget: float | None
    """``None`` for the critical level: reported, not gated."""
    verdict: Verdict


def evaluate_vectors(
    level: GateLevel, bound: ShareBound, *, budget: float | None, look_reached: bool
) -> VectorGate:
    """Passed when the upper bound is within ``budget`` at the look; no budget: reported."""
    if budget is None:
        verdict: Verdict = "passed"
    elif not look_reached:
        verdict = "pending"
    else:
        verdict = "passed" if bound.upper <= budget else "failed"
    return VectorGate(
        level=level,
        alerts=bound.alerts,
        vectors=bound.vectors,
        point=bound.point,
        upper=bound.upper,
        method=bound.method,
        budget=budget,
        verdict=verdict,
    )


class LevelGate(BaseModel):
    """One level: its incident gate, its vector check, and the combined verdict."""

    model_config = ConfigDict(frozen=True, extra="forbid")
    level: GateLevel
    incidents: IncidentGate
    vectors: VectorGate | None
    verdict: Verdict


def combine(incidents: IncidentGate, vectors: VectorGate | None) -> LevelGate:
    """Failed if either failed, passed if both passed, else pending."""
    verdicts = {incidents.verdict} | ({vectors.verdict} if vectors is not None else set())
    verdict: Verdict = (
        "failed" if "failed" in verdicts else "pending" if "pending" in verdicts else "passed"
    )
    return LevelGate(level=incidents.level, incidents=incidents, vectors=vectors, verdict=verdict)


def verdicts(gates: Mapping[GateLevel, LevelGate]) -> dict[GateLevel, Verdict]:
    """The verdict of each level."""
    return {level: gate.verdict for level, gate in gates.items()}
