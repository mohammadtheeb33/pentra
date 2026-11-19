"""Joint calibration of a network's ``weighted-mean-v6`` decision (Step 2.11-f).

docs/PHASE2_DEVELOPMENT_PLAN.md, review items 1 and 8. Calibrating each detector to the
budget alone does not bound the final decision (four detectors at 4% each alarm on about
15% of clean traffic together), and the number of incidents is not monotone in a
threshold (loosening one can merge two incidents into one). So the **whole** decision is
replayed on a clean calibration period at every point of a fixed grid, the alert counts
are measured per level for vectors and for incidents, and the point is chosen from the
contiguous feasible region that starts at the strict end:

* a point is **feasible** when every budget holds (vector share and incidents per day,
  per level);
* the **stable region** is the run of feasible points from the strictest one; a feasible
  point after an infeasible one is never chosen (a fragile result of non-monotonicity);
* within it, the most sensitive point one grid step inside its edge (the margin) is
  chosen by default (``most_sensitive``), or the strictest (``strictest``);
* if even the strictest point is infeasible, calibration **fails** and no artifact exists
  (:class:`CalibrationInfeasibleError`, naming what fired at that point).

Binary search is never used for incident counts; it is not used here at all, because the
grid table is the audit record the operator reviews.
"""

import hashlib
import json
from collections.abc import Callable, Mapping, Sequence
from typing import Annotated, Final, Literal, Self
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, model_validator

from packages.events.canonical.v1 import UtcDatetime
from packages.fusion.network import OperatingPoint

CALIBRATION_FORMAT: Final = "adis-fusion-calibration-v1"
BudgetLevel = Literal["medium", "high", "critical"]
LEVELS: Final[tuple[BudgetLevel, ...]] = ("medium", "high", "critical")
Rate = Annotated[float, Field(ge=0, allow_inf_nan=False)]


class CalibrationInfeasibleError(ValueError):
    """No grid point meets every budget; the message names the binding contributors."""


class Budgets(BaseModel):
    """Per level: the share of clean vectors and the incidents per day allowed at or above."""

    model_config = ConfigDict(frozen=True, extra="forbid")
    vector_share: dict[BudgetLevel, Annotated[float, Field(gt=0, lt=1, allow_inf_nan=False)]]
    incidents_per_day: dict[BudgetLevel, Rate]

    @model_validator(mode="after")
    def _complete(self) -> Self:
        if set(self.vector_share) != set(LEVELS) or set(self.incidents_per_day) != set(LEVELS):
            raise ValueError("budgets need medium, high and critical")
        return self


class GridRow(BaseModel):
    """One grid point measured on the calibration period."""

    model_config = ConfigDict(frozen=True, extra="forbid")
    scale: Annotated[float, Field(ge=0, le=1, allow_inf_nan=False)]
    vector_share: dict[BudgetLevel, Rate]
    incidents_per_day: dict[BudgetLevel, Rate]
    feasible: bool


class FusionCalibration(BaseModel):
    """The ``fusion_calibration`` bundle member: the operating point and its evidence."""

    model_config = ConfigDict(frozen=True, extra="forbid")
    format: Literal["adis-fusion-calibration-v1"] = CALIBRATION_FORMAT
    network_id: UUID
    calibrated_models: dict[str, str]
    """Family → registry version id of the models it was measured with; a role model is
    ``family@role`` (:func:`calibrated_models_of`)."""
    operating_point: OperatingPoint
    pick: Literal["most_sensitive", "strictest"]
    budgets: Budgets
    grid: Annotated[tuple[GridRow, ...], Field(min_length=2, max_length=256)]
    period_start: UtcDatetime
    period_end: UtcDatetime
    vectors: Annotated[int, Field(ge=1)]
    days: Annotated[float, Field(gt=0, allow_inf_nan=False)]
    created_at: UtcDatetime

    @model_validator(mode="after")
    def _chosen_point_is_feasible(self) -> Self:
        row = next((row for row in self.grid if row.scale == self.operating_point.scale), None)
        if row is None or not row.feasible:
            raise ValueError("the operating point must be a feasible grid point")
        return self

    def sha256(self) -> str:
        """Content address of the artifact."""
        encoded = json.dumps(self.model_dump(mode="json"), sort_keys=True, separators=(",", ":"))
        return hashlib.sha256(encoded.encode()).hexdigest()


def calibrated_models_of(
    members: Mapping[str, object], roles: Mapping[str, Mapping[str, object]] | None = None
) -> dict[str, str]:
    """A bundle's ``calibrated_models``: each family's version, and ``family@role`` per role.

    A calibration is valid only for exactly these models (Step 2.23). Without role models
    the mapping is the one used before (family → version id).
    """
    found = {family: str(version) for family, version in members.items()}
    for role, models in (roles or {}).items():
        found |= {f"{family}@{role}": str(version) for family, version in models.items()}
    return found


Measure = Callable[[float], tuple[Mapping[BudgetLevel, float], Mapping[BudgetLevel, float]]]
"""Replays the decision at a grid scale; returns (vector shares, incidents per day)."""


def feasible(
    budgets: Budgets,
    shares: Mapping[BudgetLevel, float],
    incidents: Mapping[BudgetLevel, float],
) -> bool:
    """Whether every budget holds."""
    return all(
        shares[level] <= budgets.vector_share[level]
        and incidents[level] <= budgets.incidents_per_day[level]
        for level in LEVELS
    )


def scan(grid: Sequence[float], budgets: Budgets, measure: Measure) -> tuple[GridRow, ...]:
    """Measure every grid point, strictest (scale 1) first."""
    rows = []
    for scale in sorted(set(grid), reverse=True):
        shares, incidents = measure(scale)
        rows.append(
            GridRow(
                scale=scale,
                vector_share=dict(shares),
                incidents_per_day=dict(incidents),
                feasible=feasible(budgets, shares, incidents),
            )
        )
    return tuple(rows)


def choose(
    rows: Sequence[GridRow], pick: Literal["most_sensitive", "strictest"] = "most_sensitive"
) -> GridRow:
    """The operating point of the stable feasible region (see the module documentation).

    Raises:
        CalibrationInfeasibleError: When the strictest point is already infeasible.
    """
    ordered = sorted(rows, key=lambda row: -row.scale)  # strictest first
    if not ordered or not ordered[0].feasible:
        first = ordered[0] if ordered else None
        detail = (
            ""
            if first is None
            else (
                f"; at the strictest point vector shares {first.vector_share} and incidents/day "
                f"{first.incidents_per_day}"
            )
        )
        raise CalibrationInfeasibleError(f"no grid point meets every budget{detail}")
    region = []
    for row in ordered:
        if not row.feasible:
            break
        region.append(row)
    if pick == "strictest" or len(region) == 1:
        return region[0]
    return region[-2]  # one step inside the edge
