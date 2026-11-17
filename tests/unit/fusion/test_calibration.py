"""Joint calibration: the whole decision meets the budgets, chosen from a stable region."""

import random

import pytest

from packages.fusion.calibration import (
    BudgetLevel,
    Budgets,
    CalibrationInfeasibleError,
    GridRow,
    choose,
    scan,
)

BUDGETS = Budgets(
    vector_share={"medium": 0.05, "high": 0.01, "critical": 0.001},
    incidents_per_day={"medium": 5, "high": 1, "critical": 1 / 7},
)
GRID = [index / 10 for index in range(11)]


def row(scale: float, *, ok: bool) -> GridRow:
    share = 0.01 if ok else 0.2
    return GridRow(
        scale=scale,
        vector_share={"medium": share, "high": 0.0, "critical": 0.0},
        incidents_per_day={"medium": 1.0, "high": 0.0, "critical": 0.0},
        feasible=ok,
    )


def test_the_union_of_four_detectors_breaks_a_budget_each_one_meets() -> None:
    """Four independent detectors at 4% each alarm on about 15% of clean vectors together."""
    rng = random.Random(0)
    vectors = 20_000
    draws = [[rng.random() for _ in range(4)] for _ in range(vectors)]

    def measure(scale: float) -> tuple[dict[BudgetLevel, float], dict[BudgetLevel, float]]:
        rate = 0.04 * (1 - scale) + 0.002 * scale  # stricter points fire less
        union = sum(any(value < rate for value in draw) for draw in draws) / vectors
        return (
            {"medium": union, "high": union / 10, "critical": 0.0},
            {"medium": union * 30, "high": union * 3, "critical": 0.0},
        )

    loosest_union = measure(0.0)[0]["medium"]
    assert 0.14 < loosest_union < 0.16  # what per-detector calibration would deploy
    chosen = choose(scan(GRID, BUDGETS, measure))
    assert chosen.vector_share["medium"] <= 0.05  # the joint decision meets the budget
    assert chosen.feasible


def test_an_isolated_feasible_point_after_an_infeasible_one_is_never_chosen() -> None:
    # strictest -> loosest: feasible, feasible, infeasible, feasible (non-monotone merge).
    rows = [row(1.0, ok=True), row(0.9, ok=True), row(0.8, ok=False), row(0.7, ok=True)]
    assert choose(rows).scale == 1.0  # one step inside the edge of {1.0, 0.9}
    assert choose(rows, "strictest").scale == 1.0


def test_the_most_sensitive_point_keeps_one_step_of_margin() -> None:
    rows = [row(scale, ok=True) for scale in (1.0, 0.9, 0.8, 0.7)] + [row(0.6, ok=False)]
    assert choose(rows).scale == 0.8  # 0.7 is the edge; one step inside it
    assert choose(rows, "strictest").scale == 1.0


def test_an_infeasible_strictest_point_fails_and_names_what_fired() -> None:
    with pytest.raises(CalibrationInfeasibleError, match="strictest point"):
        choose([row(1.0, ok=False), row(0.5, ok=True)])


def test_incident_counts_are_measured_at_every_point_not_searched() -> None:
    measured: list[float] = []

    def measure(scale: float) -> tuple[dict[BudgetLevel, float], dict[BudgetLevel, float]]:
        measured.append(scale)
        # Loosening merges incidents: fewer at 0.5 than at 0.6 (not monotone).
        incidents = {0.6: 6.0, 0.5: 4.0}.get(scale, 1.0 if scale > 0.6 else 9.0)
        return (
            {"medium": 0.01, "high": 0.0, "critical": 0.0},
            {"medium": incidents, "high": 0.0, "critical": 0.0},
        )

    rows = scan(GRID, BUDGETS, measure)
    assert sorted(measured) == sorted(GRID)
    assert [r.scale for r in rows if r.feasible] == [1.0, 0.9, 0.8, 0.7, 0.5]
    assert choose(rows).scale == 0.8  # 0.5 lies beyond the infeasible 0.6: not chosen
