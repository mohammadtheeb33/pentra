"""Rare-event bounds and single-look gates (Step 2.12-d, pre-registration §3)."""

import pytest

from packages.calibration.rare_events import poisson_upper, share_upper
from packages.detection_lifecycle.gates import (
    GateDesign,
    GatePlan,
    IncidentBudgets,
    evaluate_incidents,
)


@pytest.mark.parametrize(("k", "bound"), [(0, 2.996), (1, 4.744), (2, 6.296), (8, 14.43)])
def test_poisson_bounds_match_the_preregistered_table(k: int, bound: float) -> None:
    assert poisson_upper(k, 1.0) == pytest.approx(bound, abs=0.01)


def test_a_share_bound_is_never_zero() -> None:
    bound = share_upper([(0, 1_000)] * 72)
    assert bound.upper == pytest.approx(2.996 / 72_000, rel=1e-3)


def test_clustered_alerts_widen_the_share_bound() -> None:
    spread = share_upper([(1, 1_000)] * 60)
    clustered = share_upper([(60, 1_000)] + [(0, 1_000)] * 59)
    assert clustered.point == spread.point
    assert clustered.upper > spread.upper


def test_unregistered_design_is_refused() -> None:
    with pytest.raises(ValueError, match="pre-registered"):
        GateDesign(level="critical", days=14, max_incidents=0)


def test_the_owner_designs_bound_their_budgets() -> None:
    plan = GatePlan(
        medium=GateDesign(level="medium", days=3, max_incidents=8),
        high=GateDesign(level="high", days=5, max_incidents=1),
        critical=GateDesign(level="critical", days=21, max_incidents=0),
    )
    plan.check(IncidentBudgets())
    assert plan.high.longer() == GateDesign(level="high", days=7, max_incidents=2)
    assert plan.medium.longer() is None


def _gate(observed: int, elapsed: float, daily: list[int]) -> str:
    design = GateDesign(level="high", days=5, max_incidents=1)
    return evaluate_incidents(
        design, observed=observed, elapsed_days=elapsed, daily_counts=daily, budget_per_day=1.0
    ).verdict


def test_no_early_pass_but_early_failure() -> None:
    assert _gate(0, 4.9, [0, 0, 0, 0, 0]) == "pending"
    assert _gate(2, 1.0, [2]) == "failed"
    assert _gate(1, 5.0, [0, 0, 1, 0, 0]) == "passed"
