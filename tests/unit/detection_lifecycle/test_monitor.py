"""Post-enforcement monitoring against the alert budgets (Step 2.12-e)."""

from datetime import date, timedelta

from packages.detection_lifecycle.gates import IncidentBudgets, VectorBudgets
from packages.detection_lifecycle.monitor import DailyLoad, assess

START = date(2026, 11, 1)
QUIET = {"medium": 0, "high": 0, "critical": 0}


def day(index: int, *, medium: int = 0, critical: int = 0, alerts: int = 0) -> DailyLoad:
    return DailyLoad(
        day=START + timedelta(days=index),
        vectors=10_000,
        alerts={"medium": alerts, "high": 0, "critical": 0},
        incidents={"medium": medium, "high": 0, "critical": critical},
    )


def run(days: list[DailyLoad]) -> dict[str, object]:
    return assess(days, incidents=IncidentBudgets(), vectors=VectorBudgets(), sustained_days=3)


def test_three_days_over_budget_are_sustained() -> None:
    days = [day(index) for index in range(4)] + [day(index, medium=6) for index in range(4, 7)]
    verdict = run(days)
    assert verdict["sustained"] is True


def test_a_quiet_day_between_breaks_the_run() -> None:
    days = [day(0, medium=6), day(1, medium=6), day(2), day(3, medium=6), day(4, alerts=200)]
    verdict = run(days)
    assert verdict["sustained"] is False
    rows = verdict["days"]
    assert isinstance(rows, list)
    assert rows[4]["exceeded"] == ["medium vector share 2.000% > 1.000%"]


def test_critical_incidents_are_judged_over_a_week() -> None:
    days = [day(index) for index in range(7)]
    days[2] = day(2, critical=1)
    assert not run(days)["days"][-1]["exceeded"]  # type: ignore[index]
    days[5] = day(5, critical=1)
    assert run(days)["days"][-1]["exceeded"] == ["critical incidents 2 in 7 days > 1"]  # type: ignore[index]
