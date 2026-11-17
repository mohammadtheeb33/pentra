"""Daily monitoring of an enforcing network against its alert budgets (Step 2.12-e).

docs/PHASE2_DEVELOPMENT_PLAN.md 2.12-e. Calibration and the TEST gates are measured on
past traffic; a network changes. Every day the published incidents and alerting vector
shares are compared with the budgets (point values: this watches, it does not accept).
A day **exceeds** when an incident count or a vector share of the medium or high level is
above its budget, or the critical incidents of the trailing week exceed theirs. When the
last ``sustained_days`` complete days all exceed, recalibration or relearning is
recommended; with ``DETECTION_AUTO_DEMOTE`` the network also returns to ``shadow``
(demotion only: nothing is ever promoted, trained or activated automatically).

Analysts' ``false_positive`` verdicts of the day are reported beside the counts.
"""

from collections.abc import Sequence
from dataclasses import dataclass
from datetime import date
from typing import Any

from packages.detection_lifecycle.gates import IncidentBudgets, VectorBudgets


@dataclass(frozen=True, slots=True)
class DailyLoad:
    """One complete day of an enforcing network's published results."""

    day: date
    vectors: int
    alerts: dict[str, int]
    """Vectors at or above ``medium``, ``high`` and ``critical``."""
    incidents: dict[str, int]
    """Incidents first seen that day reaching ``medium``, ``high`` and ``critical``."""
    false_positive_verdicts: int = 0


def _exceeded(
    index: int,
    days: Sequence[DailyLoad],
    incidents: IncidentBudgets,
    vectors: VectorBudgets,
) -> list[str]:
    today = days[index]
    reasons = []
    for level, budget in (("medium", incidents.medium_per_day), ("high", incidents.high_per_day)):
        if today.incidents.get(level, 0) > budget:
            reasons.append(f"{level} incidents {today.incidents[level]} > {budget:g}")
    for level, share_budget in (("medium", vectors.medium), ("high", vectors.high)):
        share = today.alerts.get(level, 0) / today.vectors if today.vectors else 0.0
        if share > share_budget:
            reasons.append(f"{level} vector share {share:.3%} > {share_budget:.3%}")
    week = days[max(0, index - 6) : index + 1]
    critical = sum(day.incidents.get("critical", 0) for day in week)
    if len(week) == 7 and critical > incidents.critical_per_week:
        reasons.append(f"critical incidents {critical} in 7 days > {incidents.critical_per_week:g}")
    return reasons


def assess(
    days: Sequence[DailyLoad],
    *,
    incidents: IncidentBudgets,
    vectors: VectorBudgets,
    sustained_days: int,
) -> dict[str, Any]:
    """The per-day exceedances of ``days`` (oldest first) and whether they are sustained."""
    if sustained_days < 1:
        raise ValueError("sustained_days must be at least 1")
    rows = []
    for index, day in enumerate(days):
        reasons = _exceeded(index, days, incidents, vectors)
        rows.append(
            {
                "day": day.day.isoformat(),
                "vectors": day.vectors,
                "alerts": day.alerts,
                "incidents": day.incidents,
                "false_positive_verdicts": day.false_positive_verdicts,
                "exceeded": reasons,
            }
        )
    recent = rows[-sustained_days:]
    sustained = len(recent) == sustained_days and all(row["exceeded"] for row in recent)
    return {"days": rows, "sustained_days": sustained_days, "sustained": sustained}
