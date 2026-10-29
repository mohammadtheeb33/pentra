"""Choose an operating threshold on validation data against explicit quality targets."""

from typing import Annotated, Literal

import numpy as np
from numpy.typing import NDArray
from pydantic import BaseModel, ConfigDict, Field

Rate = Annotated[float, Field(ge=0, le=1, allow_inf_nan=False)]


class Targets(BaseModel):
    """Detection rate, false-positive rate and F1 goals (pentra.pdf KPIs by default)."""

    model_config = ConfigDict(frozen=True, extra="forbid")
    recall_min: Rate = 0.95
    fpr_max: Rate = 0.05
    f1_min: Rate = 0.94


class OperatingPoint(BaseModel):
    """A threshold and the validation quality it was chosen for (``score >= threshold``)."""

    model_config = ConfigDict(frozen=True, extra="forbid")
    threshold: Annotated[float, Field(allow_inf_nan=False)]
    feasible: bool
    recall: Rate
    fpr: Rate
    f1: Rate


def select_operating_point(
    scores: NDArray[np.floating],
    truth: NDArray[np.integer],
    targets: Targets | None = None,
    *,
    objective: Literal["f1", "recall"] = "f1",
) -> OperatingPoint:
    """Best threshold meeting every target; otherwise the best under the FPR bound.

    ``objective="f1"`` maximizes F1; ``"recall"`` maximizes the detection rate (ties go
    to the higher F1), spending the whole false-positive budget. Tied scores are never
    split across a threshold. ``feasible`` reports whether all targets were met on this
    data; the fallback never hides an infeasible target.

    Raises:
        ValueError: Scores are not finite, lengths differ or a class is missing.
    """
    goals = targets or Targets()
    s_all = np.asarray(scores, dtype=np.float64)
    y_all = np.asarray(truth, dtype=np.int64)
    if (
        s_all.shape != y_all.shape
        or s_all.ndim != 1
        or not np.isfinite(s_all).all()
        or set(np.unique(y_all).tolist()) != {0, 1}
    ):
        raise ValueError("calibration requires finite scores and both classes")
    order = np.argsort(-s_all, kind="stable")
    s, y = s_all[order], y_all[order]
    ends = np.r_[np.flatnonzero(np.diff(s) != 0), len(s) - 1]
    positives, negatives = int(y.sum()), int((y == 0).sum())
    tp = np.cumsum(y)[ends]
    fp = ends + 1 - tp
    recall = tp / positives
    fpr = fp / negatives
    f1 = 2 * tp / (ends + 1 + positives)
    allowed = fpr < goals.fpr_max
    feasible = allowed & (recall >= goals.recall_min) & (f1 >= goals.f1_min)
    mask = feasible if feasible.any() else allowed
    if not mask.any():
        return OperatingPoint(
            threshold=float(np.nextafter(s[0], np.inf)), feasible=False, recall=0, fpr=0, f1=0
        )
    candidates = np.flatnonzero(mask)
    if objective == "recall":
        top = candidates[recall[candidates] == recall[candidates].max()]
        best = int(top[np.argmax(f1[top])])
    else:
        best = int(candidates[np.argmax(f1[candidates])])
    return OperatingPoint(
        threshold=float(s[ends[best]]),
        feasible=bool(feasible.any()),
        recall=float(recall[best]),
        fpr=float(fpr[best]),
        f1=float(f1[best]),
    )
