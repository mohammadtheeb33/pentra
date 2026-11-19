"""Joint calibration of one network's ``weighted-mean-v6`` decision (Step 2.11-f).

docs/PHASE2_DEVELOPMENT_PLAN.md and :mod:`packages.fusion.calibration`. On a clean
calibration period (``CAL``) of one network, for a candidate bundle's models:

1. each vector's detector contributions are computed once (they do not depend on the
   operating point);
2. at every grid scale the whole decision is replayed in event-time order, each host's
   dynamic thresholds fed by its own earlier results at that scale (causal), and alerting
   results are joined into incidents with the same rules fusion uses;
3. vector shares and incidents per day per level give the grid table; the operating point
   is chosen from the stable feasible region, or calibration fails with no artifact.

The artifact records the models it was measured with (``calibrated_models``), so a bundle
can only pair it with exactly those (:class:`packages.model_registry.bundles.DetectorBundles`).

Entity windows (feature set 5.0, ``weighted-mean-v7``, Step 2.23) are replayed the same
way: their incidents belong to the address, and a bundle with role models names every
role model in ``calibrated_models``
(:func:`packages.fusion.calibration.calibrated_models_of`).
"""

from collections import defaultdict
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Literal
from uuid import UUID

from packages.features.window_record import AnyFeatureVector, EntityWindowVector
from packages.fusion.calibration import (
    LEVELS,
    BudgetLevel,
    Budgets,
    FusionCalibration,
    GridRow,
    choose,
    scan,
)
from packages.fusion.contracts import Contribution
from packages.fusion.corroboration import RISK_HORIZON, Window
from packages.fusion.engine import fuse_network
from packages.fusion.incidents import IncidentPolicy, entity_of, incident_spans
from packages.fusion.levels import DETECTION_LEVELS, DetectionLevel, ScoreSample
from packages.fusion.network import DecisionContext, KnownInput, OperatingPoint
from packages.fusion.novelty import NoveltyBaseline
from packages.fusion.policy import DetectorName, FusionPolicy

DEFAULT_GRID = tuple(index / 20 for index in range(21))
"""Twenty-one points from the baseline's own thresholds (0) to the strictest (1)."""


@dataclass(frozen=True, slots=True)
class CalibrationEntry:
    """One clean vector, its event's source, its detector contributions and known-threat view.

    An entity window (feature set 5.0, Step 2.23) is calibrated like a per-event vector;
    its incidents belong to its address (``host_id``), as in fusion, and ``source_ip`` is
    not read.
    """

    vector: AnyFeatureVector
    source_ip: str | None
    signals: Mapping[DetectorName, Contribution]
    known: KnownInput | None = None

    @property
    def entity(self) -> str:
        """The incident entity fusion gives this vector's alerts."""
        if isinstance(self.vector, EntityWindowVector):
            return self.vector.host_id
        return entity_of(self.source_ip, self.vector.host_id)


ORDER: list[str] = list(DETECTION_LEVELS)


def _at_least(level: str | None, floor: BudgetLevel) -> bool:
    return level is not None and ORDER.index(level) >= ORDER.index(floor)


def _previous(windows: list[Window], at: datetime, policy: FusionPolicy) -> tuple[Window, ...]:
    """What the live path reads (corroboration_history): the newest, within a day, before ``at``."""
    settings = policy.corroboration
    if settings is None:
        return ()
    kept = [window for window in windows if at - RISK_HORIZON <= window.at < at]
    del windows[: len(windows) - len(kept)]  # ordered by time: older ones never return
    return tuple(kept[-settings.history_limit :])


def decisions(
    entries: Sequence[CalibrationEntry],
    policy: FusionPolicy,
    *,
    network_id: UUID,
    bundle_id: UUID,
    baseline: NoveltyBaseline | None,
    point: OperatingPoint,
) -> list[tuple[CalibrationEntry, DetectionLevel | None]]:
    """Every entry's published level at ``point``, in event-time order (causal histories)."""
    levels_policy = policy.levels
    if levels_policy is None:
        raise ValueError("calibration needs a levelled weighted-mean-v6 policy")
    ordered = sorted(entries, key=lambda entry: (entry.vector.window_end, str(entry.vector.id)))
    history: dict[str, list[ScoreSample]] = defaultdict(list)
    windows: dict[str, list[Window]] = defaultdict(list)
    found: list[tuple[CalibrationEntry, DetectionLevel | None]] = []
    for entry in ordered:
        context = DecisionContext(
            network_id=network_id,
            requested_mode="enforcing",
            bundle_id=bundle_id,
            operating_point=point,
            critical_verified=True,
            novelty_baseline=baseline,
            known=entry.known,
            previous=_previous(windows[entry.vector.host_id], entry.vector.window_end, policy),
        )
        samples = history[entry.vector.host_id]
        result = fuse_network(
            entry.vector, entry.signals, policy, context=context, score_history=samples
        )
        samples.append(
            ScoreSample(
                anomaly_id=result.id,
                observed_at=entry.vector.window_end,
                score=result.final_anomaly_score,
            )
        )
        if len(samples) > levels_policy.max_samples:
            del samples[: len(samples) - levels_policy.max_samples]
        if result.corroboration is not None:  # weighted-mean-v7: the entity's windows
            windows[entry.vector.host_id].append(
                result.corroboration.current.window(
                    entry.vector.window_end,
                    alerted=result.corroboration.level in ("medium", "high", "critical"),
                )
            )
        found.append((entry, result.detection_level))
    return found


def replay(
    entries: Sequence[CalibrationEntry],
    policy: FusionPolicy,
    *,
    network_id: UUID,
    bundle_id: UUID,
    baseline: NoveltyBaseline | None,
    incidents: IncidentPolicy,
    point: OperatingPoint,
    days: float,
) -> tuple[dict[BudgetLevel, float], dict[BudgetLevel, float]]:
    """Vector shares and incidents per day at or above each level, at ``point``."""
    decided = decisions(
        entries, policy, network_id=network_id, bundle_id=bundle_id, baseline=baseline, point=point
    )
    alerts: dict[BudgetLevel, int] = {
        level: sum(_at_least(found, level) for _, found in decided) for level in LEVELS
    }
    published = [(entry.vector.window_end, entry.entity, found) for entry, found in decided]
    spans = incident_spans(published, incidents, network_id=network_id)
    shares = {level: alerts[level] / max(1, len(decided)) for level in LEVELS}
    per_day = {
        level: sum(_at_least(span.level, level) for span in spans) / days for level in LEVELS
    }
    return shares, per_day


def calibrate(
    entries: Sequence[CalibrationEntry],
    policy: FusionPolicy,
    *,
    network_id: UUID,
    bundle_id: UUID,
    calibrated_models: Mapping[str, str],
    baseline: NoveltyBaseline | None,
    incidents: IncidentPolicy,
    budgets: Budgets,
    period_start: datetime,
    period_end: datetime,
    created_at: datetime,
    grid: Sequence[float] = DEFAULT_GRID,
    pick: Literal["most_sensitive", "strictest"] = "most_sensitive",
    demoted_rules: tuple[str, ...] = (),
) -> FusionCalibration:
    """The joint calibration artifact, or :class:`CalibrationInfeasibleError`."""
    if not entries:
        raise ValueError("the calibration period holds no clean vectors")
    days = max((period_end - period_start) / timedelta(days=1), 1 / 24)

    def measure(scale: float) -> tuple[dict[BudgetLevel, float], dict[BudgetLevel, float]]:
        return replay(
            entries,
            policy,
            network_id=network_id,
            bundle_id=bundle_id,
            baseline=baseline,
            incidents=incidents,
            point=OperatingPoint(scale=scale, demoted_rules=demoted_rules),
            days=days,
        )

    rows: tuple[GridRow, ...] = scan(grid, budgets, measure)
    chosen = choose(rows, pick)
    return FusionCalibration(
        network_id=network_id,
        calibrated_models=dict(calibrated_models),
        operating_point=OperatingPoint(scale=chosen.scale, demoted_rules=demoted_rules),
        pick=pick,
        budgets=budgets,
        grid=rows,
        period_start=period_start,
        period_end=period_end,
        vectors=len(entries),
        days=days,
        created_at=created_at,
    )
