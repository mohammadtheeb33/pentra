"""The detection lifecycle operations the control worker runs for one network (Step 2.12).

docs/PHASE2_DEVELOPMENT_PLAN.md 2.12-d/e. Each operation is an administrator's job with a
written reason (the audit context), except monitoring, which only reads and may demote:

* :meth:`DetectionLifecycle.activate_bundle`: the network decides with a bundle. An
  enforcing network first returns to shadow: a new bundle must pass its own TEST.
* :meth:`DetectionLifecycle.start_test`: start a TEST period now, with designs fixed
  before it starts and recorded in the journal. No second attempt on the same bundle
  while one is running or passed; after a failure the failed level's design must be the
  next longer one, and a level with none left needs a new bundle.
* :meth:`DetectionLifecycle.evaluate`: the single-look gates of the current attempt.
  Under ``staged``, a passed critical gate is recorded for the bundle (the response
  eligibility then stops restricting critical results).
* :meth:`DetectionLifecycle.set_mode`: ``enforcing`` only when the current attempt's
  medium and high gates passed (and critical under ``required``); returning to shadow or
  learning is always allowed.
* :meth:`DetectionLifecycle.monitor`: post-enforcement budgets, and the optional demotion.

The levels measured are the stored full-path levels of the bundle's results: in shadow
the bundle decides exactly as it would when enforcing, so the measurement is of the set
that will run. Incidents are counted with fusion's own joining rules.
"""

from collections import defaultdict
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any, Final, Literal
from uuid import UUID

from packages.calibration.rare_events import share_upper
from packages.config import DetectionLifecycleSettings, FusionSettings
from packages.database import Database
from packages.detection_lifecycle import store
from packages.detection_lifecycle.gates import (
    GATE_LEVELS,
    GateDesign,
    GateLevel,
    GatePlan,
    IncidentBudgets,
    LevelGate,
    VectorBudgets,
    combine,
    evaluate_incidents,
    evaluate_vectors,
)
from packages.detection_lifecycle.monitor import DailyLoad, assess
from packages.detection_lifecycle.split import earliest_test_start
from packages.fusion.incidents import IncidentPolicy, incident_spans
from packages.fusion.levels import DETECTION_LEVELS
from packages.model_registry.bundles import CALIBRATION, DetectorBundle, DetectorBundles
from packages.model_registry.domain import AuditContext

SYSTEM_ACTOR: Final = "system:detection-monitor"
Mode = Literal["learning", "shadow", "enforcing"]


class LifecycleError(Exception):
    """A lifecycle request is refused; the message says why and what would allow it."""


@dataclass(frozen=True, slots=True)
class LifecycleConfig:
    """Budgets, gate designs and rules of the lifecycle (from settings)."""

    plan: GatePlan
    incident_budgets: IncidentBudgets
    vector_budgets: VectorBudgets
    critical_gate: Literal["staged", "required"]
    embargo: timedelta
    incidents: IncidentPolicy
    min_coverage: float
    monitor_window_days: int
    monitor_sustained_days: int
    auto_demote: bool

    @classmethod
    def from_settings(
        cls, lifecycle: DetectionLifecycleSettings, fusion: FusionSettings
    ) -> "LifecycleConfig":
        """The configuration of ``lifecycle`` and fusion's critical gate and incident rules.

        Raises:
            ValueError: A gate design is not pre-registered or does not bound its budget.
        """
        budgets = IncidentBudgets(
            medium_per_day=lifecycle.detection_incident_budget_medium,
            high_per_day=lifecycle.detection_incident_budget_high,
            critical_per_week=lifecycle.detection_incident_budget_critical_per_week,
        )
        plan = GatePlan(
            medium=GateDesign(
                level="medium",
                days=lifecycle.detection_gate_medium_days,
                max_incidents=lifecycle.detection_gate_medium_max_incidents,
            ),
            high=GateDesign(
                level="high",
                days=lifecycle.detection_gate_high_days,
                max_incidents=lifecycle.detection_gate_high_max_incidents,
            ),
            critical=GateDesign(
                level="critical",
                days=lifecycle.detection_gate_critical_days,
                max_incidents=lifecycle.detection_gate_critical_max_incidents,
            ),
        )
        plan.check(budgets)
        return cls(
            plan=plan,
            incident_budgets=budgets,
            vector_budgets=VectorBudgets(
                medium=lifecycle.detection_vector_budget_medium,
                high=lifecycle.detection_vector_budget_high,
            ),
            critical_gate=fusion.fusion_critical_gate,
            embargo=timedelta(seconds=lifecycle.detection_embargo_seconds),
            incidents=IncidentPolicy(
                merge_gap=timedelta(seconds=fusion.fusion_incident_merge_gap_seconds),
                max_duration=timedelta(seconds=fusion.fusion_incident_max_duration_seconds),
                activity_merge_gap=timedelta(seconds=fusion.fusion_activity_merge_gap_seconds),
            ),
            min_coverage=lifecycle.detection_test_min_coverage,
            monitor_window_days=lifecycle.detection_monitor_window_days,
            monitor_sustained_days=lifecycle.detection_monitor_sustained_days,
            auto_demote=lifecycle.detection_auto_demote,
        )


def _at_least(level: str, floor: str) -> bool:
    return DETECTION_LEVELS.index(level) >= DETECTION_LEVELS.index(floor)


def _aware(text: str) -> datetime:
    return datetime.fromisoformat(text).astimezone(UTC)


@dataclass(frozen=True, slots=True)
class Attempt:
    """One TEST attempt of a bundle, from the journal."""

    number: int
    bundle_id: UUID
    start: datetime
    plan: GatePlan
    failed: dict[str, GateDesign]
    """Levels that failed in this attempt, with their design."""


class DetectionLifecycle:
    """Lifecycle operations over the bundles service and the network's stored results."""

    def __init__(
        self, database: Database, bundles: DetectorBundles, config: LifecycleConfig
    ) -> None:
        self._database = database
        self._bundles = bundles
        self._config = config

    # --- reading ------------------------------------------------------------------

    async def _active(self, network_id: UUID) -> DetectorBundle:
        bundle = await self._bundles.active(network_id)
        if bundle is None:
            raise LifecycleError("the network has no active detector bundle")
        return bundle

    async def attempts(self, network_id: UUID, bundle_id: UUID) -> list[Attempt]:
        """The TEST attempts of ``bundle_id``, oldest first."""
        async with self._database.session() as session:
            events = await store.journal(
                session, network_id, actions=("test_started", "test_failed")
            )
        found: list[Attempt] = []
        for event in events:
            if event.bundle_id != bundle_id:
                continue
            if event.action == "test_started":
                found.append(
                    Attempt(
                        number=int(event.details["attempt"]),
                        bundle_id=bundle_id,
                        start=_aware(str(event.details["start"])),
                        plan=GatePlan.model_validate(event.details["plan"]),
                        failed={},
                    )
                )
            elif found and int(event.details.get("attempt", 0)) == found[-1].number:
                found[-1].failed.update(
                    {
                        level: GateDesign.model_validate(design)
                        for level, design in event.details["failed"].items()
                    }
                )
        return found

    async def _calibration_period(self, bundle: DetectorBundle) -> datetime:
        keys = await self._bundles.member_keys(bundle)
        version = await self._bundles.registry.get_version(keys[CALIBRATION])
        period = version.training_dataset.get("period")
        if not isinstance(period, dict) or "until" not in period:
            raise LifecycleError("the bundle's calibration does not record its period")
        return _aware(str(period["until"]))

    async def _calibration_fusion_version(self, bundle: DetectorBundle) -> str:
        keys = await self._bundles.member_keys(bundle)
        version = await self._bundles.registry.get_version(keys[CALIBRATION])
        recorded = version.metadata.get("fusion_version")
        if not isinstance(recorded, str):
            raise LifecycleError("the bundle's calibration does not record its fusion version")
        return recorded

    # --- operations ---------------------------------------------------------------

    async def activate_bundle(
        self, network_id: UUID, bundle_id: UUID, *, audit: AuditContext
    ) -> dict[str, Any]:
        """Make ``bundle_id`` the network's; an enforcing network returns to shadow first."""
        bundle = await self._bundles.get(bundle_id)
        if bundle.network_id != network_id:
            raise LifecycleError("the bundle belongs to another network")
        mode = await self._bundles.mode(network_id)
        demoted = False
        if mode == "enforcing":
            await self._bundles.set_mode(
                network_id,
                "shadow",
                audit=AuditContext(
                    actor=audit.actor,
                    reason="new bundle activated: it must pass its own TEST before enforcing",
                ),
                details={"bundle_id": str(bundle_id)},
            )
            demoted = True
        await self._bundles.activate(bundle_id, audit=audit)
        return {
            "network_id": str(network_id),
            "bundle_id": str(bundle_id),
            "members": {family: str(version) for family, version in bundle.members.items()},
            "calibrated": bundle.calibrated,
            "mode": "shadow" if demoted else mode,
            "demoted_to_shadow": demoted,
        }

    async def start_test(
        self,
        network_id: UUID,
        *,
        audit: AuditContext,
        now: datetime,
        plan: GatePlan | None = None,
    ) -> dict[str, Any]:
        """Start a TEST attempt of the active calibrated bundle at ``now``."""
        bundle = await self._active(network_id)
        if not bundle.calibrated:
            raise LifecycleError("a TEST measures a calibrated bundle: calibrate it first")
        mode = await self._bundles.mode(network_id)
        if mode == "learning":
            raise LifecycleError("a TEST runs in shadow or enforcing, not while learning")
        chosen = plan or self._config.plan
        chosen.check(self._config.incident_budgets)
        async with self._database.session() as session:
            activation = await store.activation(session, network_id)
        if activation is None:
            raise LifecycleError("the network has no active detector bundle")
        earliest = earliest_test_start(
            await self._calibration_period(bundle), activation.activated_at, self._config.embargo
        )
        if now < earliest:
            raise LifecycleError(
                f"a TEST may start at {earliest.isoformat()} (after the calibrated bundle runs "
                "and one embargo after its calibration period)"
            )
        previous = await self.attempts(network_id, bundle.id)
        if previous:
            last = previous[-1]
            if not last.failed:
                raise LifecycleError(
                    "this bundle's TEST attempt is still running or passed; a new attempt "
                    "needs a failed one (no restarts to re-roll a result)"
                )
            for level, design in last.failed.items():
                longer = design.longer()
                if longer is None:
                    raise LifecycleError(
                        f"the {level} gate failed with its longest design: retrain or "
                        "recalibrate (a new bundle) before another TEST"
                    )
                current = chosen.design(level)  # type: ignore[arg-type]
                if current.days < longer.days:
                    chosen = chosen.model_copy(update={level: longer})
        attempt = len(previous) + 1
        details = {
            "attempt": attempt,
            "start": now.isoformat(),
            "plan": chosen.model_dump(mode="json"),
            "earliest": earliest.isoformat(),
            "critical_gate": self._config.critical_gate,
        }
        await self._bundles.journal(
            network_id, "test_started", bundle_id=bundle.id, audit=audit, details=details
        )
        return {"network_id": str(network_id), "bundle_id": str(bundle.id), **details}

    async def measure(self, network_id: UUID, attempt: Attempt, *, now: datetime) -> dict[str, Any]:
        """The gates of ``attempt`` measured on the results stored up to ``now``."""
        expected = await self._calibration_fusion_version(
            await self._bundles.get(attempt.bundle_id)
        )
        gates: dict[GateLevel, LevelGate] = {}
        coverage: dict[str, float] = {}
        versions: dict[str, int] = {}
        async with self._database.session() as session:
            for level in GATE_LEVELS:
                design = attempt.plan.design(level)
                window_end = attempt.start + timedelta(days=design.days)
                until = min(now, window_end)
                elapsed = max(0.0, (until - attempt.start) / timedelta(days=1))
                alerts = await store.alerting(
                    session,
                    network_id,
                    attempt.start,
                    until,
                    bundle_id=attempt.bundle_id,
                    path="full",
                )
                spans = [
                    span
                    for span in incident_spans(
                        alerts, self._config.incidents, network_id=network_id
                    )
                    if _at_least(span.level, level)
                ]
                daily = store.daily(
                    [(span.first_seen, 1) for span in spans],
                    attempt.start,
                    max(1, int(elapsed + 0.999)),
                )
                incidents = evaluate_incidents(
                    design,
                    observed=len(spans),
                    elapsed_days=elapsed,
                    daily_counts=daily,
                    budget_per_day=self._config.incident_budgets.per_day(level),
                )
                blocks = await store.hourly_levels(
                    session,
                    network_id,
                    attempt.start,
                    until,
                    bundle_id=attempt.bundle_id,
                    path="full",
                )
                hours = max(1, int((until - attempt.start) / timedelta(hours=1)))
                coverage[level] = len(blocks) / hours
                look = elapsed >= design.days
                budget = (
                    None
                    if level == "critical"
                    else self._config.vector_budgets.medium
                    if level == "medium"
                    else self._config.vector_budgets.high
                )
                vectors = (
                    evaluate_vectors(
                        level,
                        share_upper([(block.at_least(level), block.vectors) for block in blocks]),
                        budget=budget,
                        look_reached=look,
                    )
                    if blocks
                    else None
                )
                gate = combine(incidents, vectors)
                if (
                    look
                    and gate.verdict == "passed"
                    and coverage[level] < self._config.min_coverage
                ):
                    gate = gate.model_copy(update={"verdict": "failed"})
                if look and not blocks:
                    gate = gate.model_copy(update={"verdict": "failed"})
                gates[level] = gate
            versions = await store.fusion_versions(
                session, network_id, attempt.start, now, bundle_id=attempt.bundle_id
            )
        foreign = {version: count for version, count in versions.items() if version != expected}
        if foreign:
            gates = {
                level: gate.model_copy(update={"verdict": "failed"})
                for level, gate in gates.items()
            }
        return {
            "attempt": attempt.number,
            "bundle_id": str(attempt.bundle_id),
            "start": attempt.start.isoformat(),
            "measured_until": now.isoformat(),
            "verdicts": {level: gate.verdict for level, gate in gates.items()},
            "gates": {level: gate.model_dump(mode="json") for level, gate in gates.items()},
            "hour_coverage": coverage,
            "fusion_version": expected,
            "other_fusion_versions": foreign,
        }

    async def evaluate(
        self, network_id: UUID, *, audit: AuditContext, now: datetime
    ) -> dict[str, Any]:
        """Measure the current attempt, journal it, record a passed critical gate."""
        bundle = await self._active(network_id)
        attempts = await self.attempts(network_id, bundle.id)
        if not attempts:
            raise LifecycleError("no TEST has started for the active bundle")
        attempt = attempts[-1]
        measured = await self.measure(network_id, attempt, now=now)
        verdicts: dict[str, str] = measured["verdicts"]
        await self._bundles.journal(
            network_id, "gates_evaluated", bundle_id=bundle.id, audit=audit, details=measured
        )
        failed = {
            level: attempt.plan.design(level).model_dump(mode="json")  # type: ignore[arg-type]
            for level, verdict in verdicts.items()
            if verdict == "failed" and level not in attempt.failed
        }
        if failed:
            await self._bundles.journal(
                network_id,
                "test_failed",
                bundle_id=bundle.id,
                audit=audit,
                details={"attempt": attempt.number, "failed": failed},
            )
        critical_recorded = False
        if (
            verdicts["critical"] == "passed"
            and not attempt.failed
            and not failed
            and not await self._bundles.critical_verified(network_id)
        ):
            await self._bundles.verify_critical(
                network_id,
                bundle.id,
                audit=audit,
                details={"attempt": attempt.number, "gate": measured["gates"]["critical"]},
            )
            critical_recorded = True
        return {**measured, "newly_failed": sorted(failed), "critical_recorded": critical_recorded}

    async def set_mode(
        self, network_id: UUID, mode: Mode, *, audit: AuditContext, now: datetime
    ) -> dict[str, Any]:
        """Move the network to ``mode``; ``enforcing`` only through the current attempt's gates."""
        details: dict[str, Any] = {}
        if mode == "enforcing":
            bundle = await self._active(network_id)
            if not bundle.calibrated:
                raise LifecycleError("enforcing needs a calibrated bundle")
            attempts = await self.attempts(network_id, bundle.id)
            if not attempts:
                raise LifecycleError("enforcing needs a TEST of the active bundle")
            measured = await self.measure(network_id, attempts[-1], now=now)
            verdicts = measured["verdicts"]
            needed = ["medium", "high"] + (
                ["critical"] if self._config.critical_gate == "required" else []
            )
            missing = [level for level in needed if verdicts[level] != "passed"]
            if missing:
                raise LifecycleError(
                    "the gates of "
                    + ", ".join(f"{level} ({verdicts[level]})" for level in missing)
                    + " have not passed"
                )
            details = {"attempt": measured["attempt"], "verdicts": verdicts}
        previous = await self._bundles.set_mode(network_id, mode, audit=audit, details=details)
        return {"network_id": str(network_id), "from": previous, "to": mode, **details}

    async def monitor(
        self, network_id: UUID, *, audit: AuditContext, now: datetime
    ) -> dict[str, Any]:
        """Compare the last complete days with the budgets; demote when configured."""
        mode = await self._bundles.mode(network_id)
        if mode != "enforcing":
            return {"network_id": str(network_id), "mode": mode, "monitored": False}
        today = now.astimezone(UTC).replace(hour=0, minute=0, second=0, microsecond=0)
        start = today - timedelta(days=self._config.monitor_window_days)
        async with self._database.session() as session:
            blocks = await store.hourly_levels(
                session, network_id, start, today, bundle_id=None, path="published"
            )
            alerts = await store.alerting(
                session, network_id, start, today, bundle_id=None, path="published"
            )
            verdicts = await store.false_positive_verdicts(session, network_id, start, today)
        spans = incident_spans(alerts, self._config.incidents, network_id=network_id)
        per_day: dict[int, dict[str, Any]] = defaultdict(
            lambda: {
                "vectors": 0,
                "alerts": dict.fromkeys(GATE_LEVELS, 0),
                "incidents": dict.fromkeys(GATE_LEVELS, 0),
            }
        )
        for block in blocks:
            day = per_day[int((block.hour - start) / timedelta(days=1))]
            day["vectors"] += block.vectors
            for level in GATE_LEVELS:
                day["alerts"][level] += block.at_least(level)
        for span in spans:
            index = int((span.first_seen - start) / timedelta(days=1))
            for level in GATE_LEVELS:
                if _at_least(span.level, level):
                    per_day[index]["incidents"][level] += 1
        loads = [
            DailyLoad(
                day=(start + timedelta(days=index)).date(),
                vectors=per_day[index]["vectors"],
                alerts=per_day[index]["alerts"],
                incidents=per_day[index]["incidents"],
                false_positive_verdicts=verdicts.get((start + timedelta(days=index)).date(), 0),
            )
            for index in range(self._config.monitor_window_days)
        ]
        verdict = assess(
            loads,
            incidents=self._config.incident_budgets,
            vectors=self._config.vector_budgets,
            sustained_days=self._config.monitor_sustained_days,
        )
        report: dict[str, Any] = {
            "network_id": str(network_id),
            "mode": mode,
            "monitored": True,
            **verdict,
        }
        bundle = await self._bundles.active(network_id)
        if verdict["sustained"]:
            await self._bundles.journal(
                network_id,
                "recalibration_recommended",
                bundle_id=None if bundle is None else bundle.id,
                audit=audit,
                details={"days": verdict["days"][-self._config.monitor_sustained_days :]},
            )
            report["recommendation"] = "recalibrate or relearn: the budgets were exceeded"
            if self._config.auto_demote:
                await self._bundles.set_mode(
                    network_id,
                    "shadow",
                    audit=AuditContext(
                        actor=audit.actor,
                        reason="automatic demotion: alert budgets exceeded on consecutive days",
                    ),
                    details={"auto_demote": True},
                )
                report["demoted_to"] = "shadow"
        return report
