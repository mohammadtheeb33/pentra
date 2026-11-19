"""Entity windows under ``weighted-mean-v7`` on one network of flows (annex H, Step 2.23).

The system the university pilot runs, on a public flow capture, through the system's own
code:

1. **Events and windows.** Each flow becomes the canonical flow event of a network sensor
   (as annex G-a). In entity scope (2.19) every internal endpoint of the network's ranges
   is an address; its feature set 5.0 windows come from the offline path that equals the
   live generator (:func:`ml.evaluation.detection.windows_v5.entity_window_vectors`), one
   per active address per tick. No profile snapshot exists for a capture (the novelty
   features are 0 and ``profile_complete`` 0); beaconing considers every destination.
   Beyond ``windows_max`` windows whole addresses are sampled
   (:func:`~ml.evaluation.level3e.protocol.sample_entities`), so each kept address keeps
   every window, as corroboration and risk need.
2. **Periods** by :func:`~ml.evaluation.level3e.protocol.plan_periods`.
3. **Training** (per arm, as annex G-d): ``label_free`` selects TRAIN's clean windows with
   the deployment's window selection (:func:`select_clean_windows`, the window rules that
   raise a level) and the pre-registered ``RULE_SHARE`` response; ``benign_only`` first
   leaves out the windows labelled malicious. The network's Isolation Forest and
   Autoencoder on 5.0 from the system's trainers (no role models: a capture has no
   assigned roles; no novelty baseline: 5.0 carries novelty itself).
4. **Decisions** by :class:`FusionRuntime`'s window path: shadow over CAL, the joint
   calibration of the windows (:func:`ml.training.fusion_calibration.calibrate`), then
   enforcing over TEST. Seasonal statistics, scores and corroboration read in-memory
   equivalents of their PostgreSQL histories, starting at CAL.
5. **Measures** (:func:`~ml.evaluation.level3e.protocol.measure`).

:func:`v6_comparison` runs the frozen level-3 ``weighted-mean-v6`` sensor-scope path
(annex G, unchanged code) on the same flows with these periods.
"""

import asyncio
import time
import uuid
from array import array
from collections import Counter, defaultdict
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any, Final

import numpy as np
from numpy.typing import NDArray

from apps.detector.autoencoder import AutoencoderRuntime
from apps.detector.fusion import FusionRuntime, WindowSources
from apps.detector.fusion_metrics import FusionMetrics
from apps.detector.network_detectors import NetworkDetectorSet, WindowModels
from apps.detector.runtime import RuntimeDetector
from apps.detector.seasonal import SeasonalRuntime
from ml.evaluation.detection.windows_v5 import entity_ticks, entity_window_vectors
from ml.evaluation.level3 import pipeline as frozen
from ml.evaluation.level3.flows import FlowTable
from ml.evaluation.level3e.protocol import (
    EntityFlows,
    Periods,
    Protocol,
    at_least,
    measure,
    phase_of,
    plan_periods,
    review,
    sample_entities,
)
from ml.training import autoencoder as ae_training
from ml.training import isolation_forest as if_training
from ml.training.fusion_calibration import CalibrationEntry, calibrate, decisions
from ml.training.network_calibration import CalibrationRefusedError, targets
from ml.training.network_detectors import limits as clean_limits
from ml.training.split import SplitPlan
from packages.autoencoder.metadata import AEParameters, NormalDataPolicy
from packages.config import (
    DetectionLifecycleSettings,
    Environment,
    FeatureGeneratorSettings,
    FusionSettings,
    SeasonalSettings,
)
from packages.detection.model import ForestParameters
from packages.detection_lifecycle.clean import (
    WindowSelection,
    select_clean_windows,
    window_safety_rules,
)
from packages.detection_lifecycle.service import LifecycleConfig
from packages.events.canonical import CanonicalEvent, CanonicalEventError, parse_canonical_event
from packages.features.entity import EntityScope
from packages.features.roles import RoleMap
from packages.features.window_record import AnyFeatureVector, EntityWindowVector
from packages.features.windows import FlowRecord, flow_records, tick_ceil
from packages.fusion.calibration import (
    CalibrationInfeasibleError,
    FusionCalibration,
    calibrated_models_of,
)
from packages.fusion.contracts import Contribution
from packages.fusion.corroboration import RISK_HORIZON, Window
from packages.fusion.danger import DangerPolicy
from packages.fusion.levels import DetectionLevel, LevelPolicy, ScoreSample
from packages.fusion.network import OperatingPoint
from packages.fusion.policy import DetectorName, FusionPolicy
from packages.fusion.storage import VectorScope
from packages.statistical.seasonal import SEASONAL_FEATURES, SeasonalSample

HOST: Final = "sensor"
NAMESPACE: Final = uuid.UUID("8f3e1c2a-6b4d-4e7f-9a1c-2d5e8f0b3c71")
ARMS: Final = ("label_free", "benign_only")
PORTED: Final = frozenset({"tcp", "udp", "sctp"})
MODEL_VERSION: Final = "level3e"


@dataclass(frozen=True, slots=True)
class Dataset:
    """How one dataset's flows are read as a network (registered in annex H-a)."""

    name: str
    cidrs: tuple[str, ...]
    """The internal ranges (the entity scope)."""
    unidirectional: bool = False
    """Records are one direction each (NetFlow v5/v9 style), not biflows."""


@dataclass(slots=True)
class Decided:
    """A window kept for decisions and its label (1, 0 or -1)."""

    vector: EntityWindowVector
    label: int
    phase: str = "embargo"

    @property
    def complete(self) -> bool:
        """Its counts are exact (no overflow)."""
        return self.vector.complete


@dataclass(slots=True)
class Windows:
    """What the window pass kept for one network."""

    network: uuid.UUID
    dataset: Dataset
    decisions: list[Decided]
    flows: dict[str, EntityFlows]
    periods: Periods | None
    report: dict[str, Any] = field(default_factory=dict)


def _iso(epoch: float) -> str:
    return datetime.fromtimestamp(epoch, UTC).isoformat()


def _event(name: str, table: FlowTable, row: int, *, unidirectional: bool) -> CanonicalEvent:
    """The canonical flow event of one row (annex G-a; a direction model when one-way)."""
    ported = table.protocol[row] in PORTED
    payload: dict[str, Any] = {
        "schema_version": "1.0",
        "event_id": str(uuid.uuid5(NAMESPACE, f"{name}/{row}")),
        "timestamp": _iso(float(table.start[row])),
        "received_at": _iso(float(table.end[row])),
        "source_type": "agent",
        "source_name": "adis-agent@sensor",
        "host_id": HOST,
        "category": "network",
        "event_type": "network.flow",
        "src_ip": table.src[row],
        "dst_ip": table.dst[row],
        "src_port": int(table.sport[row]) if ported else None,
        "dst_port": int(table.dport[row]) if ported else None,
        "protocol": table.protocol[row],
        "bytes_sent": int(table.sent[row]),
        "bytes_received": None if unidirectional else int(table.received[row]),
    }
    if unidirectional:
        payload["metadata"] = {"direction_model": "unidirectional"}
    return parse_canonical_event(payload)


def _utc(epoch: float) -> datetime:
    """A flow start as its event's time (the canonical event parses ``_iso`` to this)."""
    return datetime.fromtimestamp(epoch, UTC)


@dataclass(frozen=True, slots=True)
class _Started:
    """What :func:`entity_ticks` reads of a record: its event time."""

    event_time: datetime


def _records(
    name: str,
    table: FlowTable,
    dataset: Dataset,
    scope: EntityScope,
    entity: str,
    indices: NDArray[np.int64],
    sides: NDArray[np.int8],
) -> list[FlowRecord]:
    """One address's records, rebuilt from its rows (in receipt order) and sides."""
    found: list[FlowRecord] = []
    for row, side in zip(indices.tolist(), sides.tolist(), strict=True):
        event = _event(name, table, row, unidirectional=dataset.unidirectional)
        named, record = flow_records(event, scope)[side]
        if named != entity:  # pragma: no cover - the same event gives the same records
            raise RuntimeError("a rebuilt record belongs to another address")
        found.append(record)
    return found


def windows(
    name: str,
    table: FlowTable,
    dataset: Dataset,
    protocol: Protocol,
    generator: FeatureGeneratorSettings,
) -> Windows:
    """Every window of the kept addresses, holding one address's records at a time.

    Pass 1 parses every flow once and keeps, per address, only its rows and its side
    (0: the episode entity, initiator first). The windows each address would have are
    counted from its flows' start times (a record's ``event_time``: the start, never
    after receipt), whole addresses are sampled, then each kept address's records are
    rebuilt from its rows in receipt order (the same events, so the same records) and
    its windows computed before the next address's.
    """
    started = time.perf_counter()
    network = uuid.uuid5(NAMESPACE, f"network/{name}")
    scope = EntityScope.of(dataset.cidrs)
    rows: dict[str, array[int]] = defaultdict(lambda: array("q"))
    sides: dict[str, array[int]] = defaultdict(lambda: array("b"))
    tally = {"invalid": 0, "out_of_scope": 0, "flows": len(table)}
    for row in np.lexsort((table.start, table.end)).tolist():
        try:
            event = _event(name, table, row, unidirectional=dataset.unidirectional)
        except CanonicalEventError:
            tally["invalid"] += 1  # e.g. an ARP flow's MAC address (annex G-a)
            continue
        found = flow_records(event, scope)
        if not found:
            tally["out_of_scope"] += 1  # no internal endpoint, or not a connection
            continue
        for index, (entity, _record) in enumerate(found):
            if any(entity == other for other, _ in found[:index]):
                continue  # one record per event and address
            rows[entity].append(row)
            sides[entity].append(index)
    tick = timedelta(seconds=generator.feature_generator_entity_tick_seconds)
    report: dict[str, Any] = {"network": name, **tally, "entities": len(rows)}
    if not rows:
        return Windows(network, dataset, [], {}, None, report | {"refusal": "NO_ENTITY"})
    starts = {entity: table.start[np.asarray(items)] for entity, items in rows.items()}
    first = tick_ceil(_utc(min(float(values.min()) for values in starts.values())), tick)
    last = tick_ceil(_utc(max(float(values.max()) for values in starts.values())), tick)
    counts = {
        entity: len(
            entity_ticks(
                (_Started(_utc(float(at))) for at in values),  # type: ignore[misc]
                tick,
                first=first,
                last=last,
            )
        )
        for entity, values in starts.items()
    }
    del starts
    kept = sample_entities(counts, protocol.windows_max, name)
    decisions: list[Decided] = []
    flows: dict[str, EntityFlows] = {}
    for entity in sorted(kept):
        indices = np.asarray(rows.pop(entity), dtype=np.int64)
        side = np.asarray(sides.pop(entity), dtype=np.int8)
        order = np.argsort(table.start[indices], kind="stable")
        flows[entity] = EntityFlows(
            times=table.start[indices[order]].astype(np.float64),
            labels=table.label[indices[order]].astype(np.int8),
            primary=side[order] == 0,
            families=table.family[indices[order]],
        )
        records = _records(name, table, dataset, scope, entity, indices, side)
        vectors = entity_window_vectors(
            entity,
            records,
            network_id=network,
            tick_seconds=tick.total_seconds(),
            lateness_seconds=generator.feature_generator_allowed_lateness_seconds,
            first_tick=first,
            last_tick=last,
        )
        del records
        decisions.extend(
            Decided(vector, flows[entity].label(vector.window_end)) for vector in vectors
        )
    rows.clear()
    sides.clear()
    decisions.sort(key=lambda item: (item.vector.window_end, item.vector.host_id))
    report |= {
        "kept_entities": len(kept),
        "sampled": len(kept) < len(counts),
        "windows": len(decisions),
        "incomplete_windows": sum(not item.complete for item in decisions),
        "labels": dict(Counter(item.label for item in decisions)),
        "window_seconds": round(time.perf_counter() - started, 1),
    }
    try:
        periods = plan_periods(
            [(item.vector.window_end, item.vector.known_at) for item in decisions], protocol
        )
    except ValueError as error:
        refusal = getattr(error, "report", {})
        return Windows(
            network,
            dataset,
            decisions,
            flows,
            None,
            report | {"refusal": "PERIOD_TOO_SMALL", "periods": refusal},
        )
    for item in decisions:
        item.phase = phase_of(item.vector.window_end, item.vector.known_at, periods.bounds)
    report["periods"] = periods.as_json()
    return Windows(network, dataset, decisions, flows, periods, report)


# --- in-memory equivalents of the PostgreSQL histories ------------------------------


@dataclass(slots=True)
class MemorySeasonal:
    """``SeasonalHistoryRepository``: an address's earlier complete windows (causal)."""

    by_entity: dict[str, list[SeasonalSample]] = field(default_factory=lambda: defaultdict(list))

    def add(self, vector: EntityWindowVector) -> None:
        """Keep a decided complete window (decisions arrive in tick order)."""
        if vector.complete:
            self.by_entity[vector.host_id].append(
                SeasonalSample(vector.window_end, dict(vector.features))
            )

    async def samples(
        self,
        vector: EntityWindowVector,
        slots: tuple[tuple[datetime, datetime], ...],
        *,
        per_slot: int,
    ) -> list[SeasonalSample]:
        """The newest ``per_slot`` of each slot ``(start, end]``, strictly before ``vector``."""
        found: list[SeasonalSample] = []
        items = self.by_entity.get(vector.host_id, [])
        for start, end in slots:
            chosen = [s for s in items if start < s.as_of <= end and s.as_of < vector.window_end]
            found.extend(chosen[-per_slot:][::-1])
        return found

    async def healthy(self) -> bool:
        """Always reachable (in memory)."""
        return True


@dataclass(slots=True)
class MemoryWindowHistory:
    """Score and corroboration histories of the decided windows, per address."""

    scores: dict[str, list[tuple[datetime, datetime, uuid.UUID, float]]] = field(
        default_factory=lambda: defaultdict(list)
    )
    windows_of: dict[str, list[tuple[datetime, Window]]] = field(
        default_factory=lambda: defaultdict(list)
    )

    def record(self, vector: EntityWindowVector, result: Any) -> None:  # noqa: ANN401 - FusionResult
        """Keep a decided window's final score and corroboration window."""
        self.scores[vector.host_id].append(
            (vector.window_end, vector.known_at, result.id, result.final_anomaly_score)
        )
        if result.corroboration is not None:
            alerted = result.corroboration.level in ("medium", "high", "critical")
            self.windows_of[vector.host_id].append(
                (
                    vector.window_end,
                    result.corroboration.current.window(vector.window_end, alerted=alerted),
                )
            )

    def _range(
        self, host: str, start: datetime, end: datetime, known: datetime, limit: int
    ) -> list[tuple[datetime, datetime, uuid.UUID, float]]:
        rows = [
            row for row in self.scores.get(host, ()) if start <= row[0] < end and row[1] < known
        ]
        return rows[::-1][:limit]

    async def load(
        self, vector: AnyFeatureVector, *, fusion_version: str, policy: LevelPolicy
    ) -> list[ScoreSample]:
        """``ScoreHistoryRepository.history``: the same ranges, limits and causality."""
        observed = vector.window_end
        days = policy.host_hour_days + 1
        per_day = max(1, policy.max_samples // (2 * days))
        rows = self._range(
            vector.host_id,
            observed - timedelta(hours=policy.host_hours),
            observed,
            vector.known_at,
            policy.max_samples // 2,
        )
        for day in range(days):
            start = observed.replace(minute=0, second=0, microsecond=0) - timedelta(days=day)
            rows += self._range(
                vector.host_id,
                start,
                min(start + timedelta(hours=1), observed),
                vector.known_at,
                per_day,
            )
        unique = {
            row[2]: ScoreSample(anomaly_id=row[2], observed_at=row[0], score=row[3]) for row in rows
        }
        return sorted(unique.values(), key=lambda item: (item.observed_at, str(item.anomaly_id)))

    async def windows(
        self, vector: AnyFeatureVector, *, fusion_version: str, limit: int
    ) -> list[Window]:
        """``CorroborationHistoryRepository.windows``: the day before, oldest first."""
        start = vector.window_end - RISK_HORIZON
        found = [
            window
            for at, window in self.windows_of.get(vector.host_id, ())
            if start <= at < vector.window_end
        ]
        return found[-limit:]


@dataclass(slots=True)
class _Provider:
    current: NetworkDetectorSet

    async def snapshot(self, network_id: uuid.UUID) -> NetworkDetectorSet:
        """The one bundle under evaluation."""
        return self.current


class _Store:
    async def healthy(self) -> bool:
        return True


# --- training, calibration and decisions --------------------------------------------


def _clean(
    decisions: Sequence[Decided],
    arm: str,
    danger: DangerPolicy,
    lifecycle: DetectionLifecycleSettings,
    train: tuple[datetime, datetime],
) -> tuple[list[EntityWindowVector], dict[str, Any]]:
    """TRAIN's clean windows (annex G-d's selection and ``RULE_SHARE`` response)."""
    vectors = [
        item.vector
        for item in decisions
        if item.phase == "train"
        and item.complete
        and not (arm == "benign_only" and item.label == 1)
    ]

    def select(policy: DangerPolicy) -> WindowSelection:
        return select_clean_windows(
            vectors,
            train=train,
            declared=(),
            exclusions=(),
            threats=(),
            danger=policy,
            vouched_hosts=(),
            limits=clean_limits(lifecycle),
            incomplete={},
            features=SEASONAL_FEATURES,
        )

    selection = select(danger)
    heavy: list[str] = []
    while True:
        over = sorted(
            {
                rule
                for stop in selection.stops
                if stop["code"] == "RULE_SHARE"
                for rule in stop["rules"]
            }
            - set(heavy)
        )
        if not over:
            break
        heavy = sorted({*heavy, *over})
        kept_rules = tuple(rule for rule in danger.rules if rule.signal not in heavy)
        selection = select(danger.model_copy(update={"rules": kept_rules}))
    kept = [vector for vector in selection.kept if vector.window_end < train[1]]
    return kept, {
        "excluded_share": selection.report["excluded_share"],
        "by_rule": selection.report["by_rule"],
        "rules_not_excluding": heavy,
        "overridden_stops": sorted({stop["code"] for stop in selection.stops}),
    }


def cohort(train: Sequence[EntityWindowVector], limit: int) -> tuple[str, ...]:
    """The Autoencoder's normal cohort: the addresses with the most clean TRAIN windows."""
    counts = Counter(vector.host_id for vector in train)
    ranked = sorted(counts, key=lambda entity: (-counts[entity], entity))
    return tuple(ranked[:limit])


def _fit(
    train: Sequence[EntityWindowVector], cal: Sequence[EntityWindowVector], protocol: Protocol
) -> dict[str, Any]:
    rows = list(train)[:: max(1, -(-len(train) // protocol.fit_max))]
    first, last = rows[0].window_end, rows[-1].known_at
    plan = SplitPlan(
        since=first,
        train_until=first + (last - first) * 0.8,
        validation_until=last + timedelta(seconds=301),
        test_until=max(cal[-1].known_at, last + timedelta(seconds=1000)) + timedelta(seconds=1),
        embargo_seconds=300,
        require_calendar_coverage=False,
    )
    records: list[EntityWindowVector] = [*rows, *cal]
    forest = if_training.train(
        records, plan=plan, model_version=MODEL_VERSION, parameters=ForestParameters()
    )
    autoencoder = ae_training.train(
        records,
        plan=plan,
        model_version=MODEL_VERSION,
        normal_policy=NormalDataPolicy(
            mode="reviewed_normal",
            reason="level-3e entity windows",
            host_ids=cohort(rows, protocol.cohort_max),
        ),
        parameters=AEParameters(),
    )
    return {"forest": forest, "autoencoder": autoencoder, "fit_rows": len(rows)}


def settings() -> tuple[FusionSettings, DetectionLifecycleSettings, SeasonalSettings]:
    """The defaults of the frozen design (no ``.env``): ``v7`` deciding windows."""
    return (
        FusionSettings.model_validate(
            {
                "app_env": Environment.TEST,
                "fusion_algorithm": "weighted-mean-v7",
                "fusion_input": "windows",
            }
        ),
        DetectionLifecycleSettings.model_validate({"app_env": Environment.TEST}),
        SeasonalSettings.model_validate({"app_env": Environment.TEST}),
    )


async def _decide(
    runtime: FusionRuntime,
    items: Sequence[Decided],
    history: MemoryWindowHistory,
    seasonal: MemorySeasonal,
    network: uuid.UUID,
    *,
    signals: bool,
) -> list["Outcome"]:
    """Decide ``items`` in order; keep only what the measures read of each result."""
    out = []
    scope = VectorScope(network_id=network)
    for item in items:
        result = await runtime.detect_async(item.vector, scope=scope)
        history.record(item.vector, result)
        seasonal.add(item.vector)
        out.append(
            Outcome(
                level=result.detection_level,
                driver=frozen.driver(result),
                reasons=() if result.corroboration is None else tuple(result.corroboration.reasons),
                signals=result.detector_results if signals else None,
            )
        )
    return out


@dataclass(frozen=True, slots=True)
class Outcome:
    """What the measures read of one decision (a full result is not kept)."""

    level: DetectionLevel | None
    driver: str
    reasons: tuple[str, ...]
    signals: Mapping[DetectorName, Contribution] | None


def demotions(
    entries: Sequence[CalibrationEntry], policy: FusionPolicy, share: float
) -> tuple[str, ...]:
    """Annex G-d's one step after a refusal, with the window rules (frozen function)."""
    return frozen.demotions(entries, policy, share)


def calendar_split(
    train: Sequence[EntityWindowVector], test: Sequence[Decided], results: Sequence[Outcome]
) -> dict[str, Any]:
    """Benign alert shares of TEST windows whose UTC hour TRAIN covered, and the rest (H-f).

    A diagnostic, not a criterion: the models read the calendar, and a capture shorter
    than a week cannot give TRAIN every hour (the deployment requires it).
    """
    hours = {vector.window_end.hour for vector in train}
    found: dict[str, Any] = {"train_hours": sorted(hours)}
    for name, covered in (("covered", True), ("uncovered", False)):
        levels = [
            result.level
            for item, result in zip(test, results, strict=True)
            if item.label == 0 and (item.vector.window_end.hour in hours) == covered
        ]
        found[name] = {
            "benign_windows": len(levels),
            "benign_medium_share": (
                sum(at_least(level, "medium") for level in levels) / len(levels) if levels else None
            ),
        }
    return found


def run_arm(name: str, kept: Windows, arm: str, protocol: Protocol) -> dict[str, Any]:
    """Train, calibrate and test one arm on one network's windows."""
    if kept.periods is None:
        raise ValueError("the network has no periods")
    fusion, lifecycle, seasonal_settings = settings()
    policy = FusionPolicy.from_settings(fusion)
    config = LifecycleConfig.from_settings(lifecycle, fusion)
    bounds = kept.periods.bounds
    cal = [item for item in kept.decisions if item.phase == "cal"]
    test = [item for item in kept.decisions if item.phase == "test"]
    timings: dict[str, float] = {}
    clock = time.perf_counter()
    train, cleaning = _clean(
        kept.decisions, arm, window_safety_rules(fusion), lifecycle, bounds["train"]
    )
    if not train:
        raise ValueError("no clean TRAIN window is left")
    models = _fit(train, [item.vector for item in cal], protocol)
    timings["train"] = time.perf_counter() - clock
    detectors = {
        "isolation_forest": RuntimeDetector(models["forest"].model, log_events=False),
        "autoencoder": AutoencoderRuntime(models["autoencoder"].model, log_events=False),
    }
    role_map = RoleMap.of(list(kept.dataset.cidrs), [])
    bundle = uuid.uuid5(NAMESPACE, f"bundle/{name}/{arm}")

    def detector_set(**changes: Any) -> NetworkDetectorSet:  # noqa: ANN401 - set fields
        return NetworkDetectorSet(
            network_id=kept.network,
            bundle_id=bundle,
            detectors=detectors,  # type: ignore[arg-type]
            feature_set="5.0",
            windows=WindowModels(network=detectors, roles={}, role_map=role_map),  # type: ignore[arg-type]
            **changes,
        )

    provider = _Provider(detector_set(mode="shadow", calibrated=False))
    history = MemoryWindowHistory()
    seasonal = MemorySeasonal()
    runtime = FusionRuntime(
        policy,
        {"isolation_forest": None, "autoencoder": None, "statistical": None},
        store=_Store(),  # type: ignore[arg-type]
        metrics=FusionMetrics(),
        log_events=False,
        networks=provider,  # type: ignore[arg-type]
        windows=WindowSources(
            seasonal=SeasonalRuntime(seasonal, seasonal_settings),
            history=history,
            corroboration=history,
        ),
    )
    clock = time.perf_counter()
    cal_results = asyncio.run(_decide(runtime, cal, history, seasonal, kept.network, signals=True))
    timings["cal_decisions"] = time.perf_counter() - clock
    incomplete = sum(not item.complete for item in cal)
    if cal and incomplete / len(cal) > lifecycle.detection_calibration_max_incomplete_share:
        raise CalibrationRefusedError(
            f"{incomplete / len(cal):.2%} of the calibration windows are incomplete"
        )
    entries = [
        CalibrationEntry(vector=item.vector, source_ip=None, signals=result.signals or {})
        for item, result in zip(cal, cal_results, strict=True)
        if item.complete
    ]
    budgets = targets(config, lifecycle)
    measured_with = calibrated_models_of(
        {"isolation_forest": MODEL_VERSION, "autoencoder": MODEL_VERSION}
    )

    def calibrated(chosen: list[CalibrationEntry], demoted: tuple[str, ...]) -> FusionCalibration:
        return calibrate(
            chosen,
            policy,
            network_id=kept.network,
            bundle_id=bundle,
            calibrated_models=measured_with,
            baseline=None,
            incidents=config.incidents,
            budgets=budgets,
            period_start=bounds["cal"][0],
            period_end=bounds["cal"][1],
            created_at=bounds["cal"][1],
            demoted_rules=demoted,
        )

    clock = time.perf_counter()
    demoted: tuple[str, ...] = ()
    first_refusal = None
    rounds: list[dict[str, Any]] = []
    labels = {item.vector.id: item.label for item in cal}
    try:
        calibration: FusionCalibration | None = calibrated(entries, demoted)
    except CalibrationInfeasibleError as error:
        first_refusal = str(error)[:500]
        # Annex H-e, amendment 1: the CAL review, then annex G-d's one demotion step.
        calibration = None
        for _ in range(protocol.review_rounds):
            decided = decisions(
                entries,
                policy,
                network_id=kept.network,
                bundle_id=bundle,
                baseline=None,
                point=OperatingPoint(scale=1.0),
            )
            excluded, confirmed = review(
                [
                    (entry.vector.window_end, entry.entity, level, labels[entry.vector.id])
                    for entry, level in decided
                ],
                config.incidents,
                kept.network,
            )
            if not excluded:
                break
            entries = [e for e in entries if (e.entity, e.vector.window_end) not in excluded]
            rounds.append({"confirmed_incidents": confirmed, "cal_entries_left": len(entries)})
            if not entries:
                raise ValueError("the CAL review left no calibration window") from error
            try:
                calibration = calibrated(entries, demoted)
                break
            except CalibrationInfeasibleError:
                continue
        if calibration is None:
            demoted = demotions(entries, policy, budgets.vector_share["medium"])
            if not demoted:
                raise
            calibration = calibrated(entries, demoted)
    timings["calibration"] = time.perf_counter() - clock
    if calibration is None:  # pragma: no cover - set or raised above
        raise CalibrationInfeasibleError("no calibration after the review")
    provider.current = detector_set(
        mode="enforcing",
        calibrated=True,
        calibration=calibration,
        calibration_id=uuid.uuid5(NAMESPACE, f"calibration/{name}/{arm}"),
        critical_verified=True,
    )
    clock = time.perf_counter()
    test_results = asyncio.run(
        _decide(runtime, test, history, seasonal, kept.network, signals=False)
    )
    timings["test_decisions"] = time.perf_counter() - clock
    calendar = calendar_split(train, test, test_results)
    drivers: Counter[str] = Counter()
    reasons: Counter[str] = Counter()
    for item, result in zip(test, test_results, strict=True):
        if item.label != 1 and at_least(result.level, "medium"):
            drivers[result.driver] += 1
        reasons.update(result.reasons)
    report = measure(
        [
            (item.vector.window_end, item.vector.host_id, result.level, item.label)
            for item, result in zip(test, test_results, strict=True)
        ],
        kept.flows,
        bounds["test"],
        config.incidents,
        kept.network,
        drivers,
    )
    return report | {
        "arm": arm,
        "demoted_rules": list(demoted),
        "first_refusal": first_refusal,
        "cal_incomplete": incomplete,
        "test_incomplete": sum(not item.complete for item in test),
        "corroboration_reasons": dict(sorted(reasons.items())),
        "seconds": {key: round(value, 1) for key, value in timings.items()},
        "fit_rows": models["fit_rows"],
        "train_clean_windows": len(train),
        "cleaning": cleaning,
        "cal_windows": len(cal),
        "test_windows": len(test),
        "operating_point": calibration.operating_point.model_dump(mode="json"),
        "calendar": calendar,
        "cal_review": rounds,
    }


def v6_comparison(
    name: str, table: FlowTable, periods: Periods, arms: Sequence[str] = ARMS
) -> dict[str, Any]:
    """The frozen level-3 ``v6`` sensor-scope arms on the same flows and periods (H-f).

    The frozen code is called unchanged; only its decision vectors' periods are set to
    these (the same rule, :func:`phase_of`). Refusals are results.
    """
    protocol = frozen.Protocol()
    kept = frozen.features(name, table, protocol)
    for decision in kept.decisions:
        decision.phase = phase_of(
            decision.vector.window_end, decision.vector.known_at, periods.bounds
        )
    kept.bounds = dict(periods.bounds)
    found: dict[str, Any] = {"flows": kept.flows, "stride": kept.stride, "arms": {}}
    for arm in arms:
        try:
            result = frozen.run_arm(name, kept, arm, protocol)
        except (ValueError, RuntimeError, IndexError) as error:
            result = {"arm": arm, "error": f"{type(error).__name__}: {error}"[:500]}
        result.pop("episode_list", None)
        found["arms"][arm] = result
    return found
