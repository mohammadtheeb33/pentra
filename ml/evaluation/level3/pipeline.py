"""The frozen ``weighted-mean-v6`` system on one network of flows (annex G-b..G-e).

1. **Events and features.** Each flow becomes a canonical flow event of one network sensor
   (host ``sensor``): ``timestamp`` its start, ``received_at`` its end. Events are fed in
   receipt order to the generator's own engine (:class:`HostFeatureState`, feature set 4.0);
   features come from **every** flow, decisions from a deterministic stride of at most
   ``decisions_max`` vectors. A vector whose history was compacted away is counted and
   skipped (the live generator would reload it from PostgreSQL).
2. **Periods.** By receipt time: TRAIN the first 50% of the span, CAL the next 15%, TEST the
   last 35%, each after an embargo of 2% of the span (at most one day).
3. **Training** (per arm): ``label_free`` learns from TRAIN minus the vectors a danger rule
   fires on, as a deployment would; ``benign_only`` also leaves out the vectors of
   malicious flows. The novelty baseline, Isolation Forest and Autoencoder come from the
   system's own trainers on at most ``fit_max`` of them (TRAIN's first 80% fits, the rest
   validates; calendar coverage is not required: the captures are shorter than a week).
4. **Decisions** by the system's own :class:`FusionRuntime` network path: in shadow over
   CAL, then the joint calibration (:func:`ml.training.fusion_calibration.calibrate`,
   annex B targets), then enforcing over TEST. Dynamic thresholds and statistics read
   in-memory equivalents of their PostgreSQL histories, starting at CAL.
5. **Metrics** (:func:`measure`): attack episodes (a source's malicious flows split by
   gaps over the incident merge gap) found by an incident of that source; false incidents
   per day; the alerting share of confirmed benign flows.
"""

import asyncio
import bisect
import math
import time
import uuid
from collections import defaultdict
from collections.abc import Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any, Final

import numpy as np

from apps.detector.autoencoder import AutoencoderRuntime
from apps.detector.fusion import FusionRuntime
from apps.detector.fusion_metrics import FusionMetrics
from apps.detector.network_detectors import NetworkDetectorSet
from apps.detector.runtime import RuntimeDetector
from apps.detector.statistical import StatisticalRuntime
from ml.evaluation.level3.flows import FlowTable
from ml.training import autoencoder as ae_training
from ml.training import isolation_forest as if_training
from ml.training.fusion_calibration import CalibrationEntry, calibrate
from ml.training.network_calibration import CalibrationRefusedError, targets
from ml.training.network_detectors import limits as clean_limits
from ml.training.split import SplitPlan
from packages.autoencoder.metadata import AEParameters, NormalDataPolicy
from packages.config import (
    DetectionLifecycleSettings,
    Environment,
    FusionSettings,
    StatisticalSettings,
)
from packages.detection.model import ForestParameters
from packages.detection_lifecycle.clean import CleanLimits, CleanSelection, select_clean
from packages.detection_lifecycle.service import LifecycleConfig
from packages.events.canonical import CanonicalEvent, CanonicalEventError, parse_canonical_event
from packages.features import (
    MAX_AGGREGATION_WINDOW,
    EventFeatureVector,
    FeatureVector,
    ObservationPoint,
)
from packages.features.ingest import IngestCounters
from packages.features.rolling import (
    Admission,
    EventRecord,
    HostFeatureState,
    IncompleteHistoryError,
)
from packages.fusion.calibration import CalibrationInfeasibleError, FusionCalibration
from packages.fusion.danger import DangerPolicy, assess
from packages.fusion.incidents import entity_of, incident_spans
from packages.fusion.levels import DETECTION_LEVELS, LevelPolicy, ScoreSample
from packages.fusion.novelty import fit_baseline
from packages.fusion.policy import FusionPolicy
from packages.fusion.storage import VectorScope

HOST: Final = "sensor"
NAMESPACE: Final = uuid.UUID("5d0b6b0e-2f7a-4c51-9a3e-7c2f8e1d4b60")
SHARES: Final = (0.5, 0.15, 0.35)
EMBARGO_SHARE: Final = 0.02
COMPACT_EVERY: Final = 10_000
COMPACT_SLACK: Final = timedelta(hours=2)
ARMS: Final = ("label_free", "benign_only")
PORTED: Final = frozenset({"tcp", "udp", "sctp"})
INGEST_RETENTION_SECONDS: Final = 120
"""Ingest counter buckets kept: the one-minute window plus more than the lateness."""


@dataclass(frozen=True, slots=True)
class Protocol:
    """Annex G's numbers (frozen with the code's SHA-256)."""

    decisions_max: int = 20_000
    fit_max: int = 100_000
    state_max_records: int = 2_000_000
    """The sensor scope's state limit (the setting allows up to 10M; about 1.5 GB)."""


@dataclass(slots=True)
class Decision:
    """A vector kept for decisions, and what is known about its flow."""

    vector: EventFeatureVector
    source: str
    label: int
    family: str
    phase: str
    complete: bool = True
    ingest: dict[str, int] | None = None


@dataclass(slots=True)
class Features:
    """What the feature pass kept."""

    decisions: list[Decision]
    first: datetime
    last: datetime
    flows: int
    stride: int
    skipped: int
    invalid: int
    dropped: int
    incomplete: int
    seconds: float
    bounds: dict[str, tuple[datetime, datetime]]


def _iso(epoch: float) -> str:
    return datetime.fromtimestamp(epoch, UTC).isoformat()


def _bounds(first: datetime, last: datetime) -> dict[str, tuple[datetime, datetime]]:
    span = last - first
    embargo = min(timedelta(days=1), span * EMBARGO_SHARE)
    train_end = first + span * SHARES[0]
    cal_end = train_end + span * SHARES[1]
    return {
        "train": (first, train_end),
        "cal": (train_end + embargo, cal_end),
        "test": (cal_end + embargo, last + timedelta(seconds=1)),
    }


def _event(name: str, table: FlowTable, row: int) -> CanonicalEvent:
    """The canonical flow event of one row (CanonicalEventError: the live path dead-letters)."""
    ported = table.protocol[row] in PORTED
    return parse_canonical_event(
        {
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
            "bytes_received": int(table.received[row]),
        }
    )


def features(name: str, table: FlowTable, protocol: Protocol) -> Features:
    """Pass 1: every flow through the feature engine; decision vectors at a stride.

    As the live generator: ingest counters count every event before the state may drop
    its details; the state holds at most ``state_max_records`` events (overflow: new
    details are dropped and the vectors whose windows may miss one are incomplete, with
    the ingest counters); a vector is computed only once every event received by its
    ``known_at`` is in (the watermark).
    """
    started = time.perf_counter()
    order = np.lexsort((table.start, table.end))
    flows = len(order)
    stride = max(1, math.ceil(flows / protocol.decisions_max))
    first = datetime.fromtimestamp(float(table.end[order[0]]), UTC)
    last = datetime.fromtimestamp(float(table.end[order[-1]]), UTC)
    bounds = _bounds(first, last)
    state = HostFeatureState(
        HOST,
        complete_since=first - MAX_AGGREGATION_WINDOW - COMPACT_SLACK,
        feature_set_version="4.0",
        limit=protocol.state_max_records,
    )
    counters = IngestCounters(retention_seconds=INGEST_RETENTION_SECONDS)
    kept: list[Decision] = []
    pending: list[tuple[int, CanonicalEvent]] = []
    tally = {"skipped": 0, "invalid": 0, "dropped": 0, "incomplete": 0}

    def flush() -> None:
        for row, event in pending:
            at = ObservationPoint.for_event(event)
            try:
                vector = state.vector(at)
            except IncompleteHistoryError:
                tally["skipped"] += 1
                continue
            complete = state.complete(at)
            tally["incomplete"] += not complete
            record = EventFeatureVector.from_vector(event.event_id, vector)
            phase = next(
                (
                    label
                    for label, (since, until) in bounds.items()
                    if since <= record.window_end and record.known_at < until
                ),
                "embargo",
            )
            kept.append(
                Decision(
                    vector=record,
                    source=str(table.src[row]),
                    label=int(table.label[row]),
                    family=str(table.family[row]),
                    phase=phase,
                    complete=complete,
                    ingest=None if complete else counters.read(event.received_at).as_dict(),
                )
            )
        pending.clear()

    for position, row in enumerate(order.tolist()):
        try:
            event = _event(name, table, row)
        except CanonicalEventError:
            tally["invalid"] += 1  # e.g. an ARP flow's MAC address
            continue
        if pending and event.received_at > pending[-1][1].received_at:
            flush()
        if not pending and position % COMPACT_EVERY == 0:
            state.compact(event.received_at - MAX_AGGREGATION_WINDOW - COMPACT_SLACK)
        counters.add(event)
        if state.add(EventRecord.of(event)) is Admission.DROPPED:
            tally["dropped"] += 1
        if position % stride == 0:
            pending.append((row, event))
    flush()
    return Features(
        decisions=kept,
        first=first,
        last=last,
        flows=flows,
        stride=stride,
        skipped=tally["skipped"],
        invalid=tally["invalid"],
        dropped=tally["dropped"],
        incomplete=tally["incomplete"],
        seconds=time.perf_counter() - started,
        bounds=bounds,
    )


# --- in-memory equivalents of the PostgreSQL histories ------------------------------


@dataclass(slots=True)
class MemoryScoreHistory:
    """``ScoreHistoryRepository.history`` over the scores decided so far (one host)."""

    observed: list[datetime] = field(default_factory=list)
    rows: list[tuple[datetime, datetime, uuid.UUID, float]] = field(default_factory=list)

    def add(self, observed: datetime, known: datetime, identity: uuid.UUID, score: float) -> None:
        """Record one decided score."""
        index = bisect.bisect_right(self.observed, observed)
        self.observed.insert(index, observed)
        self.rows.insert(index, (observed, known, identity, score))

    def _range(self, start: datetime, end: datetime, known: datetime, limit: int) -> list[Any]:
        low = bisect.bisect_left(self.observed, start)
        high = bisect.bisect_left(self.observed, end)
        picked = [row for row in reversed(self.rows[low:high]) if row[1] < known]
        return picked[:limit]

    async def load(
        self, vector: EventFeatureVector, *, fusion_version: str, policy: LevelPolicy
    ) -> list[ScoreSample]:
        """The same ranges, limits and causality as the repository."""
        observed = vector.window_end
        days = policy.host_hour_days + 1
        per_day = max(1, policy.max_samples // (2 * days))
        rows = self._range(
            observed - timedelta(hours=policy.host_hours),
            observed,
            vector.known_at,
            policy.max_samples // 2,
        )
        for day in range(days):
            start = observed.replace(minute=0, second=0, microsecond=0) - timedelta(days=day)
            rows += self._range(
                start, min(start + timedelta(hours=1), observed), vector.known_at, per_day
            )
        unique = {
            row[2]: ScoreSample(anomaly_id=row[2], observed_at=row[0], score=row[3]) for row in rows
        }
        return sorted(unique.values(), key=lambda item: (item.observed_at, str(item.anomaly_id)))


@dataclass(slots=True)
class MemoryBaselineSource:
    """``DatabaseBaselineSource``: the latest vector per one-day bucket, causally."""

    buckets: dict[int, FeatureVector] = field(default_factory=dict)

    def add(self, vector: EventFeatureVector) -> None:
        """Keep the vector if it is its day's latest."""
        candidate = vector.to_vector()
        bucket = int(candidate.as_of.timestamp() // MAX_AGGREGATION_WINDOW.total_seconds())
        previous = self.buckets.get(bucket)
        if previous is None or (candidate.as_of, candidate.known_at) > (
            previous.as_of,
            previous.known_at,
        ):
            self.buckets[bucket] = candidate

    async def load(
        self, current: EventFeatureVector, *, history_seconds: int, max_samples: int
    ) -> list[FeatureVector]:
        """The latest vector per day bucket, a day or more before ``current``."""
        since = current.window_end - timedelta(seconds=history_seconds)
        cutoff = current.window_end - MAX_AGGREGATION_WINDOW
        found = [
            vector
            for vector in self.buckets.values()
            if since <= vector.as_of <= cutoff and vector.known_at < current.known_at
        ]
        found.sort(key=lambda vector: vector.as_of, reverse=True)
        return found[: 2 * max_samples]

    async def healthy(self) -> bool:
        """Always reachable (in memory)."""
        return True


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
    decisions: Sequence[Decision],
    arm: str,
    danger: DangerPolicy,
    limits: CleanLimits,
    train: tuple[datetime, datetime],
) -> tuple[list[EventFeatureVector], dict[str, Any]]:
    """TRAIN's clean vectors by the deployment's own selection (annex G-d).

    ``benign_only`` first leaves out the vectors of malicious flows (a label oracle).
    The operator's pre-registered responses to the stop conditions: a rule excluding more
    than its share (``RULE_SHARE``) no longer excludes and the selection runs again, until
    no rule is over its share;
    the remaining stops are overridden and recorded (the captures are shorter than a week,
    so ``SLOT_UNCOVERED`` always holds).
    """
    vectors = [
        decision.vector
        for decision in decisions
        if decision.phase == "train"
        and decision.complete
        and not (arm == "benign_only" and decision.label == 1)
    ]

    def select(policy: DangerPolicy) -> CleanSelection:
        return select_clean(
            vectors,
            train=train,
            declared=(),
            exclusions=(),
            threats=(),
            danger=policy,
            vouched_hosts=(),
            limits=limits,
            incomplete={},
            features=(),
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
    train_end = train[1]
    kept = [vector for vector in selection.kept if vector.window_end < train_end]
    return kept, {
        "excluded_share": selection.report["excluded_share"],
        "by_rule": selection.report["by_rule"],
        "rules_not_excluding": heavy,
        "overridden_stops": sorted({stop["code"] for stop in selection.stops}),
    }


def _fit(
    train: Sequence[EventFeatureVector], cal: Sequence[EventFeatureVector], protocol: Protocol
) -> dict[str, Any]:
    rows = list(train)[:: max(1, math.ceil(len(train) / protocol.fit_max))]
    first, last = rows[0].window_end, rows[-1].known_at
    fit_end = first + (last - first) * 0.8
    plan = SplitPlan(
        since=first,
        train_until=fit_end,
        validation_until=last + timedelta(seconds=301),
        test_until=max(cal[-1].known_at, last + timedelta(seconds=1000)) + timedelta(seconds=1),
        embargo_seconds=300,
        require_calendar_coverage=False,
    )
    records = rows + list(cal)
    forest = if_training.train(
        records, plan=plan, model_version="level3", parameters=ForestParameters()
    )
    autoencoder = ae_training.train(
        records,
        plan=plan,
        model_version="level3",
        normal_policy=NormalDataPolicy(
            mode="reviewed_normal", reason="level-3 sensor", host_ids=(HOST,)
        ),
        parameters=AEParameters(),
    )
    half = len(rows) // 2
    baseline = fit_baseline(
        "4.0",
        [vector.features for vector in rows[:half]],
        [vector.features for vector in rows[half:]],
        budgets=(0.01, 0.001, 0.0001),
        period_start=first,
        period_end=last,
        created_at=last,
    )
    return {
        "forest": forest,
        "autoencoder": autoencoder,
        "baseline": baseline,
        "fit_rows": len(rows),
    }


async def _decide(
    runtime: FusionRuntime,
    decisions: Sequence[Decision],
    history: MemoryScoreHistory,
    statistics: MemoryBaselineSource,
    network: uuid.UUID,
) -> list[Any]:
    out = []
    for decision in decisions:
        result = await runtime._detect_network(
            decision.vector,
            VectorScope(
                network_id=network,
                source_ip=decision.source,
                state_complete=decision.complete,
                ingest=decision.ingest,
            ),
        )
        history.add(
            decision.vector.window_end,
            decision.vector.known_at,
            result.id,
            result.final_anomaly_score,
        )
        statistics.add(decision.vector)
        out.append(result)
    return out


def run_arm(name: str, kept: Features, arm: str, protocol: Protocol) -> dict[str, Any]:
    """Train, calibrate and test one arm on one network."""
    fusion = FusionSettings.model_validate(
        {"app_env": Environment.TEST, "fusion_algorithm": "weighted-mean-v6"}
    )
    lifecycle = DetectionLifecycleSettings.model_validate({"app_env": Environment.TEST})
    policy = FusionPolicy.from_settings(fusion)
    config = LifecycleConfig.from_settings(lifecycle, fusion)
    network = uuid.uuid5(NAMESPACE, f"network/{name}")
    cal = [decision for decision in kept.decisions if decision.phase == "cal"]
    test = [decision for decision in kept.decisions if decision.phase == "test"]
    timings: dict[str, float] = {}
    clock = time.perf_counter()
    if policy.danger is None:
        raise ValueError("weighted-mean-v6 needs its danger rules")
    train, cleaning = _clean(
        kept.decisions,
        arm,
        policy.danger,
        clean_limits(lifecycle),
        (kept.bounds["train"][0], kept.bounds["train"][1]),
    )
    if not train:
        raise ValueError("no clean TRAIN vector is left")
    models = _fit(train, [decision.vector for decision in cal], protocol)
    timings["train"] = time.perf_counter() - clock
    detectors = {
        "isolation_forest": RuntimeDetector(models["forest"].model, log_events=False),
        "autoencoder": AutoencoderRuntime(models["autoencoder"].model, log_events=False),
    }
    statistics = MemoryBaselineSource()
    history = MemoryScoreHistory()
    stat_runtime = StatisticalRuntime(
        statistics,
        StatisticalSettings.model_validate({"app_env": Environment.TEST}),
        log_events=False,
    )
    bundle = uuid.uuid5(NAMESPACE, f"bundle/{name}/{arm}")
    shadow = NetworkDetectorSet(
        network_id=network,
        bundle_id=bundle,
        mode="shadow",
        calibrated=False,
        detectors=detectors,  # type: ignore[arg-type]
        novelty_baseline=models["baseline"],
    )
    provider = _Provider(shadow)
    runtime = FusionRuntime(
        policy,
        {"isolation_forest": None, "autoencoder": None, "statistical": stat_runtime},
        store=_Store(),  # type: ignore[arg-type]
        metrics=FusionMetrics(),
        history=history,
        log_events=False,
        networks=provider,  # type: ignore[arg-type]
    )
    clock = time.perf_counter()
    cal_results = asyncio.run(_decide(runtime, cal, history, statistics, network))
    timings["cal_decisions"] = time.perf_counter() - clock
    incomplete = sum(not decision.complete for decision in cal)
    if cal and incomplete / len(cal) > lifecycle.detection_calibration_max_incomplete_share:
        raise CalibrationRefusedError(
            f"{incomplete / len(cal):.2%} of the calibration vectors are incomplete"
        )
    entries = [
        CalibrationEntry(
            vector=decision.vector, source_ip=decision.source, signals=result.detector_results
        )
        for decision, result in zip(cal, cal_results, strict=True)
        if decision.complete
    ]
    budgets = targets(config, lifecycle)

    def calibrated(demoted: tuple[str, ...]) -> FusionCalibration:
        return calibrate(
            entries,
            policy,
            network_id=network,
            bundle_id=bundle,
            calibrated_models={
                "isolation_forest": "level3",
                "autoencoder": "level3",
                "novelty_baseline": "level3",
            },
            baseline=models["baseline"],
            incidents=config.incidents,
            budgets=budgets,
            period_start=kept.bounds["cal"][0],
            period_end=kept.bounds["cal"][1],
            created_at=kept.bounds["cal"][1],
            demoted_rules=demoted,
        )

    clock = time.perf_counter()
    demoted: tuple[str, ...] = ()
    first_refusal = None
    try:
        calibration = calibrated(demoted)
    except CalibrationInfeasibleError as error:
        # Annex G-d: the operator's one pre-registered step after a refusal.
        first_refusal = str(error)[:500]
        demoted = demotions(entries, policy, budgets.vector_share["medium"])
        if not demoted:
            raise
        calibration = calibrated(demoted)
    timings["calibration"] = time.perf_counter() - clock
    provider.current = NetworkDetectorSet(
        network_id=network,
        bundle_id=uuid.uuid5(NAMESPACE, f"calibrated/{name}/{arm}"),
        mode="enforcing",
        calibrated=True,
        detectors=detectors,  # type: ignore[arg-type]
        novelty_baseline=models["baseline"],
        calibration=calibration,
        critical_verified=True,
    )
    clock = time.perf_counter()
    test_results = asyncio.run(_decide(runtime, test, history, statistics, network))
    timings["test_decisions"] = time.perf_counter() - clock
    report = measure(test, test_results, kept.bounds["test"], config.incidents, network)
    return report | {
        "arm": arm,
        "demoted_rules": list(demoted),
        "first_refusal": first_refusal,
        "cal_incomplete": incomplete,
        "test_incomplete": sum(not decision.complete for decision in test),
        "seconds": {key: round(value, 1) for key, value in timings.items()},
        "fit_rows": models["fit_rows"],
        "train_clean_vectors": len(train),
        "cleaning": cleaning,
        "cal_vectors": len(cal),
        "test_vectors": len(test),
        "operating_point": calibration.operating_point.model_dump(mode="json"),
        "if_test": models["forest"].test.model_dump(mode="json"),
    }


def demotions(
    entries: Sequence[CalibrationEntry], policy: FusionPolicy, share: float
) -> tuple[str, ...]:
    """Danger signals firing on more than ``share`` of the clean calibration vectors."""
    if policy.danger is None:
        return ()
    fired: dict[str, int] = defaultdict(int)
    for entry in entries:
        for signal in {
            item.signal for item in assess(policy.danger, entry.vector.features).signals
        }:
            fired[signal] += 1
    return tuple(
        sorted(signal for signal, count in fired.items() if count / max(1, len(entries)) > share)
    )


def driver(result: Any) -> str:  # noqa: ANN401 - FusionResult
    """What raised an alert: the strongest of anomaly S, a danger signal, novelty, known."""
    decision = result.decision
    candidates: list[tuple[float, str]] = []
    if decision is not None:
        candidates.append((decision.shifted_anomaly, "anomaly"))
        if decision.surge_score is not None:
            candidates.append((decision.surge_score, "surge"))
    if result.danger is not None and result.danger.signals:
        top = result.danger.signals[0]
        candidates.append((top.score, f"danger:{top.signal}"))
    if result.novelty is not None:
        name = result.novelty.top[0].feature if result.novelty.top else "?"
        candidates.append((result.novelty.score, f"novelty:{name}"))
    if result.known is not None:
        candidates.append((result.known.score, "known"))
    return max(candidates, default=(0.0, "none"))[1]


def _at_least(level: str | None, floor: str) -> bool:
    return level is not None and DETECTION_LEVELS.index(level) >= DETECTION_LEVELS.index(floor)


def measure(
    decisions: Sequence[Decision],
    results: Sequence[Any],
    window: tuple[datetime, datetime],
    policy: Any,  # noqa: ANN401 - IncidentPolicy
    network: uuid.UUID,
) -> dict[str, Any]:
    """Episodes found, false incidents per day and alert shares (annex G-e)."""
    alerts = [
        (decision.vector.window_end, entity_of(decision.source, HOST), result.detection_level)
        for decision, result in zip(decisions, results, strict=True)
    ]
    spans = incident_spans(alerts, policy, network_id=network)
    gap = policy.merge_gap
    episodes: list[dict[str, Any]] = []
    by_source: dict[str, list[Decision]] = defaultdict(list)
    for decision in decisions:
        if decision.label == 1:
            by_source[decision.source].append(decision)
    for source, items in by_source.items():
        items.sort(key=lambda item: item.vector.window_end)
        start = previous = items[0].vector.window_end
        families = {items[0].family}
        for item in items[1:]:
            at = item.vector.window_end
            if at - previous > gap:
                episodes.append(
                    {"source": source, "start": start, "end": previous, "families": families}
                )
                start, families = at, set()
            previous = at
            families.add(item.family)
        episodes.append({"source": source, "start": start, "end": previous, "families": families})
    found = 0
    for episode in episodes:
        entity = entity_of(episode["source"], HOST)
        episode["detected"] = any(
            span.entity == entity
            and span.first_seen <= episode["end"] + gap
            and span.last_seen >= episode["start"] - gap
            for span in spans
        )
        found += episode["detected"]
    attacked = {entity_of(episode["source"], HOST): episode for episode in episodes}
    false_spans = [
        span
        for span in spans
        if not any(
            entity_of(episode["source"], HOST) == span.entity
            and span.first_seen <= episode["end"] + gap
            and span.last_seen >= episode["start"] - gap
            for episode in episodes
        )
    ]
    days = max((window[1] - window[0]) / timedelta(days=1), 1 / 24)
    benign = [
        result for decision, result in zip(decisions, results, strict=True) if decision.label == 0
    ]
    drivers: dict[str, int] = defaultdict(int)
    for decision, result in zip(decisions, results, strict=True):
        if decision.label != 1 and _at_least(result.detection_level, "medium"):
            drivers[driver(result)] += 1
    by_family: dict[str, list[int]] = defaultdict(lambda: [0, 0])
    for episode in episodes:
        for family in episode["families"]:
            by_family[family][1] += 1
            by_family[family][0] += int(episode["detected"])
    return {
        "test_days": days,
        "episodes": len(episodes),
        "episodes_detected": found,
        "families": {
            family: {"detected": value[0], "total": value[1]} for family, value in by_family.items()
        },
        "incidents": len(spans),
        "false_incidents": len(false_spans),
        "false_incidents_per_day": len(false_spans) / days,
        "false_high_incidents_per_day": sum(_at_least(span.level, "high") for span in false_spans)
        / days,
        "benign_vectors": len(benign),
        "benign_medium_share": (
            sum(_at_least(result.detection_level, "medium") for result in benign) / len(benign)
            if benign
            else None
        ),
        "benign_high_share": (
            sum(_at_least(result.detection_level, "high") for result in benign) / len(benign)
            if benign
            else None
        ),
        "attacked_entities": len(attacked),
        "non_malicious_alert_drivers": dict(sorted(drivers.items(), key=lambda item: -item[1])),
        "episode_list": [
            {
                "source": episode["source"],
                "start": episode["start"].isoformat(),
                "end": episode["end"].isoformat(),
                "families": sorted(episode["families"]),
                "detected": episode["detected"],
            }
            for episode in episodes
        ],
    }
