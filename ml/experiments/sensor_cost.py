"""Offline cost of the entity-window path at pilot scale (Step 2.22).

``python -m ml.experiments.sensor_cost --report report.json``

docs/PHASE2_UNIVERSITY_PLAN.md Step 2.22 measures the whole chain on the pilot bundle
(Kafka, PostgreSQL, the workers). This experiment measures what can be measured without
them, in this process, so the live run knows where to look:

1. **Generator state** (:class:`~packages.features.window_state.EntityWindowState`): CPU per
   record, amortized over the ticks, and memory per held record, for one address at several
   rates. A flow between two internal addresses is seen by both.
2. **Scan burst**: one address sending 5,000 flows per second for a minute into a state
   bounded like the generator's (``FEATURE_GENERATOR_ENTITY_MAX_RECORDS``): time per record,
   records held, the overflow.
3. **Window decision** (:class:`~apps.detector.fusion.FusionRuntime`, ``weighted-mean-v7``):
   CPU per decision without the database (in-memory history), model-free and with an
   Isolation Forest and Autoencoder of feature set 5.0 in shadow.

It never reads telemetry or the network; the flows are synthetic and seeded.
"""

import argparse
import asyncio
import json
import random
import statistics
import time
import tracemalloc
from collections.abc import Sequence
from datetime import UTC, datetime, timedelta
from ipaddress import ip_address
from pathlib import Path
from typing import Any, Final
from uuid import UUID, uuid4

from apps.detector.autoencoder import AutoencoderRuntime
from apps.detector.fusion import FusionRuntime, WindowSources
from apps.detector.fusion_metrics import FusionMetrics
from apps.detector.interfaces import ModelRuntime
from apps.detector.network_detectors import NetworkDetectorSet, WindowModels
from apps.detector.runtime import RuntimeDetector
from apps.detector.seasonal import SeasonalRuntime
from ml.training import autoencoder as ae_training
from ml.training import isolation_forest
from ml.training.split import SplitPlan
from packages.autoencoder.metadata import AEParameters, NormalDataPolicy
from packages.config import Environment, FusionSettings, SeasonalSettings
from packages.events.canonical import NetworkProtocol
from packages.features.observation import ObservationPoint
from packages.features.roles import RoleMap
from packages.features.window_record import AnyFeatureVector, EntityWindowVector
from packages.features.window_state import EntityWindowState
from packages.features.windows import FEATURE_CATALOG_V5, FlowRecord
from packages.fusion.corroboration import Window
from packages.fusion.levels import LevelPolicy, ScoreSample
from packages.fusion.policy import FusionPolicy
from packages.fusion.storage import VectorScope
from packages.statistical.seasonal import SeasonalSample

NETWORK: Final = UUID("6a1f2c3d-4e5b-4a69-8c7d-0e1f2a3b4c5d")
ENTITY: Final = "ip:10.20.0.5"
START: Final = datetime(2026, 11, 2, tzinfo=UTC)  # a Monday
LATENESS: Final = timedelta(seconds=5)
SINCE: Final = START - timedelta(hours=7)
"""Every state is complete since then: the windows of the first ticks are exact (empty)."""
ENTITY_LIMIT: Final = 100_000
"""``FEATURE_GENERATOR_ENTITY_MAX_RECORDS`` (its default)."""


def _flows(count: int, span: timedelta, *, external_share: float, seed: int) -> list[FlowRecord]:
    rng = random.Random(seed)
    external = [ip_address(f"198.51.{i // 250}.{i % 250 + 1}") for i in range(400)]
    internal = [ip_address(f"10.20.1.{i}") for i in range(1, 250)]
    rows = []
    for index in range(count):
        at = START + span * (index / count)
        outside = rng.random() < external_share
        rows.append(
            FlowRecord(
                event_id=uuid4(),
                event_time=at,
                received_at=at + timedelta(seconds=1),
                outbound=rng.random() < 0.8,
                reply=False,
                unidirectional=True,
                peer=rng.choice(external if outside else internal),
                peer_external=outside,
                protocol=NetworkProtocol.TCP,
                client_port=rng.randint(40_000, 60_000),
                service_port=rng.choice((22, 53, 443, 445, 8080)),
                sent=rng.randint(0, 9_000),
                received=None,
                answer=None,
            )
        )
    return rows


def _replay(
    state: EntityWindowState, rows: Sequence[FlowRecord], end: datetime
) -> tuple[float, int]:
    """Feed ``rows`` tick by tick until ``end``; seconds spent and ticks computed."""
    fed, ticks, spent = 0, 0, 0.0
    tick = START + timedelta(minutes=1)
    while tick <= end:
        at = ObservationPoint(host_id=state.entity, as_of=tick, known_at=tick + LATENESS)
        began = time.perf_counter()
        while fed < len(rows) and rows[fed].received_at <= at.known_at:
            state.add(rows[fed])
            fed += 1
        state.vector(at, None)
        state.compact(tick)
        spent += time.perf_counter() - began
        ticks += 1
        tick += timedelta(minutes=1)
    return spent, ticks


def generator_cost(per_minute: int, *, hours: int = 7) -> dict[str, Any]:
    """CPU per record and memory per held record of one address at ``per_minute`` flows."""
    rows = _flows(per_minute * 60 * hours, timedelta(hours=hours), external_share=0.3, seed=1)
    state = EntityWindowState(ENTITY, complete_since=SINCE)
    spent, ticks = _replay(state, rows, START + timedelta(hours=hours))
    tracemalloc.start()
    before = tracemalloc.take_snapshot()
    probe = EntityWindowState(ENTITY, complete_since=SINCE)
    for row in _flows(per_minute * 60, timedelta(hours=1), external_share=0.3, seed=4):
        probe.add(row)  # the records are allocated here, as the generator allocates them
    held = len(probe)
    after = tracemalloc.take_snapshot()
    tracemalloc.stop()
    grown = sum(stat.size_diff for stat in after.compare_to(before, "filename"))
    return {
        "flows_per_minute": per_minute,
        "records": len(rows),
        "ms_per_tick": round(spent / ticks * 1000, 3),
        "us_per_record": round(spent / len(rows) * 1e6, 1),
        "bytes_per_held_record": round(grown / held) if held else None,
        "held_after_run": len(state),
    }


def burst_cost(*, per_second: int = 5_000, seconds: int = 60) -> dict[str, Any]:
    """One address scanning at ``per_second`` into a bounded state."""
    rows = _flows(per_second * seconds, timedelta(seconds=seconds), external_share=0.0, seed=2)
    state = EntityWindowState(ENTITY, complete_since=SINCE, limit=ENTITY_LIMIT)
    spent, ticks = _replay(state, rows, START + timedelta(minutes=3))
    return {
        "flows": len(rows),
        "seconds_total": round(spent, 2),
        "us_per_record": round(spent / len(rows) * 1e6, 1),
        "held": len(state),
        "limit": ENTITY_LIMIT,
        "overflowed": state.dropped is not None,
        "ticks": ticks,
    }


def _features(**values: int | float) -> dict[str, int | float]:
    features: dict[str, int | float] = {
        spec.name: spec.type.value_type(0) for spec in FEATURE_CATALOG_V5
    }
    features["window_state_complete"] = 1
    features["profile_complete"] = 1
    features.update(values)
    return features


def _window(minute: int, entity: str, rng: random.Random) -> EntityWindowVector:
    as_of = START + timedelta(minutes=minute)
    flows = 20 + rng.randrange(10)
    return EntityWindowVector.build(
        network_id=NETWORK,
        at=ObservationPoint(host_id=entity, as_of=as_of, known_at=as_of + LATENESS),
        anchor_event_id=uuid4(),
        features=_features(
            hour_of_day=as_of.hour,
            day_of_week=as_of.weekday(),
            out_flows_5m=flows,
            out_peers_5m=3 + rng.randrange(3),
            out_bytes_5m=flows * (900 + rng.randrange(200)),
            in_flows_5m=flows // 2,
        ),
        profile_day=None,
    )


class _Seasonal:
    def __init__(self, samples: Sequence[SeasonalSample]) -> None:
        self._samples = list(samples)

    async def samples(
        self,
        vector: EntityWindowVector,
        slots: tuple[tuple[datetime, datetime], ...],
        *,
        per_slot: int,
    ) -> list[SeasonalSample]:
        return [s for s in self._samples if any(a < s.as_of <= b for a, b in slots)]

    async def healthy(self) -> bool:
        return True


class _History:
    async def load(
        self, vector: AnyFeatureVector, *, fusion_version: str, policy: LevelPolicy
    ) -> list[ScoreSample]:
        return []

    async def windows(
        self, vector: AnyFeatureVector, *, fusion_version: str, limit: int
    ) -> list[Window]:
        return []


class _Store:
    async def healthy(self) -> bool:
        return True


class _Networks:
    def __init__(self, current: NetworkDetectorSet | None) -> None:
        self.current = current

    async def snapshot(self, network_id: UUID) -> NetworkDetectorSet | None:
        return self.current


def _models(windows: list[EntityWindowVector]) -> NetworkDetectorSet:
    plan = SplitPlan(
        since=START,
        train_until=START + timedelta(days=7),
        validation_until=START + timedelta(days=8),
        test_until=START + timedelta(days=9),
        embargo_seconds=6 * 3600,
    )
    forest = isolation_forest.train(windows, plan=plan, model_version="cost1")
    encoder = ae_training.train(
        windows,
        plan=plan,
        model_version="cost1",
        normal_policy=NormalDataPolicy(
            mode="reviewed_normal",
            reason="synthetic",
            host_ids=tuple(sorted({w.host_id for w in windows})),
        ),
        parameters=AEParameters(epochs=5),
    )
    network: dict[str, ModelRuntime] = {
        "isolation_forest": RuntimeDetector(forest.model, log_events=False),
        "autoencoder": AutoencoderRuntime(encoder.model, log_events=False),
    }
    return NetworkDetectorSet(
        network_id=NETWORK,
        bundle_id=uuid4(),
        mode="shadow",
        calibrated=False,
        detectors=dict(network),
        feature_set="5.0",
        windows=WindowModels(network=network, roles={}, role_map=RoleMap.of(["10.20.0.0/16"], [])),
    )


async def _decide(runtime: FusionRuntime, vectors: Sequence[EntityWindowVector]) -> list[float]:
    scope = VectorScope(network_id=NETWORK)
    times = []
    for vector in vectors:
        began = time.perf_counter()
        await runtime.detect_async(vector, scope=scope)
        times.append((time.perf_counter() - began) * 1000)
    return times


def _summary(times: list[float]) -> dict[str, float]:
    ordered = sorted(times)
    return {
        "mean_ms": round(statistics.fmean(ordered), 3),
        "p50_ms": round(ordered[len(ordered) // 2], 3),
        "p95_ms": round(ordered[int(len(ordered) * 0.95)], 3),
        "p99_ms": round(ordered[int(len(ordered) * 0.99)], 3),
        "decisions": len(ordered),
    }


async def fusion_cost(decisions: int = 2_000) -> dict[str, Any]:
    """CPU per window decision, without the database."""
    rng = random.Random(3)
    entities = [f"ip:10.20.0.{index}" for index in range(5, 8)]
    history = [_window(hour * 60, entity, rng) for hour in range(9 * 24) for entity in entities]
    current = _models(history)
    reference = [
        SeasonalSample(as_of=w.window_end, features=w.features)
        for w in history
        if w.host_id == ENTITY
    ]
    policy = FusionPolicy.from_settings(
        FusionSettings.model_validate(
            {
                "app_env": Environment.TEST,
                "fusion_algorithm": "weighted-mean-v7",
                "fusion_input": "windows",
            }
        )
    )
    seasonal = SeasonalRuntime(
        _Seasonal(reference), SeasonalSettings.model_validate({"app_env": Environment.TEST})
    )
    later = 28 * 24 * 60  # four weeks on: the seasonal reference is complete
    vectors = [_window(later + index, ENTITY, rng) for index in range(decisions)]
    found: dict[str, Any] = {}
    for label, networks in (("model_free", _Networks(None)), ("shadow_models", _Networks(current))):
        runtime = FusionRuntime(
            policy,
            {"isolation_forest": None, "autoencoder": None, "statistical": None},
            store=_Store(),  # type: ignore[arg-type]
            metrics=FusionMetrics(),
            log_events=False,
            networks=networks,  # type: ignore[arg-type]
            windows=WindowSources(seasonal=seasonal, history=_History(), corroboration=_History()),
        )
        await _decide(runtime, vectors[:50])  # warm-up
        found[label] = _summary(await _decide(runtime, vectors))
    return found


def run() -> dict[str, Any]:
    """Every measurement of the module documentation."""
    return {
        "generator": [generator_cost(rate) for rate in (10, 60, 240)],
        "burst": burst_cost(),
        "fusion": asyncio.run(fusion_cost()),
    }


def main() -> int:
    """Command line entry point."""
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--report", type=Path, required=True, help="new JSON path")
    args = parser.parse_args()
    report = {"measured_at": datetime.now(UTC).isoformat(), **run()}
    args.report.parent.mkdir(parents=True, exist_ok=True)
    args.report.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(report, indent=2))  # noqa: T201 - command line output
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
