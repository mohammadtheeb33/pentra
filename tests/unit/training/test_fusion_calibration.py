"""The joint calibration job on clean synthetic traffic (Step 2.11-f)."""

import random
from datetime import UTC, datetime, timedelta
from uuid import uuid4, uuid5

import pytest

from ml.training.fusion_calibration import CalibrationEntry, calibrate, replay
from packages.features import EventFeatureVector, FeatureVectorV3
from packages.fusion.calibration import Budgets, CalibrationInfeasibleError
from packages.fusion.incidents import IncidentPolicy
from packages.fusion.network import OperatingPoint
from tests.unit.fusion.test_network_decision import LEARNED, v6
from tests.unit.fusion.test_novelty import AT, NAMESPACE, clean_values, inputs

NETWORK, BUNDLE = uuid4(), uuid4()
INCIDENTS = IncidentPolicy(
    merge_gap=timedelta(minutes=15),
    max_duration=timedelta(hours=24),
    activity_merge_gap=timedelta(minutes=10),
)
START = AT
END = AT + timedelta(days=2)


def _entries(count: int = 1_500, seed: int = 11) -> list[CalibrationEntry]:
    """Fresh clean traffic of 30 hosts over two days (never seen by the baseline)."""
    rng = random.Random(seed)
    entries = []
    for index in range(count):
        moment = START + timedelta(seconds=index * (2 * 86_400 / count))
        values = clean_values(rng)
        vector = EventFeatureVector.from_vector(
            uuid5(NAMESPACE, f"cal/{index}"),
            FeatureVectorV3(
                host_id=f"host-{index % 30}",
                as_of=moment,
                known_at=moment,
                hour_of_day=moment.hour,
                day_of_week=moment.weekday(),
                **values,  # type: ignore[arg-type]
            ),
        )
        entries.append(
            CalibrationEntry(
                vector=vector, source_ip=f"10.0.0.{index % 30}", signals=inputs(vector)
            )
        )
    return entries


def _budgets(medium: float) -> Budgets:
    return Budgets(
        vector_share={"medium": medium, "high": 0.002, "critical": 0.001},
        incidents_per_day={"medium": 50.0, "high": 10.0, "critical": 5.0},
    )


def test_the_strictest_point_fires_less_than_the_loosest() -> None:
    entries = _entries()
    common = {
        "network_id": NETWORK,
        "bundle_id": BUNDLE,
        "baseline": LEARNED,
        "incidents": INCIDENTS,
        "days": 2.0,
    }
    loose, _ = replay(entries, v6(), point=OperatingPoint(scale=0.0), **common)  # type: ignore[arg-type]
    strict, _ = replay(entries, v6(), point=OperatingPoint(scale=1.0), **common)  # type: ignore[arg-type]
    assert strict["medium"] <= loose["medium"]


def test_calibration_meets_the_budget_and_records_its_models() -> None:
    models = {"isolation_forest": str(uuid4()), "autoencoder": str(uuid4())}
    artifact = calibrate(
        _entries(),
        v6(),
        network_id=NETWORK,
        bundle_id=BUNDLE,
        calibrated_models=models,
        baseline=LEARNED,
        incidents=INCIDENTS,
        budgets=_budgets(0.005),
        period_start=START,
        period_end=END,
        created_at=datetime.now(UTC),
    )
    chosen = next(row for row in artifact.grid if row.scale == artifact.operating_point.scale)
    assert chosen.feasible
    assert chosen.vector_share["medium"] <= 0.005
    assert artifact.calibrated_models == models
    assert len(artifact.grid) == 21
    assert artifact.sha256() == artifact.sha256()


def test_an_impossible_budget_fails_without_an_artifact() -> None:
    impossible = Budgets(
        vector_share={"medium": 1e-9, "high": 1e-9, "critical": 1e-9},
        incidents_per_day={"medium": 0.0, "high": 0.0, "critical": 0.0},
    )
    flood = _entries(300)
    for index, entry in enumerate(flood[:60]):  # danger fires whatever the operating point
        values = dict(entry.vector.features) | {"unique_destination_ports_5m": 2_000}
        vector = EventFeatureVector.from_vector(
            uuid5(NAMESPACE, f"flood/{index}"),
            FeatureVectorV3(
                host_id=entry.vector.host_id,
                as_of=entry.vector.window_end,
                known_at=entry.vector.window_end,
                **values,  # type: ignore[arg-type]
            ),
        )
        flood[index] = CalibrationEntry(vector, entry.source_ip, inputs(vector))
    with pytest.raises(CalibrationInfeasibleError, match="strictest point"):
        calibrate(
            flood,
            v6(),
            network_id=NETWORK,
            bundle_id=BUNDLE,
            calibrated_models={},
            baseline=LEARNED,
            incidents=INCIDENTS,
            budgets=impossible,
            period_start=START,
            period_end=END,
            created_at=datetime.now(UTC),
        )


def test_v7_replays_with_each_entitys_earlier_windows_and_alerts_no_more_than_v6() -> None:
    """Corroboration only holds back unsupported windows; on clean traffic it alerts less."""
    from tests.unit.fusion.test_v7 import v7

    entries = _entries(600)
    common = {
        "network_id": NETWORK,
        "bundle_id": BUNDLE,
        "baseline": LEARNED,
        "incidents": INCIDENTS,
        "days": 2.0,
        "point": OperatingPoint(scale=0.0),
    }
    v6_shares, v6_incidents = replay(entries, v6(), **common)  # type: ignore[arg-type]
    v7_shares, v7_incidents = replay(entries, v7(), **common)  # type: ignore[arg-type]
    assert v7_shares["high"] <= v6_shares["high"] + 1e-9
    assert v7_incidents["high"] <= v6_incidents["high"] + 1e-9
