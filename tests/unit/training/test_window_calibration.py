"""Calibration of entity window decisions (Step 2.23).

A feature set 5.0 bundle is calibrated on the windows the live path decided in shadow;
the replay gives every window the decision the runtime gives it, incidents belong to the
address, and an enforcing calibrated bundle decides at its operating point.
"""

import asyncio
import dataclasses
import random
from datetime import UTC, datetime, timedelta
from uuid import uuid4

from ml.training.fusion_calibration import CalibrationEntry, calibrate, replay
from packages.fusion.calibration import Budgets, calibrated_models_of
from packages.fusion.incidents import IncidentPolicy
from packages.fusion.network import OperatingPoint
from packages.fusion.storage import VectorScope
from tests.unit.fusion.window_samples import (
    ENTITY,
    NETWORK,
    SCAN,
    START,
    FixedNetworks,
    window,
    window_runtime,
    window_set,
)

INCIDENTS = IncidentPolicy(
    merge_gap=timedelta(minutes=15),
    max_duration=timedelta(hours=24),
    activity_merge_gap=timedelta(minutes=10),
)
SCOPE = VectorScope(network_id=NETWORK)
BUDGETS = Budgets(
    vector_share={"medium": 0.05, "high": 0.01, "critical": 0.01},
    incidents_per_day={"medium": 50.0, "high": 10.0, "critical": 5.0},
)


def _windows(count: int = 240, scans: int = 0) -> list:  # type: ignore[type-arg]
    """Quiet windows of three addresses, one a minute each, with some volume noise.

    The first ``scans`` windows of 10.20.0.6 are vertical scans.
    """
    rng = random.Random(5)
    return [
        window(
            minute,
            SCAN if minute % 3 == 1 and minute < 3 * scans else None,
            entity=f"ip:10.20.0.{5 + minute % 3}",
            out_flows_1m=rng.randint(0, 20),
            out_bytes_5m=rng.randint(0, 40_000),
        )
        for minute in range(count)
    ]


def _shadow(vectors: list) -> tuple[list[CalibrationEntry], list]:  # type: ignore[type-arg]
    networks = FixedNetworks(window_set(mode="shadow", network_score=0.2, lab_score=0.2))
    runtime, history, _ = window_runtime(networks=networks)

    async def run() -> list:  # type: ignore[type-arg]
        found = []
        for vector in vectors:
            result = await runtime.detect_async(vector, scope=SCOPE)
            history.record(vector, result)
            found.append(result)
        return found

    results = asyncio.run(run())
    entries = [
        CalibrationEntry(vector=vector, source_ip=None, signals=result.detector_results)
        for vector, result in zip(vectors, results, strict=True)
    ]
    return entries, results


def test_a_window_entry_belongs_to_its_address() -> None:
    entry = CalibrationEntry(vector=window(0), source_ip="203.0.113.9", signals={})
    assert entry.entity == ENTITY  # never the anchor event's external peer


def test_the_replay_gives_the_shadow_windows_their_live_decisions() -> None:
    vectors = _windows(90, scans=6)
    entries, results = _shadow(vectors)
    runtime_policy = results[0].policy
    shares, _ = replay(
        entries,
        runtime_policy,
        network_id=NETWORK,
        bundle_id=uuid4(),
        baseline=None,
        incidents=INCIDENTS,
        point=OperatingPoint(scale=0.0),
        days=90 / 1440,
    )
    live_medium = sum(
        result.decision is not None and result.decision.full_level in ("medium", "high", "critical")
        for result in results
    ) / len(results)
    assert live_medium > 0  # the scans alert in the live path and in the replay
    assert shares["medium"] == live_medium


def test_a_calibrated_enforcing_window_bundle_decides_at_its_operating_point() -> None:
    vectors = _windows()
    entries, results = _shadow(vectors)
    current = window_set(mode="shadow", network_score=0.2, lab_score=0.2)
    assert current.windows is not None
    members = {
        family: runtime.version_id  # type: ignore[attr-defined]
        for family, runtime in current.windows.network.items()
    }
    roles = {
        role: {family: runtime.version_id for family, runtime in models.items()}  # type: ignore[attr-defined]
        for role, models in current.windows.roles.items()
    }
    calibration = calibrate(
        entries,
        results[0].policy,
        network_id=NETWORK,
        bundle_id=current.bundle_id,
        calibrated_models=calibrated_models_of(members, roles),
        baseline=None,
        incidents=INCIDENTS,
        budgets=BUDGETS,
        period_start=START,
        period_end=START + timedelta(minutes=len(vectors)),
        created_at=datetime.now(UTC),
    )
    assert set(calibration.calibrated_models) == {
        "isolation_forest",
        "autoencoder",
        "isolation_forest@lab",
        "autoencoder@lab",
    }
    enforcing = dataclasses.replace(
        current,
        mode="enforcing",
        calibrated=True,
        calibration=calibration,
        calibration_id=uuid4(),
        critical_verified=True,
    )
    runtime, _, _ = window_runtime(networks=FixedNetworks(enforcing))
    result = asyncio.run(runtime.detect_async(window(500), scope=SCOPE))
    assert result.decision is not None
    assert result.decision.mode == "enforcing"
    assert result.decision.operating_point == calibration.operating_point
    assert result.decision.calibration_id == enforcing.calibration_id


def test_an_uncalibrated_enforcing_window_bundle_still_decides_as_shadow() -> None:
    current = dataclasses.replace(window_set(), mode="enforcing", critical_verified=True)
    runtime, _, _ = window_runtime(networks=FixedNetworks(current))
    result = asyncio.run(runtime.detect_async(window(0), scope=SCOPE))
    assert result.decision is not None
    assert result.decision.mode == "shadow"
    assert "BUNDLE_UNCALIBRATED" in result.decision.mode_reasons


def test_calibrated_models_without_roles_are_unchanged() -> None:
    forest, autoencoder = uuid4(), uuid4()
    assert calibrated_models_of({"isolation_forest": forest, "autoencoder": autoencoder}) == {
        "isolation_forest": str(forest),
        "autoencoder": str(autoencoder),
    }
