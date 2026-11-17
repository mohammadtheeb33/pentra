"""Window decisions with a feature set 5.0 bundle: role models (Step 2.21-a).

Outside ``learning``, an entity window is scored by the Isolation Forest and Autoencoder
of its address's role (the network's pair for an address without a trained role). A
bundle trained for other ranges or roles never enforces. Per-event vectors never use a
5.0 bundle.
"""

import asyncio

from apps.detector.fusion import FusionRuntime
from apps.detector.fusion_metrics import FusionMetrics
from apps.detector.network_detectors import NetworkDetectorSet
from packages.config import Environment, FusionSettings
from packages.fusion.contracts import FusionResult
from packages.fusion.policy import FusionPolicy
from packages.fusion.storage import VectorScope
from tests.unit.detection.samples import sample
from tests.unit.fusion.helpers import MemoryFusionStore, MemoryScoreHistory, StubDetector, results
from tests.unit.fusion.window_samples import (
    NETWORK,
    FixedNetworks,
    ScoringModel,
    window,
    window_runtime,
    window_set,
)

SCOPE = VectorScope(network_id=NETWORK)


def _decide(current: NetworkDetectorSet | None, vector: object) -> FusionResult:
    runtime, history, _ = window_runtime(networks=FixedNetworks(current))
    result = asyncio.run(runtime.detect_async(vector, scope=SCOPE))  # type: ignore[arg-type]
    history.record(vector, result)  # type: ignore[arg-type]
    FusionResult.model_validate(result.evidence())  # the stored form re-validates
    return result


def _calls(current: NetworkDetectorSet) -> dict[str, list[str]]:
    assert current.windows is not None
    found: dict[str, list[str]] = {}
    for owner, pair in (("network", current.windows.network), *current.windows.roles.items()):
        for family, model in pair.items():
            assert isinstance(model, ScoringModel)
            found[f"{owner}/{family}"] = model.calls
    return found


def test_a_window_is_scored_by_the_models_of_its_role_in_shadow() -> None:
    current = window_set(mode="shadow", lab_score=0.9)
    result = _decide(current, window())  # ENTITY is in the lab

    assert result.decision is not None
    assert (result.decision.requested_mode, result.decision.mode) == ("shadow", "shadow")
    assert result.decision.bundle_id == current.bundle_id
    forest = result.detector_results["isolation_forest"]
    assert forest.score == 0.9
    assert forest.model is not None
    assert forest.model.name == "is-lab"
    assert result.detector_results["autoencoder"].score == 0.9
    assert result.decision.full_score > result.decision.model_free_score  # shadow: recorded
    assert result.detection_level == "none"  # published from the model-free path
    calls = _calls(current)
    assert calls["lab/isolation_forest"] == ["ip:10.20.0.5"]
    assert calls["network/isolation_forest"] == []


def test_an_address_without_a_trained_role_uses_the_networks_models() -> None:
    current = window_set(mode="shadow", network_score=0.2)
    result = _decide(current, window(entity="ip:10.20.9.9"))

    assert result.detector_results["isolation_forest"].score == 0.2
    assert _calls(current)["network/autoencoder"] == ["ip:10.20.9.9"]
    assert _calls(current)["lab/autoencoder"] == []


def test_a_learning_network_does_not_run_its_window_models() -> None:
    current = window_set(mode="learning")
    result = _decide(current, window())

    assert result.decision is not None
    assert result.decision.mode == "learning"
    assert result.detector_results["isolation_forest"].missing_reason == "network_learning"
    assert all(calls == [] for calls in _calls(current).values())


def test_changed_ranges_or_roles_keep_an_enforcing_network_in_shadow() -> None:
    changed = _decide(window_set(mode="enforcing", scope_changed=True), window())
    assert changed.decision is not None
    assert (changed.decision.mode, changed.decision.mode_reasons) == (
        "shadow",
        ("SCOPE_DEFINITION_CHANGED",),
    )
    assert changed.decision.scope_changed
    assert changed.evidence()["decision"]["scope_changed"] is True

    same = _decide(window_set(mode="enforcing"), window())
    assert same.decision is not None
    assert same.decision.mode_reasons == ("BUNDLE_UNCALIBRATED",)  # no window calibration yet
    assert "scope_changed" not in same.evidence()["decision"]  # earlier payloads unchanged


def test_a_window_runtime_without_a_window_bundle_stays_model_free() -> None:
    per_event = window_set(feature_set="4.0")
    per_event = NetworkDetectorSet(  # a per-event bundle: no window models
        network_id=per_event.network_id,
        bundle_id=per_event.bundle_id,
        mode="shadow",
        calibrated=False,
        detectors=per_event.detectors,
    )
    result = _decide(per_event, window())
    assert result.decision is not None
    assert (result.decision.mode, result.decision.bundle_id) == ("learning", None)


def test_per_event_vectors_never_use_a_window_bundle() -> None:
    settings = FusionSettings.model_validate(
        {"app_env": Environment.TEST, "fusion_algorithm": "weighted-mean-v6"}
    )
    current = window_set(mode="shadow")
    runtime = FusionRuntime(
        FusionPolicy.from_settings(settings),
        {
            "isolation_forest": None,
            "autoencoder": None,
            "statistical": StubDetector(results()["statistical"]),
        },
        store=MemoryFusionStore(),
        metrics=FusionMetrics(),
        history=MemoryScoreHistory(),
        log_events=False,
        networks=FixedNetworks(current),  # type: ignore[arg-type]
    )
    result = asyncio.run(runtime.detect_async(sample(1), scope=SCOPE))

    assert result.decision is not None
    assert (result.decision.requested_mode, result.decision.bundle_id) == ("learning", None)
    assert all(calls == [] for calls in _calls(current).values())
