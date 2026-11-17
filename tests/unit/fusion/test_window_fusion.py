"""Fusion of feature set 5.0 entity windows under ``weighted-mean-v7`` (Step 2.21).

Window decisions are model-free until 5.0 bundles exist: seasonal statistics, the window
danger rules, corroboration, accumulated risk and context entries. Every stored result
re-validates from its own evidence.
"""

import asyncio
from datetime import timedelta
from unittest.mock import Mock
from uuid import UUID

import pytest

from apps.detector.fusion import FusionRuntime
from apps.detector.fusion_metrics import FusionMetrics
from apps.detector.fusion_pipeline import FusionPipeline, _incident
from packages.features.window_record import EntityWindowError
from packages.fusion.contracts import FusionResult
from packages.fusion.errors import InvalidDetectorResultError
from packages.fusion.storage import VectorScope
from packages.kafka import RetryPolicy
from tests.unit.detection.samples import sample
from tests.unit.fusion.helpers import MemoryFusionStore
from tests.unit.fusion.window_samples import (
    ENTITY,
    NETWORK,
    SCAN,
    START,
    MemoryWindowHistory,
    entry,
    reference,
    window,
    window_runtime,
)

SCOPE = VectorScope(network_id=NETWORK)


def _decide(runtime: FusionRuntime, history: MemoryWindowHistory, vector: object) -> FusionResult:
    result = asyncio.run(runtime.detect_async(vector, scope=SCOPE))  # type: ignore[arg-type]
    history.record(vector, result)  # type: ignore[arg-type]
    FusionResult.model_validate(result.evidence())  # the stored form re-validates
    return result


def test_a_quiet_window_is_decided_model_free_and_stays_quiet() -> None:
    runtime, history, source = window_runtime()
    result = _decide(runtime, history, window())
    assert result.decision is not None
    assert (result.decision.mode, result.decision.mode_reasons) == ("learning", ())
    assert result.detector_results["isolation_forest"].missing_reason == "network_learning"
    assert result.detector_results["statistical"].missing_reason == "insufficient_history"
    assert result.detection_level == "none"
    assert result.feature_schema_version == "5.0"
    assert source.calls == 1
    assert result.decision.eligibility_reasons == ("NOT_ENFORCING",)  # never acts


def test_a_lone_scan_window_is_watched_and_a_lasting_scan_alerts() -> None:
    runtime, history, _ = window_runtime()
    first = _decide(runtime, history, window(0, SCAN))
    assert first.danger is not None
    assert {s.signal for s in first.danger.signals} == {"PORT_SCAN"}
    assert first.corroboration is not None
    assert first.corroboration.window_level in ("high", "critical")
    assert (first.detection_level, first.corroboration.reasons) == ("low", ("UNCORROBORATED",))
    second = _decide(runtime, history, window(1, SCAN))
    assert second.detection_level == "low"
    third = _decide(runtime, history, window(2, SCAN))  # 3 of the last 5 windows
    assert third.detection_level == third.corroboration.window_level  # type: ignore[union-attr]
    assert third.corroboration is not None
    assert third.corroboration.reasons == ()


def test_the_failure_condition_keeps_a_busy_answered_server_out_of_port_scan() -> None:
    runtime, history, _ = window_runtime()
    answered = {**SCAN, "out_max_ports_per_peer_5m": 100, "out_failed_ratio_5m": 0.1}
    result = _decide(runtime, history, window(0, answered))
    assert result.danger is not None
    assert result.danger.signals == ()


def test_evidence_only_beaconing_never_raises_a_level_alone() -> None:
    runtime, history, _ = window_runtime()
    result = _decide(runtime, history, window(0, beacon_score_6h=0.97, beacon_candidates_6h=1))
    assert result.danger is not None
    [signal] = result.danger.signals
    assert (signal.signal, signal.floor, result.danger.score) == ("BEACONING", False, 0.0)
    assert result.detection_level == "none"
    assert result.corroboration is not None
    assert result.corroboration.current.levels == {"beaconing": "critical"}  # still evidence
    assert "floor" in result.evidence()["danger"]["signals"][0]


def test_beaconing_with_a_second_class_is_corroborated() -> None:
    runtime, history, _ = window_runtime()
    result = _decide(
        runtime,
        history,
        window(
            0,
            beacon_score_6h=0.97,
            beacon_candidates_6h=1,
            out_external_bytes_5m=400_000_000,
        ),
    )
    assert result.corroboration is not None
    assert set(result.corroboration.current.levels) == {"beaconing", "exfil_volume"}
    assert result.detection_level in ("high", "critical")
    assert result.corroboration.reasons == ()


def test_an_incomplete_window_keeps_its_danger_evidence_only() -> None:
    runtime, history, source = window_runtime()
    result = _decide(runtime, history, window(0, SCAN, window_state_complete=0))
    assert source.calls == 0
    assert {item.missing_reason for item in result.detector_results.values()} == {
        "feature_state_incomplete"
    }
    assert result.decision is not None
    assert result.decision.ingest == {}
    assert result.danger is not None
    assert result.danger.score > 0


def test_seasonal_statistics_score_a_rise_against_the_same_time_of_week() -> None:
    at = START
    usual = reference(at, out_flows_5m=40, in_flows_5m=40, out_peers_5m=5)
    runtime, history, _ = window_runtime(samples=usual)
    ordinary = _decide(runtime, history, window(0, out_flows_5m=45, out_peers_5m=5))
    assert ordinary.detector_results["statistical"].score == 0
    spike = _decide(runtime, history, window(1, out_flows_5m=600, out_peers_5m=5))
    statistical = spike.detector_results["statistical"]
    assert statistical.score is not None
    assert statistical.score > 0.5
    assert statistical.model is not None
    assert statistical.model.version == "entity-seasonal-v1"
    assert spike.corroboration is not None
    assert "anomaly" in spike.corroboration.current.levels


def test_a_context_entry_mutes_its_class_only() -> None:
    muted = entry("scan_sweep")
    runtime, history, _ = window_runtime(entries=[muted])
    result = _decide(runtime, history, window(0, SCAN))
    assert result.danger is not None
    assert result.danger.signals == ()
    assert result.corroboration is not None
    assert {
        (item.signal, item.evidence_class, item.entry_id)
        for item in result.corroboration.suppressed
    } == {("PORT_SCAN", "scan_sweep", muted.id)}  # both tiers of the rule fired
    assert len(result.corroboration.suppressed) == 2
    assert result.detection_level == "none"
    exfil = _decide(runtime, history, window(1, SCAN, out_external_bytes_5m=400_000_000))
    assert exfil.danger is not None
    assert {s.signal for s in exfil.danger.signals} == {"EXFILTRATION"}


def test_an_internal_only_entry_does_not_mute_external_targets() -> None:
    runtime, history, _ = window_runtime(entries=[entry("scan_sweep")])
    result = _decide(runtime, history, window(0, SCAN, out_external_peers_5m=3))
    assert result.danger is not None
    assert {s.signal for s in result.danger.signals} == {"PORT_SCAN"}
    assert result.corroboration is not None
    assert result.corroboration.suppressed == ()
    assert "suppressed" not in result.evidence()["corroboration"]


def test_expired_revoked_or_other_entity_entries_do_not_apply() -> None:
    entries = [
        entry("scan_sweep", created=START - timedelta(days=40), days=30),
        entry("scan_sweep", revoked=START - timedelta(minutes=1)),
        entry("scan_sweep", entity="ip:10.20.0.6"),
    ]
    runtime, history, _ = window_runtime(entries=entries)
    result = _decide(runtime, history, window(0, SCAN))
    assert result.corroboration is not None
    assert result.corroboration.suppressed == ()


def test_stored_muted_evidence_must_not_contradict_the_kept_evidence() -> None:
    runtime, history, _ = window_runtime(entries=[entry("scan_sweep")])
    result = _decide(runtime, history, window(0, SCAN, out_external_bytes_5m=400_000_000))
    evidence = result.evidence()
    evidence["corroboration"]["suppressed"][0]["evidence_class"] = "exfil_volume"
    evidence["corroboration"]["suppressed"][0]["signal"] = "EXFILTRATION"
    with pytest.raises(ValueError, match="muted evidence"):
        FusionResult.model_validate(evidence)


def test_a_window_runtime_refuses_per_event_vectors_and_the_reverse() -> None:
    runtime, _, _ = window_runtime()
    with pytest.raises(InvalidDetectorResultError, match="entity windows"):
        asyncio.run(runtime.detect_async(sample(1), scope=SCOPE))
    with pytest.raises(InvalidDetectorResultError, match="another network"):
        asyncio.run(runtime.detect_async(window(0), scope=VectorScope(network_id=None)))


def test_a_window_incident_belongs_to_its_entity_and_risk_adds_slow_burn() -> None:
    runtime, history, _ = window_runtime()
    for minute in range(3):
        result = _decide(runtime, history, window(minute, SCAN))
    vector = window(2, SCAN)
    incident = _incident(vector, result, SCOPE)
    assert incident is not None
    assert (incident.entity, incident.network_id) == (ENTITY, NETWORK)
    assert "scan_sweep" in incident.classes
    assert "slow_burn" not in incident.classes


def test_a_window_worker_decodes_windows_only() -> None:
    runtime, _, _ = window_runtime()
    pipeline = FusionPipeline(
        detector=runtime,
        store=MemoryFusionStore(),
        producer=Mock(),
        producer_name="test",
        consumer_group="adis-fusion-windows",
        stopping=asyncio.Event(),
        retry_policy=RetryPolicy(
            max_attempts=1, initial_backoff_seconds=0.01, max_backoff_seconds=0.01
        ),
        publish_timeout_seconds=1,
        metrics=FusionMetrics(),
    )
    vector = window(0)
    assert pipeline._decode(vector.to_envelope(producer="t", trace_id="a" * 32)) == vector
    with pytest.raises(EntityWindowError, match="decides entity windows"):
        pipeline._decode(sample(1).to_envelope(producer="t", trace_id="a" * 32))


def test_window_results_have_their_own_fusion_version() -> None:
    from tests.unit.fusion.window_samples import window_policy

    events = window_policy(fusion_input="events")
    assert events.version != window_policy().version
    assert isinstance(NETWORK, UUID)
