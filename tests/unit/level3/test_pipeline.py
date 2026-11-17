"""The level-3 feature pass behaves as the live generator (synthetic flows only)."""

import numpy as np

from ml.evaluation.level3.flows import FlowTable
from ml.evaluation.level3.pipeline import Protocol, features

BASE = 1_700_000_000.0


def table(
    starts: list[float], ends: list[float], sources: list[str], protocols: list[str] | None = None
) -> FlowTable:
    size = len(starts)
    return FlowTable(
        start=np.asarray(starts, dtype=np.float64),
        end=np.asarray(ends, dtype=np.float64),
        protocol=np.asarray(protocols or ["tcp"] * size, dtype=object),
        src=np.asarray(sources, dtype=object),
        sport=np.full(size, 40_000, dtype=np.int32),
        dst=np.asarray(["10.0.0.1"] * size, dtype=object),
        dport=np.full(size, 443, dtype=np.int32),
        sent=np.full(size, 100, dtype=np.int64),
        received=np.full(size, 200, dtype=np.int64),
        label=np.zeros(size, dtype=np.int8),
        family=np.asarray(["normal"] * size, dtype=object),
    )


def test_a_vector_counts_every_flow_received_by_its_known_at() -> None:
    """Three flows received in the same instant: the first one's vector sees all three."""
    flows = table([BASE, BASE, BASE], [BASE + 1, BASE + 1, BASE + 1], ["10.0.0.5"] * 3)
    kept = features("watermark", flows, Protocol(decisions_max=3))
    assert kept.stride == 1
    counts = {decision.vector.features["source_rate_1m"] for decision in kept.decisions}
    assert counts == {3}


def test_an_invalid_event_is_dead_lettered_not_guessed() -> None:
    flows = table([BASE, BASE + 1], [BASE + 2, BASE + 3], ["aa:bb:cc:dd:ee:ff", "10.0.0.5"])
    kept = features("invalid", flows, Protocol(decisions_max=10))
    assert (kept.invalid, len(kept.decisions)) == (1, 1)


def test_overflow_marks_vectors_incomplete_with_ingest_counters() -> None:
    size = 1_500
    starts = [BASE + index * 0.01 for index in range(size)]
    flows = table(starts, [start + 0.5 for start in starts], ["10.0.0.5"] * size)
    kept = features("flood", flows, Protocol(decisions_max=size, state_max_records=1_000))
    assert kept.dropped == size - 1_000
    incomplete = [decision for decision in kept.decisions if not decision.complete]
    assert incomplete
    assert kept.incomplete == len(incomplete)
    assert all(decision.ingest is not None for decision in incomplete)
    assert all(decision.ingest is None for decision in kept.decisions if decision.complete)


def test_every_rule_over_its_share_stops_excluding() -> None:
    """Rules newly over their share after a round stop excluding too (annex G-d)."""
    from datetime import UTC, datetime, timedelta

    from ml.evaluation.level3.pipeline import Decision, _clean
    from ml.training.network_detectors import limits
    from packages.config import DetectionLifecycleSettings, Environment, FusionSettings
    from packages.detection_lifecycle.clean import safety_rules

    size = 400
    starts = [BASE + index * 30.0 for index in range(size)]
    flows = table(starts, [start + 1 for start in starts], ["10.0.0.5"] * size)
    kept = features("rules", flows, Protocol(decisions_max=size))
    danger = safety_rules(FusionSettings.model_validate({"app_env": Environment.TEST}))
    vectors = [
        Decision(
            vector=decision.vector.model_copy(
                update={
                    "features": {
                        **decision.vector.features,
                        # every vector a port scan; every second one a host sweep too
                        "unique_destination_ports_5m": 2_000,
                        "unique_destination_ips_5m": 2_000 if index % 2 else 0,
                    }
                }
            ),
            source="10.0.0.5",
            label=0,
            family="normal",
            phase="train",
        )
        for index, decision in enumerate(kept.decisions)
    ]
    start = datetime.fromtimestamp(BASE, UTC)
    train, report = _clean(
        vectors,
        "label_free",
        danger,
        limits(DetectionLifecycleSettings.model_validate({"app_env": Environment.TEST})),
        (start, start + timedelta(days=1)),
    )
    assert report["rules_not_excluding"] == ["HOST_SWEEP", "PORT_SCAN"]
    assert len(train) == len(vectors)
