"""Stable incidents: one per entity, one activity per behavior, gap and TTL (Step 2.11-d)."""

from datetime import UTC, datetime, timedelta
from uuid import uuid4

from packages.fusion.incidents import (
    IncidentPolicy,
    OpenSpan,
    alerting,
    classes_of,
    entity_of,
    plan,
    span_id,
)

AT = datetime(2026, 11, 13, 12, 0, tzinfo=UTC)
NETWORK = uuid4()
POLICY = IncidentPolicy(
    merge_gap=timedelta(minutes=15),
    max_duration=timedelta(hours=24),
    activity_merge_gap=timedelta(minutes=10),
)
ENTITY = entity_of("203.0.113.7", "sensor-1")


def _run(times: list[datetime], *, gap: timedelta, max_duration: timedelta) -> list[OpenSpan]:
    """Apply every result in order; return every span ever opened (closed ones included)."""
    spans: list[OpenSpan] = []
    current: OpenSpan | None = None
    for moment in times:
        step = plan(
            current, moment, gap=gap, max_duration=max_duration, network_id=NETWORK, entity=ENTITY
        )
        if current is None or step.id != current.id:
            current = OpenSpan(step.id, step.first_seen, moment)
            spans.append(current)
        else:
            current = OpenSpan(current.id, step.first_seen, max(current.last_seen, moment))
            spans[-1] = current
    return spans


def test_a_thirty_minute_attack_is_one_incident() -> None:
    minutes = [AT + timedelta(minutes=m) for m in range(30)]
    assert len(_run(minutes, gap=POLICY.merge_gap, max_duration=POLICY.max_duration)) == 1


def test_a_pause_longer_than_the_gap_starts_another_incident() -> None:
    times = [AT, AT + timedelta(minutes=5), AT + timedelta(minutes=40)]
    spans = _run(times, gap=POLICY.merge_gap, max_duration=POLICY.max_duration)
    assert len(spans) == 2


def test_the_maximum_duration_closes_and_continues() -> None:
    current = OpenSpan(span_id(NETWORK, ENTITY, AT), AT, AT + timedelta(hours=23, minutes=59))
    step = plan(
        current,
        AT + timedelta(hours=24, minutes=5),
        gap=POLICY.merge_gap,
        max_duration=POLICY.max_duration,
        network_id=NETWORK,
        entity=ENTITY,
    )
    assert (step.close, step.close_reason, step.previous_id) == (current.id, "ttl", current.id)
    assert step.id != current.id


def test_an_out_of_order_result_joins_and_extends_the_start() -> None:
    current = OpenSpan(span_id(NETWORK, ENTITY, AT), AT, AT + timedelta(minutes=5))
    step = plan(
        current,
        AT - timedelta(minutes=2),
        gap=POLICY.merge_gap,
        max_duration=POLICY.max_duration,
        network_id=NETWORK,
        entity=ENTITY,
    )
    assert (step.id, step.first_seen, step.close) == (current.id, AT - timedelta(minutes=2), None)


def test_a_scan_and_a_brute_force_from_one_source_are_two_activities() -> None:
    assert classes_of(["PORT_SCAN", "BRUTE_FORCE"], [], surge=False) == ("credential", "scan_sweep")
    assert classes_of([], ["source_ports_1m", "bytes_sent_5m"], surge=False) == (
        "exfil_volume",
        "scan_sweep",
    )
    assert classes_of([], ["some_new_feature"], surge=False) == ("anomaly_other",)
    assert classes_of([], [], surge=True) == ("flood_burst",)
    assert classes_of([], [], surge=False) == ("anomaly_other",)


def test_the_entity_is_the_source_else_the_host_and_ids_are_scoped() -> None:
    assert entity_of(None, "sensor-1") == "host:sensor-1"
    assert span_id(NETWORK, ENTITY, AT) != span_id(None, ENTITY, AT)
    assert span_id(NETWORK, ENTITY, AT, "scan_sweep") != span_id(NETWORK, ENTITY, AT)
    assert span_id(NETWORK, ENTITY, AT) == span_id(NETWORK, ENTITY, AT)  # replays converge


def test_only_medium_and_above_open_incidents() -> None:
    assert [alerting(level) for level in ("none", "low", "medium", "high", "critical", None)] == [
        False,
        False,
        True,
        True,
        True,
        False,
    ]
