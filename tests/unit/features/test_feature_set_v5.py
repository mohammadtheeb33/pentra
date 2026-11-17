"""Feature set 5.0: per-entity windows of a sensor network (Step 2.20).

Hand-computed examples of every group, then the streaming state against the reference
on random streams: out-of-order receipts, duplicates, replies, compaction and overflow.
"""

import random
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import date, datetime, timedelta
from typing import Any
from uuid import uuid4

import pytest

from packages.events import EventEnvelope
from packages.features.entity import EntityScope
from packages.features.observation import ObservationPoint
from packages.features.rolling import Admission, IncompleteHistoryError
from packages.features.spec import FeatureType
from packages.features.window_record import (
    EntityWindowError,
    EntityWindowVector,
    entity_window_id,
)
from packages.features.window_state import EntityWindowState
from packages.features.windows import (
    BEACON_MAX_PAIRS,
    EMPTY_PROFILE,
    FEATURE_CATALOG_V5,
    FEATURE_NAMES_V5,
    EntityProfile,
    FlowRecord,
    anchor,
    beacon_score,
    extract_entity_window,
    flow_record,
    flow_records,
    is_active,
)
from tests.unit.features.timeline import AS_OF, flow, icmp_flow

SCOPE = EntityScope.of(["10.20.0.0/24"])
ADDRESS = "10.20.0.5"
ME = f"ip:{ADDRESS}"
UNI = {"direction_model": "unidirectional"}
BI = {"direction_model": "bidirectional"}
LATENESS = timedelta(seconds=5)


def at(as_of: datetime = AS_OF, *, lateness: timedelta = LATENESS) -> ObservationPoint:
    return ObservationPoint(host_id=ME, as_of=as_of, known_at=as_of + lateness)


def _record(event: object, entity: str = ME) -> FlowRecord:
    record = flow_record(event, entity, SCOPE)  # type: ignore[arg-type]
    assert record is not None
    return record


def out(
    peer: str = "8.8.8.8",
    *,
    seconds: float = 10,
    port: int = 443,
    sport: int = 50_000,
    sent: int | None = 500,
    back: int | None = None,
    uni: bool = False,
    latency: float = 0,
) -> FlowRecord:
    """An outbound request of the entity, ``seconds`` before AS_OF."""
    return _record(
        flow(
            ago=timedelta(seconds=seconds),
            latency=timedelta(seconds=latency),
            host="core",
            src_ip=ADDRESS,
            dst_ip=peer,
            src_port=sport,
            dst_port=port,
            bytes_sent=sent,
            bytes_received=back,
            metadata=UNI if uni else BI,
        )
    )


def reply(
    peer: str = "8.8.8.8",
    *,
    seconds: float = 9,
    port: int = 443,
    sport: int = 50_000,
    size: int = 4_000,
) -> FlowRecord:
    """The unidirectional answer of ``out(peer, port=port, sport=sport, uni=True)``."""
    return _record(
        flow(
            ago=timedelta(seconds=seconds),
            host="core",
            src_ip=peer,
            dst_ip=ADDRESS,
            src_port=port,
            dst_port=sport,
            bytes_sent=size,
            bytes_received=None,
            metadata=UNI,
        )
    )


def inbound(
    peer: str = "203.0.113.7",
    *,
    seconds: float = 10,
    port: int = 22,
    sport: int = 51_000,
    back: int | None = 300,
    sent: int = 100,
) -> FlowRecord:
    """A request from ``peer`` to the entity's ``port`` (bidirectional)."""
    return _record(
        flow(
            ago=timedelta(seconds=seconds),
            host="core",
            src_ip=peer,
            dst_ip=ADDRESS,
            src_port=sport,
            dst_port=port,
            bytes_sent=sent,
            bytes_received=back,
            metadata=BI,
        )
    )


def values(
    records: Sequence[FlowRecord], snapshot: object = None, **point: object
) -> dict[str, float]:
    return extract_entity_window(records, at(**point), snapshot)  # type: ignore[arg-type]


@dataclass(frozen=True)
class Snapshot:
    """A ready (or not) profile snapshot for the examples."""

    known: EntityProfile = EMPTY_PROFILE
    popular: tuple[str, ...] = ()
    is_ready: bool = True

    def ready(self, known_at: datetime) -> bool:
        return self.is_ready

    def profile(self, entity: str) -> EntityProfile:
        return self.known if entity == ME else EMPTY_PROFILE

    def popularity(self, destination: object) -> int:
        return 5 if str(destination) in self.popular else 0


# ----------------------------------------------------------------------------- catalog


def test_the_catalog_is_complete_and_ordered() -> None:
    assert len(FEATURE_NAMES_V5) == len(set(FEATURE_NAMES_V5)) == 55
    flags = [spec.name for spec in FEATURE_CATALOG_V5 if spec.type is FeatureType.FLAG]
    assert flags == ["window_state_complete", "profile_complete"]
    assert all(spec.maximum == 1 for spec in FEATURE_CATALOG_V5 if spec.type is FeatureType.RATIO)
    assert set(values([])) == set(FEATURE_NAMES_V5)
    empty = values([])
    assert all(
        empty[name] == 0
        for name in FEATURE_NAMES_V5
        if name not in ("hour_of_day", "day_of_week", "window_state_complete")
    )
    assert empty["window_state_complete"] == 1


# ------------------------------------------------------------------------ classification


def test_records_are_oriented_and_seen_by_each_internal_endpoint() -> None:
    lateral = flow(
        host="core", src_ip=ADDRESS, dst_ip="10.20.0.9", src_port=50_000, dst_port=445, metadata=BI
    )
    seen = dict(flow_records(lateral, SCOPE))
    assert list(seen) == [ME, "ip:10.20.0.9"]
    assert seen[ME].outbound
    assert not seen[ME].peer_external
    assert not seen["ip:10.20.0.9"].outbound
    answer = reply()
    assert (answer.reply, answer.outbound, answer.received, answer.sent) == (True, True, 4_000, 0)
    assert flow_record(lateral, "ip:192.0.2.1", SCOPE) is None
    assert flow_records(flow(host="core", src_ip="8.8.8.8", dst_ip="1.1.1.1"), SCOPE) == ()


# ------------------------------------------------------------------------ hand examples


def test_failed_and_answered_requests() -> None:
    answered = [out(uni=True, sport=50_001), reply(sport=50_001)]
    unanswered = [out(uni=True, sport=50_002)]
    refused = [out(back=0, sport=50_003)]
    unknown = [out(back=None, sport=50_004)]
    result = values([*answered, *unanswered, *refused, *unknown])
    assert result["out_flows_1m"] == 4  # the reply is no flow of its own
    assert result["out_failed_1m"] == 2  # unanswered unidirectional and refused bidirectional
    assert result["out_failed_ratio_5m"] == 0.5
    assert result["out_bytes_1m"] == 4 * 500  # the reply carries no bytes the entity sent


def test_a_reply_outside_the_window_leaves_its_request_failed() -> None:
    request = out(seconds=65, uni=True, sport=50_010)
    answer = reply(seconds=55, sport=50_010)
    result = values([request, answer])
    assert result["out_failed_5m"] == 0  # both in five minutes
    assert (result["out_flows_1m"], result["out_failed_1m"]) == (0, 0)


def test_scan_shapes() -> None:
    vertical = [out("10.20.0.9", port=port, sport=40_000 + port, back=0) for port in range(1, 21)]
    horizontal = [out(f"10.20.0.{n}", port=445, sport=45_000 + n, back=0) for n in range(30, 60)]
    sweep = [
        _record(
            icmp_flow(
                host="core",
                src_ip=ADDRESS,
                dst_ip=f"198.51.100.{n}",
                metadata=BI,
                bytes_sent=64,
                bytes_received=0,
            )
        )
        for n in range(1, 41)
    ]
    result = values([*vertical, *horizontal, *sweep])
    assert result["out_max_ports_per_peer_5m"] == 20
    assert result["out_max_peers_per_port_5m"] == 40  # the ICMP sweep, under port -1
    assert result["out_ports_5m"] == 21  # tcp/1..20 and tcp/445; ICMP has no port
    assert result["out_peers_5m"] == 1 + 30 + 40
    assert result["out_admin_peers_1h"] == 30  # internal peers on 445; .9 only on ports 1..20
    assert result["out_small_flows_5m"] == 40  # the 64-byte echoes; 500 bytes is not small
    assert result["out_failed_5m"] == 20 + 30 + 40


def test_external_volume_and_upload_ratio() -> None:
    records = [
        out("8.8.8.8", sent=9_000, back=1_000),
        out("10.20.0.9", sent=50_000, back=50_000, sport=50_100),
        inbound("203.0.113.7", port=443, back=2_000, sent=6_000),
    ]
    result = values(records)
    assert result["out_external_flows_5m"] == 1
    assert result["out_external_peers_5m"] == 1
    assert result["out_external_bytes_5m"] == 9_000 + 2_000  # both directions
    assert result["upload_ratio_1h"] == pytest.approx(11_000 / (11_000 + 7_000))
    assert result["in_bytes_5m"] == 6_000
    assert result["in_external_sources_5m"] == 1


def test_inbound_requests_and_dns() -> None:
    records = [
        inbound("203.0.113.7", port=22, back=0),
        inbound("203.0.113.8", port=22, back=300, sport=51_001),
        inbound("10.20.0.9", port=8080, back=None, sport=51_002),
        out("10.20.0.1", port=53, sent=80, sport=53_000),
        out("10.20.0.2", port=53, sent=90, sport=53_001, seconds=1_000),
    ]
    result = values(records)
    assert (result["in_flows_5m"], result["in_sources_5m"], result["in_ports_5m"]) == (3, 3, 2)
    assert result["in_failed_5m"] == 1
    assert result["dns_flows_5m"] == 1
    assert result["dns_servers_1h"] == 2
    assert result["dns_bytes_out_1h"] == 170


def test_novelty_needs_a_ready_profile() -> None:
    known = EntityProfile(
        peers=frozenset({out().peer}),
        services=frozenset({out().service}),  # type: ignore[arg-type]
    )
    records = [
        out(),
        out("1.1.1.1", sport=50_200),
        out("10.20.0.9", port=8443, sport=50_201),
        inbound("203.0.113.9", port=4444, back=200, sport=51_100),
    ]
    ready = values(records, Snapshot(known=known, popular=("8.8.8.8",)))
    assert ready["profile_complete"] == 1
    assert ready["new_peers_1h"] == 2
    assert ready["new_external_peers_1h"] == 1
    assert ready["new_services_1h"] == 1  # tcp/8443
    assert ready["new_listening_ports_1h"] == 1  # tcp/4444, answered
    assert ready["rare_destination_flows_1h"] == 1  # 1.1.1.1; 8.8.8.8 is popular
    not_ready = values(records, Snapshot(known=known, is_ready=False))
    saturated = values(records, Snapshot(known=EntityProfile(saturated=True)))
    for result in (not_ready, saturated, values(records)):
        assert result["profile_complete"] == 0
        assert result["new_peers_1h"] == result["rare_destination_flows_1h"] == 0


# ------------------------------------------------------------------------------ beacon


def _beacon(
    every: float,
    count: int,
    *,
    jitter: float = 0.0,
    seed: int = 0,
    peer: str = "198.51.100.77",
    sizes: Sequence[int] = (512,),
) -> list[FlowRecord]:
    rng = random.Random(seed)
    records = []
    for index in range(count):
        seconds = 1 + (count - 1 - index) * every + rng.uniform(-jitter, jitter)
        records.append(
            out(peer, seconds=max(seconds, 1), sport=30_000 + index, sent=sizes[index % len(sizes)])
        )
    return records


def test_a_regular_beacon_scores_high_and_noise_scores_low() -> None:
    regular = values(_beacon(600, 35))  # every 10 minutes for 5 h 40 min
    assert regular["beacon_candidates_6h"] == 1
    assert regular["beacon_score_6h"] == pytest.approx((34 * 600) / (6 * 3600))
    jittered = values(_beacon(600, 35, jitter=120))  # C2 implants add jitter: still regular
    rng = random.Random(7)
    browsing = [
        out(
            "198.51.100.77",
            seconds=rng.uniform(1, 6 * 3600 - 1),
            sport=30_000 + index,
            sent=rng.choice((100, 9_000, 40, 70_000)),
        )
        for index in range(35)
    ]
    noisy = values(browsing)  # the same number of requests at random times and sizes
    assert noisy["beacon_score_6h"] < 0.3 < 0.6 < jittered["beacon_score_6h"]
    assert jittered["beacon_score_6h"] < regular["beacon_score_6h"]
    few = values(_beacon(600, 5))
    assert (few["beacon_candidates_6h"], few["beacon_score_6h"]) == (0, 0.0)
    assert few["beacon_pairs_6h"] == 1


def test_popular_destinations_are_not_beacon_pairs() -> None:
    records = _beacon(600, 35, peer="8.8.8.8")
    assert values(records, Snapshot(popular=("8.8.8.8",)))["beacon_pairs_6h"] == 0
    assert values(records, Snapshot(popular=("8.8.8.8",), is_ready=False))["beacon_pairs_6h"] == 1


def test_too_many_pairs_are_not_scored() -> None:
    records = [
        out(f"198.51.{n // 250}.{n % 250 + 1}", sport=20_000 + n, seconds=100)
        for n in range(BEACON_MAX_PAIRS + 1)
    ]
    result = values(records)
    assert result["beacon_pairs_6h"] == BEACON_MAX_PAIRS + 1
    assert result["beacon_candidates_6h"] == 0


def test_beacon_score_edges() -> None:
    same = [(AS_OF, 10)] * 6
    assert beacon_score(same) == 0.0  # every gap 0: no regularity to speak of
    spaced = [(AS_OF + timedelta(hours=hour), 10) for hour in range(7)]
    assert beacon_score(spaced) == 1.0


# ------------------------------------------------------------------- active and anchor


def test_activity_and_anchor() -> None:
    old, recent = out(seconds=400), out(seconds=30, sport=50_900)
    assert not is_active([old], at())
    assert is_active([old, recent], at())
    assert anchor([old, recent], at()) == recent
    unknown_yet = out(seconds=1, latency=60, sport=50_901)
    assert anchor([recent, unknown_yet], at()) == recent


# ------------------------------------------------------------------ streaming = reference


INSIDE = [f"10.20.0.{n}" for n in (1, 2, 9)]
OUTSIDE = ["8.8.8.8", "198.51.100.77", "203.0.113.7", "1.1.1.1"]


def _stream(rng: random.Random, start: datetime, minutes: int) -> list[FlowRecord]:
    records: list[FlowRecord] = []
    for second in range(0, minutes * 60, 7):
        if rng.random() < 0.4:
            continue
        moment = start + timedelta(seconds=second + rng.random())
        peer = rng.choice(INSIDE + OUTSIDE)
        port = rng.choice([22, 53, 443, 445, 8080])
        sport = rng.randint(40_000, 60_000)
        uni = rng.random() < 0.5
        latency = timedelta(seconds=rng.choice([0, 0, 1, 3, 8]))
        common: dict[str, Any] = {
            "ago": AS_OF - moment,
            "latency": latency,
            "host": "core",
            "metadata": UNI if uni else BI,
        }
        if rng.random() < 0.7:
            event = flow(
                src_ip=ADDRESS,
                dst_ip=peer,
                src_port=sport,
                dst_port=port,
                bytes_sent=rng.randint(0, 5_000),
                bytes_received=None if uni else rng.choice([0, None, 900]),
                **common,
            )
            records.append(_record(event))
            if uni and rng.random() < 0.6:
                answer = flow(
                    src_ip=peer,
                    dst_ip=ADDRESS,
                    src_port=port,
                    dst_port=sport,
                    bytes_sent=rng.randint(1, 9_000),
                    bytes_received=None,
                    **common,
                )
                records.append(_record(answer))
        else:
            event = flow(
                src_ip=peer,
                dst_ip=ADDRESS,
                src_port=sport,
                dst_port=port,
                bytes_sent=rng.randint(0, 5_000),
                bytes_received=None if uni else rng.choice([0, 300]),
                **common,
            )
            records.append(_record(event))
        if rng.random() < 0.05:
            records.append(records[-1])  # a redelivery
    return records


@pytest.mark.parametrize("seed", range(6))
def test_the_streaming_state_equals_the_reference(seed: int) -> None:
    rng = random.Random(seed)
    start = AS_OF - timedelta(hours=8)
    records = _stream(rng, start, 8 * 60)
    by_receipt = sorted(records, key=lambda record: record.received_at)
    state = EntityWindowState(ME, complete_since=start - timedelta(seconds=1))
    snapshot = Snapshot(
        known=EntityProfile(peers=frozenset({out().peer})),
        popular=("1.1.1.1",),
        is_ready=seed % 2 == 0,
    )
    tick = start + timedelta(hours=6, minutes=1)
    fed = 0
    compared = 0
    while tick <= AS_OF:
        point = at(tick)
        while fed < len(by_receipt) and by_receipt[fed].received_at <= point.known_at + LATENESS:
            state.add(by_receipt[fed])
            fed += 1
        if state.active(point):
            assert state.vector(point, snapshot) == extract_entity_window(records, point, snapshot)
            assert state.anchor(point) == anchor(records, point)
            compared += 1
        assert state.active(point) == is_active(records, point)
        state.compact(tick)
        tick += timedelta(minutes=1)
    assert compared > 100
    assert len(state) < len(records)  # compaction kept only the horizons


def test_observations_behind_a_horizon_need_history() -> None:
    state = EntityWindowState(ME, complete_since=AS_OF - timedelta(hours=2))
    with pytest.raises(IncompleteHistoryError):
        state.vector(at(), None)
    state.backfill([out()], since=AS_OF - timedelta(hours=7))
    state.vector(at(), None)
    later = AS_OF + timedelta(hours=2)
    state.compact(later)  # never past what the windows still hold
    state.vector(at(), None)
    state.vector(at(later), None)
    state.compact(later)
    with pytest.raises(IncompleteHistoryError):
        state.vector(at(), None)


def test_overflow_marks_the_windows_incomplete() -> None:
    state = EntityWindowState(ME, complete_since=AS_OF - timedelta(hours=7), limit=3)
    records = [out(seconds=10 + n, sport=50_000 + n) for n in range(5)]
    admissions = [state.add(record) for record in records]
    assert admissions.count(Admission.DROPPED) == 2
    assert state.vector(at(), None)["window_state_complete"] == 0
    assert state.add(records[0]) is Admission.DUPLICATE
    state.vector(at(AS_OF + timedelta(hours=7)), None)
    state.compact(AS_OF + timedelta(hours=7))
    assert state.dropped is None


def test_a_record_arriving_after_its_tick_was_observed_is_late() -> None:
    state = EntityWindowState(ME, complete_since=AS_OF - timedelta(hours=7))
    state.add(out())
    state.vector(at(), None)
    assert state.add(out(seconds=20, sport=50_123)) is Admission.LATE


# -------------------------------------------------------------------------- the contract


def _vector(**changes: object) -> EntityWindowVector:
    point = at()
    record = out()
    fields = {
        "network_id": None,
        "at": point,
        "anchor_event_id": record.event_id,
        "features": extract_entity_window([record], point),
        "profile_day": date(2026, 9, 25),
    } | changes
    return EntityWindowVector.build(**fields)  # type: ignore[arg-type]


def test_window_vector_ids_are_deterministic() -> None:
    network = uuid4()
    first = _vector(network_id=network)
    assert first.id == _vector(network_id=network).id
    assert first.id != _vector().id
    assert first.id == entity_window_id(network, ME, AS_OF)
    assert first.window_end - first.window_start == timedelta(hours=6)
    assert first.complete


def test_window_vector_round_trips_through_its_envelope() -> None:
    vector = _vector(network_id=uuid4())
    envelope = vector.to_envelope(producer="test", trace_id="a" * 32)
    parsed = EnvelopeCopy.of(envelope)
    assert EntityWindowVector.from_envelope(parsed) == vector
    with pytest.raises(EntityWindowError):
        EntityWindowVector.from_envelope(envelope.model_copy(update={"event_version": 4}))


class EnvelopeCopy:
    """An envelope after a trip through JSON, as a consumer reads it."""

    @staticmethod
    def of(envelope: EventEnvelope) -> EventEnvelope:
        return EventEnvelope.model_validate_json(envelope.model_dump_json())


@pytest.mark.parametrize(
    "tamper",
    [
        {"out_flows_1m": -1},
        {"out_flows_1m": 1.5},
        {"out_flows_1m": True},
        {"upload_ratio_1h": 1.5},
        {"profile_complete": 2},
    ],
)
def test_invalid_features_are_refused(tamper: dict[str, object]) -> None:
    vector = _vector()
    payload = vector.model_dump(mode="json")
    payload["features"] = {**payload["features"], **tamper}
    with pytest.raises(ValueError, match="validation"):
        EntityWindowVector.model_validate(payload)
    payload = vector.model_dump(mode="json")
    del payload["features"]["out_flows_1m"]
    with pytest.raises(ValueError, match="validation"):
        EntityWindowVector.model_validate(payload)
