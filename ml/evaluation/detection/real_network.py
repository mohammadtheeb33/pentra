"""Phase 2 on a real packet capture, end to end through the real ADIS code.

The capture (``omran/network_data.csv``: real packet headers of the owner's networks,
2026-10-10..12, unlabelled and presumed benign) goes through the agent's
``FlowAggregator`` and ``flow_event`` (agent defaults: 30 s idle, 120 s active), on-time
replay, the reference feature extractor, the Isolation Forest, Autoencoder and
statistical detectors, and ``fuse`` with the host's causal score history.

Attacks are **synthetic packets** (and SSH login events) mixed into the second real
session; they pass through the same flow aggregation. Their windows are the ground
truth. Benign events inside an attack window (plus the 5-minute feature window) are
excluded from both rates: the host's features there include the attack.

Experiments (each under fusion ``weighted-mean-v3``, the previous default, and ``v4``,
the new default with danger escalation):

* ``lab_models``: the frozen ADIS-LAB-v2 models, unchanged (feature set 2.0);
* ``cross_network``: models fitted on the Oct 11 session, tested on Oct 12 (another
  network);
* ``same_session``: models fitted on the first 60 % of Oct 12's benign events, tested on
  the rest.

Usage: ``python -m ml.evaluation.detection.real_network`` (see ``--help``).
"""

import argparse
import csv
import json
import time
from collections import Counter
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Final
from uuid import UUID, uuid5

import numpy as np
from numpy.typing import NDArray

from apps.agent.collectors.flows import FlowAggregator, flow_event
from apps.agent.collectors.packets import PacketMeta
from ml.datasets.benchmarks import lab as lab_data
from ml.evaluation.detection import lab as lab_eval
from ml.training.autoencoder import train as train_ae
from ml.training.isolation_forest import train as train_if
from ml.training.split import SplitPlan
from packages.autoencoder.artifacts import deserialize_model as load_ae
from packages.autoencoder.metadata import AEParameters, NormalDataPolicy
from packages.autoencoder.model import AutoencoderModel
from packages.config import FusionSettings
from packages.detection.artifacts import deserialize_model as load_if
from packages.detection.model import ForestParameters, IsolationForestModel
from packages.events.canonical import AnyCanonicalEvent, parse_canonical_event
from packages.features import MAX_AGGREGATION_WINDOW, EventFeatureVector
from packages.fusion.contracts import Contribution, ModelIdentity
from packages.fusion.engine import fuse
from packages.fusion.levels import ScoreSample
from packages.fusion.policy import DETECTORS, FusionPolicy

HOST: Final = "omran-capture-host"
LOCAL: Final = "192.168.1.110"
ATTACK_NAMESPACE: Final = UUID("0e3f9c55-7c0d-4b6f-9f1e-27d1b8a5c4e2")
SYN, RST_ACK, ACK, PSH_ACK = 0x02, 0x14, 0x10, 0x18
ALARM: Final = ("medium", "high", "critical")
HIGH: Final = ("high", "critical")


def read_packets(path: Path) -> list[PacketMeta]:
    """The capture's packets (header facts only; timestamps read as UTC)."""
    rows: list[PacketMeta] = []
    with path.open(newline="") as handle:
        for row in csv.DictReader(handle):
            moment = datetime.fromisoformat(row["timestamp"]).replace(tzinfo=UTC)
            protocol = int(row["protocol"])
            ports = protocol in (6, 17)
            size = int(row["packet_size"])
            rows.append(
                PacketMeta(
                    timestamp_ns=int(moment.timestamp() * 1_000_000) * 1000,
                    ip_version=6 if ":" in row["src_ip"] else 4,
                    src_ip=row["src_ip"],
                    dst_ip=row["dst_ip"],
                    protocol=protocol,
                    src_port=int(row["src_port"]) if ports and row["src_port"] else None,
                    dst_port=int(row["dst_port"]) if ports and row["dst_port"] else None,
                    ip_length=size,
                    wire_length=size,
                )
            )
    return rows


@dataclass(frozen=True, slots=True)
class Attack:
    """One injected attack: its name, window and packets or events."""

    name: str
    start: datetime
    end: datetime
    packets: tuple[PacketMeta, ...] = ()
    events: tuple[AnyCanonicalEvent, ...] = ()


def _ns(at: datetime) -> int:
    return int(at.timestamp() * 1_000_000) * 1000


def _tcp(
    at: datetime, src: str, sport: int, dst: str, dport: int, size: int, flags: int
) -> PacketMeta:
    return PacketMeta(_ns(at), 4, src, dst, 6, sport, dport, size, size + 14, flags)


def _probe(at: datetime, src: str, sport: int, dst: str, dport: int) -> list[PacketMeta]:
    """A SYN and the closed port's RST/ACK 1 ms later."""
    return [
        _tcp(at, src, sport, dst, dport, 60, SYN),
        _tcp(at + timedelta(milliseconds=1), dst, dport, src, sport, 40, RST_ACK),
    ]


def attacks(start: datetime) -> list[Attack]:
    """The injected attacks, relative to the start of the second real session."""
    made: list[Attack] = []

    def scan(
        name: str, offset_min: float, src: str, dst: str, ports: Sequence[int], spacing: float
    ) -> None:
        begin = start + timedelta(minutes=offset_min)
        packets = [
            packet
            for index, port in enumerate(ports)
            for packet in _probe(
                begin + timedelta(seconds=spacing * index), src, 61000 + index % 900, dst, port
            )
        ]
        made.append(
            Attack(name, begin, begin + timedelta(seconds=spacing * len(ports)), tuple(packets))
        )

    scan("port_scan_internal", 20, LOCAL, "192.168.1.152", range(1, 1001), 0.06)
    scan("port_scan_slow", 45, LOCAL, "192.168.1.1", range(1000, 1120), 2.0)
    begin = start + timedelta(minutes=95)
    sweep = [
        packet
        for index in range(254)
        for packet in _probe(
            begin + timedelta(milliseconds=118 * index),
            LOCAL,
            62000 + index,
            f"10.20.0.{index + 1}",
            445,
        )
    ]
    made.append(Attack("smb_sweep", begin, begin + timedelta(seconds=30), tuple(sweep)))
    scan("inbound_scan", 110, "198.51.100.7", LOCAL, range(2000, 2300), 0.3)
    # Exfiltration: 20 HTTPS uploads of 20 MB (60 KB segments) to one external address.
    begin = start + timedelta(minutes=70)
    upload: list[PacketMeta] = []
    for connection in range(20):
        at = begin + timedelta(seconds=9 * connection)
        sport = 63000 + connection
        upload.append(_tcp(at, LOCAL, sport, "203.0.113.50", 443, 60, SYN))
        for segment in range(334):
            moment = at + timedelta(milliseconds=20 * (segment + 1))
            upload.append(_tcp(moment, LOCAL, sport, "203.0.113.50", 443, 60_000, PSH_ACK))
            if segment % 10 == 0:
                upload.append(_tcp(moment, "203.0.113.50", 443, LOCAL, sport, 52, ACK))
    made.append(
        Attack(
            "exfiltration",
            begin,
            begin + timedelta(seconds=190),
            tuple(sorted(upload, key=lambda p: p.timestamp_ns)),
        )
    )
    # SSH brute force: 60 failed password logins in 2 minutes from one external address.
    begin = start + timedelta(minutes=125)
    logins = tuple(
        parse_canonical_event(
            {
                "schema_version": "1.0",
                "event_id": str(uuid5(ATTACK_NAMESPACE, f"login/{index}")),
                "timestamp": (begin + timedelta(seconds=2 * index)).isoformat(),
                "source_type": "syslog",
                "source_name": "syslog@realnet-eval",
                "host_id": HOST,
                "agent_id": str(UUID(int=1)),
                "category": "authentication",
                "event_type": "authentication.login",
                "username": f"user{index % 7}",
                "auth_method": "password",
                "success": False,
                "failure_reason": "invalid_credentials",
                "src_ip": "198.51.100.23",
                "src_port": 50000 + index,
                "dst_ip": LOCAL,
                "dst_port": 22,
                "protocol": "tcp",
                "metadata": {"injected": True},
            }
        )
        for index in range(60)
    )
    made.append(Attack("ssh_brute_force", begin, begin + timedelta(seconds=120), events=logins))
    return made


def flows(packets: Sequence[PacketMeta]) -> list[AnyCanonicalEvent]:
    """The agent's canonical ``network.flow`` events for ``packets`` (time-ordered)."""
    context = SimpleNamespace(
        identity=SimpleNamespace(host_id=HOST, agent_id=UUID(int=1), name="realnet-eval"),
        agent_id=str(UUID(int=1)),
        source_name=lambda collector: f"{collector}@realnet-eval",
    )
    aggregator = FlowAggregator(idle_timeout=30.0, active_timeout=120.0, max_flows=65_536)
    ended = []
    for packet in sorted(packets, key=lambda p: p.timestamp_ns):
        ended.extend(aggregator.add(packet))
    ended.extend(aggregator.flush())
    return [
        flow_event(
            flow,
            context,  # type: ignore[arg-type]
            collector="pcap",
            source_type="pcap",
            capture={"capture": "realnet-eval"},
            idle_timeout=30.0,
            active_timeout=120.0,
        )
        for flow in ended
    ]


def policy(algorithm: str) -> FusionPolicy:
    """The central default fusion policy under ``algorithm`` (environment ignored)."""
    return FusionPolicy.from_settings(
        FusionSettings.model_validate({"fusion_algorithm": algorithm})
    )


def fused(
    vectors: Sequence[EventFeatureVector],
    columns: dict[str, NDArray[np.float64]],
    fusion: FusionPolicy,
) -> tuple[NDArray[np.float64], NDArray[np.str_], float]:
    """Final scores and levels with each host's causal score history; mean fuse() ms."""
    history: dict[str, list[ScoreSample]] = {}
    finals, levels, spent = np.empty(len(vectors)), [], 0.0
    for index, row in enumerate(vectors):
        signals = {}
        for name in DETECTORS:
            value = columns[name][index]
            known = bool(np.isfinite(value))
            signals[name] = Contribution(
                score=float(value) if known else None,
                missing_reason=None if known else "insufficient_history",
                model=ModelIdentity(name=name, version="realnet") if known else None,
                result_id=uuid5(ATTACK_NAMESPACE, f"{name}/{row.id}") if known else None,
                result=None,
            )
        recent = history.setdefault(row.host_id, [])
        if fusion.levels is None:
            raise ValueError("real-network evaluation needs a levelled fusion policy")
        horizon = row.window_end - fusion.levels.history_horizon
        recent[:] = [sample for sample in recent if sample.observed_at >= horizon]
        started = time.perf_counter()
        result = fuse(row, signals, fusion, score_history=recent)
        spent += time.perf_counter() - started
        finals[index] = result.final_anomaly_score
        levels.append(result.detection_level or "none")
        recent.append(
            ScoreSample(
                anomaly_id=result.id, observed_at=row.window_end, score=result.final_anomaly_score
            )
        )
    return finals, np.asarray(levels), 1000 * spent / max(len(vectors), 1)


def components(
    vectors: Sequence[EventFeatureVector],
    forest: IsolationForestModel,
    autoencoder: AutoencoderModel,
) -> dict[str, NDArray[np.float64]]:
    """IF, AE and statistical scores (NaN: statistical warm-up) via the real detectors."""
    scores = lab_eval.score_partition(
        vectors,
        forest,
        autoencoder,
        lab_eval.HostHistory(vectors),
        policy=lab_eval.default_policy(),
        statistics=lab_eval.default_statistics(),
    )
    return {name: getattr(scores, name) for name in DETECTORS}


def fit(
    rows: Sequence[EventFeatureVector], version: str
) -> tuple[IsolationForestModel, AutoencoderModel]:
    """IF (calibrated) and AE (reviewed-normal host) on ``rows``: 60/20/20 by time.

    Calendar coverage is waived: a few hours of capture cannot cover 7x24, and production
    training (which requires it) would rightly refuse this data.
    """
    first, last = rows[0].window_end, rows[-1].window_end
    span = last - first
    plan = SplitPlan(
        since=first - timedelta(seconds=1),
        train_until=first + span * 0.6,
        validation_until=first + span * 0.8,
        test_until=last + timedelta(seconds=1),
        embargo_seconds=300,
        require_calendar_coverage=False,
    )
    forest = train_if(rows, plan=plan, model_version=f"{version}-if", parameters=ForestParameters())
    autoencoder = train_ae(
        rows,
        plan=plan,
        model_version=f"{version}-ae",
        normal_policy=NormalDataPolicy(
            mode="reviewed_normal", host_ids=(HOST,), reason="owner capture, presumed benign"
        ),
        parameters=AEParameters(),
    )
    return forest.model, autoencoder.model


def measure(
    vectors: Sequence[EventFeatureVector],
    levels: NDArray[np.str_],
    finals: NDArray[np.float64],
    window: list[Attack],
    attack_ids: dict[UUID, str],
    tested: NDArray[np.bool_],
) -> dict[str, Any]:
    """Vector rates at medium+/high+ and per-attack incident detection and MTTD."""
    is_attack = np.asarray([v.event_id in attack_ids for v in vectors], dtype=np.bool_)
    inside = np.zeros(len(vectors), dtype=np.bool_)
    for attack in window:
        inside |= np.asarray(
            [attack.start <= v.window_end <= attack.end + MAX_AGGREGATION_WINDOW for v in vectors],
            dtype=np.bool_,
        )
    benign = tested & ~is_attack & ~inside
    malicious = tested & is_attack
    report: dict[str, Any] = {
        "benign_vectors": int(benign.sum()),
        "attack_vectors": int(malicious.sum()),
        "excluded_benign_inside_attack_windows": int((tested & ~is_attack & inside).sum()),
        "levels_benign": dict(Counter(levels[benign].tolist())),
    }
    for label, chosen in (("medium+", ALARM), ("high+", HIGH)):
        flagged = np.isin(levels, chosen)
        tp, fp = int((flagged & malicious).sum()), int((flagged & benign).sum())
        fn = int(malicious.sum()) - tp
        report[label] = {
            "recall": tp / max(tp + fn, 1),
            "fpr": fp / max(int(benign.sum()), 1),
            "precision": tp / max(tp + fp, 1),
            "f1": 2 * tp / max(2 * tp + fp + fn, 1),
        }
    flagged = np.isin(levels, ALARM)
    incidents = {}
    for attack in window:
        mine = (
            np.asarray([attack_ids.get(v.event_id) == attack.name for v in vectors], dtype=np.bool_)
            & tested
        )
        if not mine.any():
            continue
        hits = [v.window_end for v, hit in zip(vectors, flagged & mine, strict=True) if hit]
        incidents[attack.name] = {
            "vectors": int(mine.sum()),
            "detected": bool(hits),
            "highest_level": max(levels[mine].tolist(), key=["none", "low", *ALARM].index),
            "max_final": float(finals[mine].max()),
            "mttd_seconds": (min(hits) - attack.start).total_seconds() if hits else None,
        }
    report["incidents"] = incidents
    report["incidents_detected"] = (
        f"{sum(i['detected'] for i in incidents.values())}/{len(incidents)}"
    )
    return report


def main(argv: Sequence[str] | None = None) -> int:
    """Run the three experiments under fusion v3 and v4; write one JSON report."""
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--capture", type=Path, default=Path("omran/network_data.csv"))
    parser.add_argument(
        "--lab-models", type=Path, default=Path("ml/experiments/phase7r/cache/adis_lab_v2")
    )
    parser.add_argument(
        "--out", type=Path, default=Path("ml/experiments/real_network_20261027/report.json")
    )
    args = parser.parse_args(argv)
    benign = read_packets(args.capture)
    day2 = datetime(2026, 10, 12, tzinfo=UTC)
    second = min(p.timestamp_ns for p in benign if p.timestamp_ns >= _ns(day2))
    injected = attacks(datetime.fromtimestamp(second / 1e9, UTC))
    attack_ids: dict[UUID, str] = {}
    for attack in injected:
        for event in flows(attack.packets) if attack.packets else attack.events:
            attack_ids[event.event_id] = attack.name
    attack_packets = [packet for attack in injected for packet in attack.packets]
    events = lab_data.on_time(
        [*flows([*benign, *attack_packets]), *(e for a in injected for e in a.events)]
    )
    missing = set(attack_ids) - {e.event_id for e in events}
    if missing:
        raise RuntimeError("an injected attack flow merged with real traffic")
    report: dict[str, Any] = {
        "capture_packets": len(benign),
        "injected_packets": len(attack_packets),
        "events": len(events),
        "attack_events": dict(Counter(attack_ids.values())),
        "experiments": {},
    }
    for feature_set in ("1.0", "2.0"):
        vectors = list(lab_data.feature_vectors(events, feature_set_version=feature_set))
        oct12 = np.asarray([v.window_end >= day2 for v in vectors], dtype=np.bool_)
        plans: dict[str, tuple[Any, NDArray[np.bool_]]] = {}
        if feature_set == "2.0":
            forest = load_if(
                (args.lab_models / "forest.adis").read_bytes(), expected_version="p7r-lab-if-v2"
            )
            autoencoder = load_ae(
                (args.lab_models / "autoencoder.adis").read_bytes(),
                expected_version="p7r-lab-ae-v2",
            )
            plans["lab_models"] = ((forest, autoencoder), oct12)
        oct11 = [v for v in vectors if day2 - timedelta(days=1) <= v.window_end < day2]
        plans["cross_network"] = (fit(oct11, f"realnet-x{feature_set[0]}"), oct12)
        clean = [v for v in vectors if v.window_end >= day2 and v.event_id not in attack_ids]
        cut = clean[int(len(clean) * 0.6)].window_end
        before_cut = [v for v in clean if v.window_end < cut]
        later = np.asarray(
            [v.window_end >= cut + MAX_AGGREGATION_WINDOW for v in vectors], dtype=np.bool_
        )
        plans["same_session"] = (fit(before_cut, f"realnet-s{feature_set[0]}"), later)
        for name, ((forest_model, ae_model), tested) in plans.items():
            columns = components(vectors, forest_model, ae_model)
            for algorithm in ("weighted-mean-v3", "weighted-mean-v4"):
                finals, levels, mean_ms = fused(vectors, columns, policy(algorithm))
                window = [
                    a
                    for a in injected
                    if tested[
                        [i for i, v in enumerate(vectors) if attack_ids.get(v.event_id) == a.name]
                    ].any()
                ]
                result = measure(vectors, levels, finals, window, attack_ids, tested)
                result["fuse_ms_mean"] = mean_ms
                key = f"{name}/features-{feature_set}/{algorithm}"
                report["experiments"][key] = result
                print(key, result["incidents_detected"], json.dumps(result["medium+"]), flush=True)  # noqa: T201
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(report, indent=2, sort_keys=True, default=str) + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
