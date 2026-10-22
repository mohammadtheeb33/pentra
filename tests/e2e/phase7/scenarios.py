"""Safe attack-simulation scenarios and benign controls (docs/PHASE_7_EVALUATION_PLAN.md §7).

Synthetic telemetry only. Every address is private (RFC 1918) or documentation
(RFC 5737); nothing is sent anywhere but the in-process ingestion API. No payload exists:
events describe connections, logins and process starts. The scenario a host plays is
known to the test only; the telemetry carries ``simulated`` and a run id, never a label.

S-08 replays labelled CICIDS-2017 port-scan flows: destination ports and byte counts
come from the dataset; addresses, protocol (TCP) and clock are assigned by the replay,
because that edition of the dataset has none of them.
"""

import os
import random
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timedelta
from ipaddress import IPv4Address
from pathlib import Path
from typing import Any, Final, Literal
from uuid import uuid4

from ml.datasets.lab_scenarios import lab_agent_id, lab_host

RUN: Final = "p7-sim"
Kind = Literal["attack", "benign"]
Builder = Callable[[str, datetime], list[dict[str, Any]]]


def address(index: int) -> str:
    """The lab address of lab host ``index`` (as ``ml.datasets.lab_scenarios`` assigns)."""
    return str(IPv4Address("10.20.1.0") + index)


def _base(host: str, at: datetime) -> dict[str, Any]:
    return {
        "schema_version": "1.0",
        "event_id": str(uuid4()),
        "timestamp": at.isoformat(),
        "source_type": "lab_simulator",
        "source_name": f"lab-agent@{host}",
        "host_id": host,
        "agent_id": str(lab_agent_id(host)),
        "metadata": {"simulated": True, "lab_run": RUN},
    }


def login(
    host: str, at: datetime, *, user: str, success: bool, src: str, dst: str
) -> dict[str, Any]:
    """An SSH password login attempt on the host."""
    return {
        **_base(host, at),
        "category": "authentication",
        "event_type": "authentication.login",
        "username": user,
        "auth_method": "password",
        "success": success,
        **({} if success else {"failure_reason": "invalid_credentials"}),
        "src_ip": src,
        "src_port": 50_000 + at.second * 100 + at.microsecond % 100,
        "dst_ip": dst,
        "dst_port": 22,
        "protocol": "tcp",
    }


def flow(
    host: str, at: datetime, *, src: str, dst: str, port: int, sent: int, received: int
) -> dict[str, Any]:
    """A TCP flow observed on the host."""
    return {
        **_base(host, at),
        "category": "network",
        "event_type": "network.flow",
        "src_ip": src,
        "dst_ip": dst,
        "src_port": 49_152 + (at.microsecond % 16_000),
        "dst_port": port,
        "protocol": "tcp",
        "bytes_sent": sent,
        "bytes_received": received,
    }


def spawn(host: str, at: datetime, *, name: str, pid: int) -> dict[str, Any]:
    """A process start on the host."""
    return {
        **_base(host, at),
        "category": "process",
        "event_type": "process.started",
        "process_name": name,
        "process_id": pid,
        "parent_process_id": 1,
        "executable_path": f"/tmp/{name}",  # noqa: S108 - a synthetic path string, no file
    }


def system(host: str, at: datetime, event_type: str) -> dict[str, Any]:
    """A system event (service lifecycle)."""
    return {**_base(host, at), "category": "system", "event_type": event_type}


def spread(start: datetime, count: int, seconds: float) -> list[datetime]:
    """``count`` instants evenly over ``seconds`` from ``start``."""
    step = seconds / max(count, 1)
    return [start + timedelta(seconds=step * index) for index in range(count)]


@dataclass(frozen=True)
class Scenario:
    """One scenario on its own lab host."""

    id: str
    kind: Kind
    host_index: int
    description: str
    expected_detected: bool
    build: Builder

    @property
    def host(self) -> str:
        """The lab host the scenario plays on."""
        return lab_host(self.host_index)


def _brute_force(host: str, start: datetime) -> list[dict[str, Any]]:
    me = address(31)
    return [
        login(host, at, user="root", success=False, src="203.0.113.50", dst=me)
        for at in spread(start, 150, 150)
    ]


def _spray(host: str, start: datetime) -> list[dict[str, Any]]:
    me, users = address(32), ("root", "admin", "oracle")
    times = iter(spread(start, 90, 180))
    return [
        login(host, next(times), user=user, success=False, src=f"198.51.100.{10 + source}", dst=me)
        for source in range(30)
        for user in users
    ]


def _fan_out(host: str, start: datetime) -> list[dict[str, Any]]:
    me = address(33)
    return [
        flow(host, at, src=me, dst=f"10.20.5.{1 + index}", port=445, sent=300, received=120)
        for index, at in enumerate(spread(start, 80, 120))
    ]


def _port_scan(host: str, start: datetime) -> list[dict[str, Any]]:
    me, ports = address(34), random.Random(34).sample(range(1, 10_000), 150)
    return [
        flow(host, at, src="203.0.113.77", dst=me, port=port, sent=60, received=0)
        for port, at in zip(ports, spread(start, 150, 90), strict=True)
    ]


def _process_burst(host: str, start: datetime) -> list[dict[str, Any]]:
    return [
        spawn(host, at, name=f"stage{index:02d}", pid=20_000 + index)
        for index, at in enumerate(spread(start, 40, 60))
    ]


def _exfiltration(host: str, start: datetime) -> list[dict[str, Any]]:
    me = address(36)
    sizes = (210_000_000, 260_000_000, 390_000_000, 300_000_000, 240_000_000, 350_000_000)
    return [
        flow(host, at, src=me, dst="198.51.100.200", port=443, sent=size, received=4_000)
        for size, at in zip(sizes, spread(start, 6, 180), strict=True)
    ]


def _unusual_services(host: str, start: datetime) -> list[dict[str, Any]]:
    me, ports = address(37), (3389, 5900, 23, 21, 6379)
    return [
        flow(host, at, src=me, dst="10.20.9.9", port=ports[index % 5], sent=900, received=2_000)
        for index, at in enumerate(spread(start, 25, 120))
    ]


DATASETS_VARIABLE: Final = "ADIS_PUBLIC_DATASETS_DIR"
_PORTSCAN_FILE: Final = "cicids2017/Friday-WorkingHours-Afternoon-PortScan.pcap_ISCX.csv"


def cicids_portscan_rows(limit: int = 200) -> list[tuple[int, int, int]] | None:
    """(destination port, forward bytes, backward bytes) of the first PortScan rows."""
    root = os.environ.get(DATASETS_VARIABLE, "").strip()
    path = Path(root) / _PORTSCAN_FILE if root else None
    if path is None or not path.is_file():
        return None
    rows: list[tuple[int, int, int]] = []
    with path.open(encoding="utf-8") as handle:
        next(handle)
        for line in handle:
            fields = line.rstrip("\n").split(",")
            if fields[-1].strip() != "PortScan":
                continue
            rows.append((int(float(fields[0])), int(float(fields[4])), int(float(fields[5]))))
            if len(rows) == limit:
                break
    return rows


def _cicids_replay(host: str, start: datetime) -> list[dict[str, Any]]:
    rows = cicids_portscan_rows()
    if rows is None:
        return []
    me = address(38)
    return [
        flow(host, at, src="192.0.2.66", dst=me, port=port, sent=sent, received=received)
        for (port, sent, received), at in zip(rows, spread(start, len(rows), 80), strict=True)
    ]


def _login_burst(host: str, start: datetime) -> list[dict[str, Any]]:
    me = address(39)
    users = ("alice", "bob", "carol", "dave", "deploy", "backup", "alice", "bob")
    return [
        login(host, at, user=user, success=True, src=f"10.20.2.{11 + index}", dst=me)
        for index, (user, at) in enumerate(zip(users, spread(start, 8, 120), strict=True))
    ]


def _service_restart(host: str, start: datetime) -> list[dict[str, Any]]:
    me = address(40)
    events = [
        system(host, start, "system.service_stopped"),
        system(host, start + timedelta(seconds=4), "system.service_started"),
    ]
    for index, at in enumerate(spread(start + timedelta(seconds=5), 12, 25)):
        port = 5432 if index % 2 else 443
        events.append(
            flow(host, at, src=me, dst="10.20.0.20", port=port, sent=2_000, received=9_000)
        )
    return events


def _backup(host: str, start: datetime) -> list[dict[str, Any]]:
    me = address(41)
    return [
        flow(host, start, src=me, dst="10.20.0.250", port=22, sent=1_500, received=3_000),
        flow(
            host,
            start + timedelta(seconds=20),
            src=me,
            dst="10.20.0.250",
            port=22,
            sent=2_000_000_000,
            received=40_000,
        ),
        flow(
            host,
            start + timedelta(seconds=200),
            src=me,
            dst="10.20.0.250",
            port=22,
            sent=800,
            received=900,
        ),
    ]


def _deployment(host: str, start: datetime) -> list[dict[str, Any]]:
    me = address(42)
    return [
        flow(
            host,
            at,
            src=me,
            dst=f"10.20.4.{1 + index % 30}",
            port=443,
            sent=20_000,
            received=60_000,
        )
        for index, at in enumerate(spread(start, 60, 120))
    ]


def _workload(host: str, start: datetime) -> list[dict[str, Any]]:
    me = address(43)
    return [
        flow(
            host,
            at,
            src=me,
            dst=f"10.20.3.{1 + index % 10}",
            port=5432,
            sent=4_000,
            received=30_000,
        )
        for index, at in enumerate(spread(start, 200, 300))
    ]


SCENARIOS: Final = (
    Scenario(
        "S-01",
        "attack",
        31,
        "repeated failed logins against root (brute force)",
        True,
        _brute_force,
    ),
    Scenario(
        "S-02",
        "attack",
        32,
        "failed logins for many accounts from many sources (spray)",
        True,
        _spray,
    ),
    Scenario(
        "S-03", "attack", 33, "connection fan-out to 80 internal hosts on 445", True, _fan_out
    ),
    Scenario("S-04", "attack", 34, "one source probes 150 ports of the host", True, _port_scan),
    Scenario("S-05", "attack", 35, "burst of 40 distinct process starts", True, _process_burst),
    Scenario(
        "S-06", "attack", 36, "1.75 GB to an external documentation address", True, _exfiltration
    ),
    Scenario(
        "S-07", "attack", 37, "connections to services the host never uses", True, _unusual_services
    ),
    Scenario("S-08", "attack", 38, "replayed CICIDS-2017 port-scan flows", True, _cicids_replay),
    Scenario("B-01", "benign", 39, "shift-start burst of successful logins", False, _login_burst),
    Scenario("B-02", "benign", 40, "service restart and reconnections", False, _service_restart),
    Scenario(
        "B-03", "benign", 41, "nightly 2 GB backup to the internal backup host", False, _backup
    ),
    Scenario(
        "B-04",
        "benign",
        42,
        "deployment: 60 connections to 30 internal hosts on 443",
        False,
        _deployment,
    ),
    Scenario(
        "B-05",
        "benign",
        43,
        "sustained database workload (40 connections a minute)",
        False,
        _workload,
    ),
)
DURATION: Final = timedelta(seconds=300)
"""Every scenario fits in five minutes."""
