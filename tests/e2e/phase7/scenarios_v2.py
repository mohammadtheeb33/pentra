"""Simulation set v2: fresh scenarios for the ADIS-P7-002 re-evaluation (frozen, read once).

Written and hashed in ``docs/PHASE_7_REMEDIATION_PLAN.md`` before feature set 2.0, the
lab's operational profiles or any v2 model existed. None of these scenarios may be used to
design features, generate training data or choose a threshold; the frozen candidate plays
them through the live pipeline and its observations are reported as they are.

Every scenario plays on its own lab host (61 to 79), all defensive and synthetic:
documentation addresses stand for the outside world, 10.0.0.0/8 for the lab network.

- ``attack``: expected to be detected (a threat at the frozen cut-off).
- ``benign_in_profile``: an operation of a kind the lab v2 profiles include (new
  instances, other hosts, other parameters); expected *not* to be flagged.
- ``benign_out_of_profile``: legitimate activity of a kind the lab never shows; reported
  without a bar (an anomaly detector is expected to flag what it has never seen).
"""

import random
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any, Final, Literal

from ml.datasets.lab_scenarios import lab_host
from tests.e2e.phase7.scenarios import address, flow, login, spawn, spread, system

Kind = Literal["attack", "benign_in_profile", "benign_out_of_profile"]
Builder = Callable[[str, datetime], list[dict[str, Any]]]


@dataclass(frozen=True)
class Scenario:
    """One scenario on its own lab host."""

    id: str
    kind: Kind
    host_index: int
    description: str
    build: Builder

    @property
    def host(self) -> str:
        """The lab host the scenario plays on."""
        return lab_host(self.host_index)

    @property
    def expected_detected(self) -> bool | None:
        """Attacks should be detected, in-profile operations not; out-of-profile: no bar."""
        return {"attack": True, "benign_in_profile": False}.get(self.kind)


# ----------------------------------------------------------------------------- attacks


def _slow_brute_force(host: str, start: datetime) -> list[dict[str, Any]]:
    me = address(61)
    return [
        login(host, at, user="admin", success=False, src="203.0.113.91", dst=me)
        for at in spread(start, 45, 300)
    ]


def _credential_stuffing(host: str, start: datetime) -> list[dict[str, Any]]:
    me, users = address(62), ("j.smith", "m.garcia")
    times = iter(spread(start, 40, 240))
    events = [
        login(host, next(times), user=user, success=False, src=f"198.51.100.{60 + source}", dst=me)
        for source in range(20)
        for user in users
    ]
    events[-1]["success"] = True  # one stolen pair works
    events[-1].pop("failure_reason", None)
    return events


def _lateral_movement(host: str, start: datetime) -> list[dict[str, Any]]:
    me = address(63)
    return [
        flow(
            host,
            at,
            src=me,
            dst=f"10.20.6.{1 + index}",
            port=445 if index % 2 else 135,
            sent=420,
            received=180,
        )
        for index, at in enumerate(spread(start, 40, 150))
    ]


def _external_scan(host: str, start: datetime) -> list[dict[str, Any]]:
    me, ports = address(64), random.Random(64).sample(range(1, 65_536), 60)
    return [
        flow(host, at, src="192.0.2.140", dst=me, port=port, sent=40, received=0)
        for port, at in zip(ports, spread(start, 60, 60), strict=True)
    ]


def _bulk_exfiltration(host: str, start: datetime) -> list[dict[str, Any]]:
    me = address(65)
    return [
        flow(host, at, src=me, dst="203.0.113.240", port=443, sent=400_000_000, received=6_000)
        for at in spread(start, 3, 240)
    ]


def _internal_outbound_scan(host: str, start: datetime) -> list[dict[str, Any]]:
    me, ports = address(66), random.Random(66).sample(range(1, 10_000), 100)
    return [
        flow(host, at, src=me, dst="10.20.7.15", port=port, sent=60, received=0)
        for port, at in zip(ports, spread(start, 100, 120), strict=True)
    ]


def _c2_beacon(host: str, start: datetime) -> list[dict[str, Any]]:
    me = address(67)
    return [
        flow(host, at, src=me, dst="198.51.100.77", port=4444, sent=310, received=1_200)
        for at in spread(start, 30, 300)
    ]


def _tooling_burst(host: str, start: datetime) -> list[dict[str, Any]]:
    tools = ("nc", "socat", "chisel", "mimikatz", "procdump", "rclone", "7z", "certutil")
    return [
        spawn(host, at, name=f"{tools[index % len(tools)]}-{index}", pid=31_000 + index)
        for index, at in enumerate(spread(start, 25, 30))
    ]


# ------------------------------------------------------------- benign, in profile


def _shift_logins(host: str, start: datetime) -> list[dict[str, Any]]:
    me = address(69)
    users = ("erin", "frank", "grace", "heidi", "ivan", "judy", "ken", "lena", "mike", "nina")
    events = [
        login(host, at, user=user, success=True, src=f"10.20.2.{40 + index}", dst=me)
        for index, (user, at) in enumerate(zip(users, spread(start, 10, 180), strict=True))
    ]
    typo = start + timedelta(seconds=35)
    events += [
        login(host, typo, user="grace", success=False, src="10.20.2.42", dst=me),
        login(
            host, typo + timedelta(seconds=50), user="ken", success=False, src="10.20.2.46", dst=me
        ),
    ]
    return events


def _backup(host: str, start: datetime) -> list[dict[str, Any]]:
    me = address(70)
    return [
        flow(host, start, src=me, dst="10.20.0.251", port=873, sent=600_000_000, received=90_000),
        flow(
            host,
            start + timedelta(seconds=150),
            src=me,
            dst="10.20.0.251",
            port=873,
            sent=600_000_000,
            received=90_000,
        ),
    ]


def _deployment(host: str, start: datetime) -> list[dict[str, Any]]:
    me = address(71)
    events = [
        flow(
            host,
            at,
            src=me,
            dst=f"10.20.4.{50 + index % 8}",
            port=22 if index % 3 == 0 else 443,
            sent=15_000,
            received=40_000,
        )
        for index, at in enumerate(spread(start, 25, 90))
    ]
    events += [
        spawn(host, at, name=name, pid=41_000 + index)
        for index, (name, at) in enumerate(
            zip(
                ("ansible-playbook", "ssh", "python3", "systemctl", "rsync"),
                spread(start, 5, 60),
                strict=True,
            )
        )
    ]
    return events


def _database_batch(host: str, start: datetime) -> list[dict[str, Any]]:
    me = address(72)
    return [
        flow(
            host,
            at,
            src=me,
            dst=f"10.20.3.{20 + index % 5}",
            port=5432,
            sent=6_000,
            received=45_000,
        )
        for index, at in enumerate(spread(start, 150, 240))
    ]


def _service_restart(host: str, start: datetime) -> list[dict[str, Any]]:
    me = address(73)
    events = [
        system(host, start, "system.service_stopped"),
        system(host, start + timedelta(seconds=6), "system.service_started"),
    ]
    events += [
        flow(host, at, src=me, dst="10.20.0.30", port=6379, sent=1_500, received=7_000)
        for at in spread(start + timedelta(seconds=7), 15, 30)
    ]
    return events


# ---------------------------------------------------------- benign, out of profile


def _os_update(host: str, start: datetime) -> list[dict[str, Any]]:
    me = address(75)
    return [
        flow(host, at, src=me, dst="10.20.0.60", port=80, sent=30_000, received=75_000_000)
        for at in spread(start, 4, 200)
    ]


def _admin_rdp(host: str, start: datetime) -> list[dict[str, Any]]:
    me = address(76)
    return [
        flow(host, at, src=me, dst="10.20.8.12", port=3389, sent=2_500_000, received=9_000_000)
        for at in spread(start, 4, 240)
    ]


def _authorized_scanner(host: str, start: datetime) -> list[dict[str, Any]]:
    me, ports = address(77), random.Random(77).sample(range(1, 10_000), 200)
    return [
        flow(host, at, src="10.20.0.5", dst=me, port=port, sent=60, received=40)
        for port, at in zip(ports, spread(start, 200, 180), strict=True)
    ]


SCENARIOS_V2: Final = (
    Scenario(
        "A-01", "attack", 61, "slow SSH brute force from outside (45 in 5 min)", _slow_brute_force
    ),
    Scenario(
        "A-02",
        "attack",
        62,
        "credential stuffing, 20 outside sources, one success",
        _credential_stuffing,
    ),
    Scenario(
        "A-03", "attack", 63, "lateral movement to 40 internal hosts on 445/135", _lateral_movement
    ),
    Scenario("A-04", "attack", 64, "outside scan of 60 ports of the host", _external_scan),
    Scenario("A-05", "attack", 65, "1.2 GB uploaded to an outside address", _bulk_exfiltration),
    Scenario(
        "A-06",
        "attack",
        66,
        "the host scans 100 ports of an internal server",
        _internal_outbound_scan,
    ),
    Scenario("A-07", "attack", 67, "beacon to an outside address every 10 s", _c2_beacon),
    Scenario("A-08", "attack", 68, "25 attacker tools started in 30 s", _tooling_burst),
    Scenario("N-01", "benign_in_profile", 69, "shift start: 10 logins, 2 typos", _shift_logins),
    Scenario("N-02", "benign_in_profile", 70, "nightly 1.2 GB rsync to the backup server", _backup),
    Scenario("N-03", "benign_in_profile", 71, "deployment run to 8 internal hosts", _deployment),
    Scenario(
        "N-04", "benign_in_profile", 72, "database batch job, 150 connections", _database_batch
    ),
    Scenario(
        "N-05", "benign_in_profile", 73, "service restart and cache reconnections", _service_restart
    ),
    Scenario("O-01", "benign_out_of_profile", 75, "OS update download (300 MB)", _os_update),
    Scenario("O-02", "benign_out_of_profile", 76, "administrator RDP session", _admin_rdp),
    Scenario(
        "O-03",
        "benign_out_of_profile",
        77,
        "authorized internal vulnerability scan",
        _authorized_scanner,
    ),
)
DURATION_V2: Final = timedelta(seconds=300)
