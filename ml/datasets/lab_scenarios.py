"""Labelled lab traffic: benign host activity with injected attacks, and its ground truth.

``python -m ml.datasets.lab_scenarios generate`` writes ``events.jsonl`` (canonical events
for the ingestion API), ``labels.jsonl`` (ground truth for ``ml.datasets.labels``) and
``attacks.json`` (the injected attack windows). ``python -m ml.datasets.lab_scenarios post``
sends ``events.jsonl`` through the ingestion API. See docs/EXECUTION_ELIGIBILITY.md.

The labels are ground truth by construction: the attacks are the ones this module
injected. **They describe the lab, not production.** A calibration measured on them only
authorizes actions in the lab (``IMMUNE_CALIBRATION_ENVIRONMENT=lab``).

Labelling rule: an event is ``malicious`` when its host is under an injected attack at the
event's time, from the attack's first event until the longest feature window (5 minutes)
after its last; every vector computed then aggregates attack activity. Otherwise it is
``benign``. The events themselves carry no label (``metadata`` holds only
``simulated`` and the run id), so nothing in the telemetry can inform a detector.

Profiles: ``base`` (the default, ADIS-LAB-v1) is one random event a minute per host.
``operations`` adds, from a separate random stream (so the base traffic is unchanged),
the scheduled work of an ordinary site: every host is scraped by monitoring and ships
logs; lab-host-01 serves HTTPS to outside clients, -02 receives nightly database batches,
-03 rsyncs to the backup server every night, -04 deploys to internal hosts on weekdays and
restarts a service weekly, and -05 sees the morning shift sign in (with the odd typo).
Hosts beyond five repeat the roles. All of it is labelled benign.

Safety: every address is private (RFC 1918) or documentation (RFC 5737); nothing is sent
anywhere except, with ``post``, to the ingestion API you name.
"""

import argparse
import asyncio
import json
import os
import random
import sys
from collections.abc import Mapping, Sequence
from datetime import UTC, datetime, timedelta
from ipaddress import IPv4Address, IPv4Network
from pathlib import Path
from typing import Annotated, Final, Literal
from uuid import UUID, uuid5

import httpx2
from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    JsonValue,
    SerializerFunctionWrapHandler,
    model_serializer,
)

from packages.calibration import EventLabel, LabelValue
from packages.events.canonical import (
    AnyCanonicalEvent,
    AuthenticationEvent,
    NetworkFlowEvent,
    parse_canonical_event,
    serialize_canonical_event,
)
from packages.features import MAX_AGGREGATION_WINDOW

AttackKind = Literal["brute_force", "password_spray", "port_scan", "exfiltration"]
ATTACK_KINDS: Final[tuple[AttackKind, ...]] = (
    "brute_force",
    "password_spray",
    "port_scan",
    "exfiltration",
)
LAB_NAMESPACE: Final = UUID("7e2b9c41-0d5a-4f36-8b1e-3a6c9d2f4e70")
SOURCE_TYPE: Final = "lab_simulator"

_INTERNAL: Final = IPv4Network("10.20.0.0/16")
_ATTACKER_NETWORKS: Final = (
    IPv4Network("192.0.2.0/24"),
    IPv4Network("198.51.100.0/24"),
    IPv4Network("203.0.113.0/24"),
)
_SERVICE_PORTS: Final = (443, 80, 53, 22, 5432)
_SERVICE_WEIGHTS: Final = (0.45, 0.15, 0.2, 0.1, 0.1)
_USERS: Final = ("alice", "bob", "carol", "dave", "deploy", "backup")
_SPRAYED: Final = ("root", "admin", "test", "oracle", "ubuntu", "postgres", "guest", "user")

RunId = Annotated[str, Field(pattern=r"^[a-z0-9][a-z0-9._-]{0,63}$")]
Profile = Literal["base", "operations"]

_MONITOR: Final = IPv4Address("10.20.0.10")
_SIEM: Final = IPv4Address("10.20.0.11")
_SERVICE: Final = IPv4Address("10.20.0.40")
_BACKUP_SERVER: Final = IPv4Address("10.20.0.250")
_APPLICATIONS: Final = IPv4Network("10.20.3.0/24")
_WORKSTATIONS: Final = IPv4Network("10.20.2.0/24")
_DEPLOY_TARGETS: Final = IPv4Network("10.20.4.0/24")
_STAFF: Final = (
    "alice", "bob", "carol", "dave", "erik", "fatima", "george", "hana",
    "igor", "julia", "kofi", "lars", "maya", "noah",
)  # fmt: skip
_DEPLOY_TOOLS: Final = ("ansible-playbook", "ssh", "python3", "rsync", "systemctl", "git")
_ROLES: Final = ("web", "database", "file", "deployment", "jump")


class LabScenarioConfig(BaseModel):
    """One generated run. Every value is recorded in ``attacks.json``."""

    model_config = ConfigDict(frozen=True, extra="forbid")
    run_id: RunId
    start: datetime
    duration_minutes: Annotated[int, Field(ge=10, le=60 * 24 * 30)] = 360
    hosts: Annotated[int, Field(ge=1, le=200)] = 5
    benign_interval_seconds: Annotated[float, Field(ge=5, le=3_600)] = 60.0
    attacks: Annotated[int, Field(ge=0, le=10_000)] = 10
    attack_kinds: tuple[AttackKind, ...] = ATTACK_KINDS
    attack_free_minutes: Annotated[int, Field(ge=0)] = 0
    seed: int = 0
    profile: Profile = "base"

    @model_serializer(mode="wrap")
    def _serialize(self, handler: SerializerFunctionWrapHandler) -> dict[str, object]:
        # The base profile is left out, so configs recorded before profiles existed
        # (ADIS-LAB-v1's manifest) serialize exactly as they did.
        document: dict[str, object] = handler(self)
        if self.profile == "base":
            document.pop("profile", None)
        return document


class AttackWindow(BaseModel):
    """One injected attack."""

    model_config = ConfigDict(frozen=True, extra="forbid")
    host_id: str
    kind: AttackKind
    start: datetime
    end: datetime
    events: int


class GeneratedRun(BaseModel):
    """Events, their ground truth and the attacks behind it."""

    model_config = ConfigDict(frozen=True, extra="forbid", arbitrary_types_allowed=True)
    config: LabScenarioConfig
    events: tuple[AnyCanonicalEvent, ...]
    labels: tuple[EventLabel, ...]
    attacks: tuple[AttackWindow, ...]


def lab_host(index: int) -> str:
    """The host id of lab host ``index``."""
    return f"lab-host-{index:02d}"


def lab_agent_id(host_id: str) -> UUID:
    """The stable agent id of a lab host (the same in every run)."""
    return uuid5(LAB_NAMESPACE, f"agent/{host_id}")


class _Builder:
    def __init__(self, config: LabScenarioConfig) -> None:
        self.config = config
        self.rng = random.Random(config.seed)  # noqa: S311 - synthetic lab data
        self.sequence = 0
        self.events: list[AnyCanonicalEvent] = []

    def _id(self, host_id: str) -> UUID:
        self.sequence += 1
        return uuid5(LAB_NAMESPACE, f"{self.config.run_id}/{host_id}/{self.sequence}")

    def _common(self, host_id: str, at: datetime) -> dict[str, JsonValue]:
        return {
            "schema_version": "1.0",
            "event_id": str(self._id(host_id)),
            "timestamp": at.isoformat(),
            "source_type": SOURCE_TYPE,
            "source_name": f"lab-agent@{host_id}",
            "host_id": host_id,
            "agent_id": str(lab_agent_id(host_id)),
            "metadata": {"simulated": True, "lab_run": self.config.run_id},
        }

    def _address(self, network: IPv4Network) -> str:
        return str(network[self.rng.randrange(1, network.num_addresses - 1)])

    def _attacker(self) -> str:
        return self._address(self.rng.choice(_ATTACKER_NETWORKS))

    def login(
        self, host_id: str, at: datetime, *, success: bool, user: str, src: str
    ) -> AuthenticationEvent:
        event = parse_canonical_event(
            {
                **self._common(host_id, at),
                "category": "authentication",
                "event_type": "authentication.login",
                "username": user,
                "auth_method": "password",
                "success": success,
                **({} if success else {"failure_reason": "invalid_credentials"}),
                "src_ip": src,
                "src_port": self.rng.randrange(49_152, 65_536),
                "dst_ip": str(_host_address(host_id)),
                "dst_port": 22,
                "protocol": "tcp",
            }
        )
        assert isinstance(event, AuthenticationEvent)  # noqa: S101 - the document says so
        self.events.append(event)
        return event

    def flow(
        self,
        host_id: str,
        at: datetime,
        *,
        dst: str,
        dst_port: int,
        sent: int,
        received: int,
        src: str | None = None,
    ) -> NetworkFlowEvent:
        event = parse_canonical_event(
            {
                **self._common(host_id, at),
                "category": "network",
                "event_type": "network.flow",
                "src_ip": src or str(_host_address(host_id)),
                "dst_ip": dst,
                "src_port": self.rng.randrange(49_152, 65_536),
                "dst_port": dst_port,
                "protocol": "udp" if dst_port == 53 else "tcp",
                "bytes_sent": sent,
                "bytes_received": received,
            }
        )
        assert isinstance(event, NetworkFlowEvent)  # noqa: S101 - the document says so
        self.events.append(event)
        return event

    def benign(self, host_id: str, start: datetime, end: datetime) -> None:
        rng, at = self.rng, start
        while True:
            at += timedelta(seconds=rng.expovariate(1 / self.config.benign_interval_seconds))
            if at >= end:
                return
            roll = rng.random()
            if roll < 0.6:
                port = rng.choices(_SERVICE_PORTS, weights=_SERVICE_WEIGHTS)[0]
                self.flow(
                    host_id,
                    at,
                    dst=self._address(_INTERNAL),
                    dst_port=port,
                    sent=int(rng.lognormvariate(8, 1.2)),
                    received=int(rng.lognormvariate(10, 1.5)),
                )
            else:
                self.login(
                    host_id,
                    at,
                    success=roll < 0.93,  # a typo now and then
                    user=rng.choice(_USERS),
                    src=self._address(_INTERNAL),
                )

    def spawn(self, host_id: str, at: datetime, *, name: str) -> None:
        self.events.append(
            parse_canonical_event(
                {
                    **self._common(host_id, at),
                    "category": "process",
                    "event_type": "process.started",
                    "process_name": name,
                    "process_id": self.rng.randrange(1_000, 60_000),
                    "parent_process_id": 1,
                    "executable_path": f"/usr/bin/{name}",
                }
            )
        )

    def system(self, host_id: str, at: datetime, event_type: str) -> None:
        self.events.append(
            parse_canonical_event(
                {**self._common(host_id, at), "category": "system", "event_type": event_type}
            )
        )

    def operations(self, hosts: Sequence[str], start: datetime, end: datetime) -> None:
        """The ``operations`` profile's scheduled benign work (see the module docstring).

        It draws from its own random stream, so the base traffic and the attacks of a
        seed stay the same with or without it.
        """
        base, self.rng = self.rng, random.Random(f"{self.config.seed}/operations")  # noqa: S311
        try:
            for host in hosts:
                self._housekeeping(host, start, end)
                role = _ROLES[(int(host.rsplit("-", 1)[1]) - 1) % len(_ROLES)]
                day = start.replace(hour=0, minute=0, second=0, microsecond=0)
                while day < end:
                    self._role_day(host, role, day, start, end)
                    day += timedelta(days=1)
        finally:
            self.rng = base

    def _housekeeping(self, host: str, start: datetime, end: datetime) -> None:
        rng, me = self.rng, str(_host_address(host))
        at = start + timedelta(seconds=rng.uniform(0, 120))
        while at < end:  # monitoring scrape, inbound
            self.flow(
                host,
                at,
                src=str(_MONITOR),
                dst=me,
                dst_port=9100,
                sent=rng.randint(200, 400),
                received=rng.randint(8_000, 30_000),
            )
            at += timedelta(seconds=120 + rng.uniform(-5, 5))
        at = start + timedelta(seconds=rng.uniform(0, 300))
        while at < end:  # log shipping, outbound
            self.flow(
                host,
                at,
                dst=str(_SIEM),
                dst_port=514,
                sent=rng.randint(2_000, 20_000),
                received=rng.randint(0, 200),
            )
            at += timedelta(seconds=300 + rng.uniform(-10, 10))

    def _role_day(
        self, host: str, role: str, day: datetime, start: datetime, end: datetime
    ) -> None:
        rng, me = self.rng, str(_host_address(host))
        weekday = day.weekday() < 5

        def within(at: datetime) -> bool:
            return start <= at < end

        if role == "web":  # outside clients, busier by day
            at = day
            while at < day + timedelta(days=1):
                per_minute = 1.0 if 7 <= at.hour < 22 else 0.2
                at += timedelta(seconds=rng.expovariate(per_minute / 60))
                if within(at) and at < day + timedelta(days=1):
                    self.flow(
                        host,
                        at,
                        src=self._attacker(),
                        dst=me,
                        dst_port=443,
                        sent=rng.randint(500, 4_000),
                        received=int(rng.lognormvariate(10, 1.2)),
                    )
        elif role == "database":  # nightly batches from the application hosts
            begin = day + timedelta(hours=1, minutes=rng.uniform(0, 30))
            span = rng.uniform(600, 1_500)
            for _ in range(rng.randint(80, 200)):
                at = begin + timedelta(seconds=rng.uniform(0, span))
                if within(at):
                    self.flow(
                        host,
                        at,
                        src=self._address(_APPLICATIONS),
                        dst=me,
                        dst_port=5432,
                        sent=rng.randint(2_000, 8_000),
                        received=rng.randint(20_000, 60_000),
                    )
        elif role == "file":  # nightly rsync to the backup server
            at = day + timedelta(hours=2, minutes=rng.uniform(0, 60))
            parts = rng.randint(1, 3)
            total = rng.uniform(300e6, 2e9)
            for _ in range(parts):
                if within(at):
                    self.flow(
                        host,
                        at,
                        dst=str(_BACKUP_SERVER),
                        dst_port=873,
                        sent=int(total / parts),
                        received=rng.randint(20_000, 200_000),
                    )
                at += timedelta(seconds=rng.uniform(60, 300))
        elif role == "deployment":
            if weekday and rng.random() < 0.8:  # a deployment run
                begin = day + timedelta(hours=10, minutes=rng.uniform(-60, 60))
                span = rng.uniform(60, 180)
                targets = [self._address(_DEPLOY_TARGETS) for _ in range(rng.randint(5, 30))]
                for _ in range(rng.randint(20, 60)):
                    at = begin + timedelta(seconds=rng.uniform(0, span))
                    if within(at):
                        self.flow(
                            host,
                            at,
                            dst=rng.choice(targets),
                            dst_port=22 if rng.random() < 1 / 3 else 443,
                            sent=rng.randint(5_000, 50_000),
                            received=rng.randint(10_000, 100_000),
                        )
                for _ in range(rng.randint(3, 8)):
                    at = begin + timedelta(seconds=rng.uniform(0, span))
                    if within(at):
                        self.spawn(host, at, name=rng.choice(_DEPLOY_TOOLS))
            if day.weekday() == 2:  # the weekly service restart
                at = day + timedelta(hours=14, minutes=rng.uniform(-30, 30))
                if within(at):
                    self.system(host, at, "system.service_stopped")
                    self.system(host, at + timedelta(seconds=5), "system.service_started")
                    for _ in range(rng.randint(5, 15)):
                        moment = at + timedelta(seconds=rng.uniform(6, 40))
                        if within(moment):
                            self.flow(
                                host,
                                moment,
                                dst=str(_SERVICE),
                                dst_port=rng.choice((5432, 6379, 443)),
                                sent=rng.randint(500, 3_000),
                                received=rng.randint(2_000, 10_000),
                            )
        elif role == "jump" and weekday:  # the morning shift signs in
            begin = day + timedelta(hours=8, minutes=rng.uniform(-15, 15))
            span = rng.uniform(120, 240)
            for user in rng.sample(_STAFF, rng.randint(6, 12)):
                at = begin + timedelta(seconds=rng.uniform(0, span))
                source = self._address(_WORKSTATIONS)
                if rng.random() < 0.15 and within(at):  # a typo first
                    self.login(host, at, success=False, user=user, src=source)
                    at += timedelta(seconds=rng.uniform(3, 15))
                if within(at):
                    self.login(host, at, success=True, user=user, src=source)

    def attack(self, host_id: str, kind: AttackKind, start: datetime) -> AttackWindow:
        rng, before = self.rng, len(self.events)
        minutes = rng.uniform(2, 8)
        end = start + timedelta(minutes=minutes)
        span = (end - start).total_seconds()

        def moment() -> datetime:
            return start + timedelta(seconds=rng.uniform(0, span))

        if kind == "brute_force":
            sources = [self._attacker() for _ in range(rng.randint(1, 2))]
            user = rng.choice(("root", "admin"))
            for _ in range(int(minutes * rng.randint(20, 60))):
                self.login(host_id, moment(), success=False, user=user, src=rng.choice(sources))
        elif kind == "password_spray":
            for _ in range(rng.randint(15, 40)):
                source = self._attacker()
                for user in rng.sample(_SPRAYED, rng.randint(2, 4)):
                    self.login(host_id, moment(), success=False, user=user, src=source)
        elif kind == "port_scan":
            scanner = self._attacker()
            for port in rng.sample(range(1, 10_000), rng.randint(60, 250)):
                self.flow(
                    host_id,
                    moment(),
                    src=scanner,
                    dst=str(_host_address(host_id)),
                    dst_port=port,
                    sent=rng.randint(40, 120),
                    received=rng.randint(0, 80),
                )
        else:  # exfiltration
            target = self._attacker()
            for _ in range(rng.randint(3, 10)):
                self.flow(
                    host_id,
                    moment(),
                    dst=target,
                    dst_port=443,
                    sent=rng.randint(50_000_000, 500_000_000),
                    received=rng.randint(1_000, 50_000),
                )
        times = [event.timestamp for event in self.events[before:]]
        return AttackWindow(
            host_id=host_id,
            kind=kind,
            start=min(times),
            end=max(times),
            events=len(times),
        )


def _host_address(host_id: str) -> IPv4Address:
    index = int(host_id.rsplit("-", 1)[1])
    return _INTERNAL[256 + index]


def generate(config: LabScenarioConfig) -> GeneratedRun:
    """Generate a run deterministically from ``config`` (same config, same run)."""
    if config.start.tzinfo is None:
        raise ValueError("start must carry a time zone")
    builder = _Builder(config)
    start = config.start.astimezone(UTC)
    end = start + timedelta(minutes=config.duration_minutes)
    hosts = [lab_host(index) for index in range(1, config.hosts + 1)]
    for host in hosts:
        builder.benign(host, start, end)
    if config.profile == "operations":
        builder.operations(hosts, start, end)
    attacks: list[AttackWindow] = []
    earliest = start + timedelta(minutes=config.attack_free_minutes)
    latest = end - timedelta(minutes=10)
    busy: dict[str, list[tuple[datetime, datetime]]] = {host: [] for host in hosts}
    attempts = 0
    while len(attacks) < config.attacks and config.attack_kinds and earliest < latest:
        attempts += 1
        if attempts > config.attacks * 50:
            raise ValueError("too many attacks for the run's hosts and duration")
        host = builder.rng.choice(hosts)
        at = earliest + (latest - earliest) * builder.rng.random()
        # Attacks on one host keep their windows (plus the feature window) apart.
        margin = MAX_AGGREGATION_WINDOW + timedelta(minutes=10)
        if any(at - margin < until and at + margin > since for since, until in busy[host]):
            continue
        window = builder.attack(host, builder.rng.choice(config.attack_kinds), at)
        busy[host].append((window.start, window.end))
        attacks.append(window)
    events = sorted(builder.events, key=lambda event: (event.timestamp, str(event.event_id)))
    labels = tuple(_label(event, attacks, config.run_id) for event in events)
    return GeneratedRun(
        config=config,
        events=tuple(events),
        labels=labels,
        attacks=tuple(sorted(attacks, key=lambda item: item.start)),
    )


def _label(event: AnyCanonicalEvent, attacks: Sequence[AttackWindow], run_id: str) -> EventLabel:
    moment = min(event.timestamp, event.received_at)
    label: LabelValue
    scenario: str
    for attack in attacks:
        if (
            attack.host_id == event.host_id
            and attack.start <= moment <= attack.end + MAX_AGGREGATION_WINDOW
        ):
            label, scenario = "malicious", attack.kind
            break
    else:
        label, scenario = "benign", "benign"
    assert event.host_id is not None  # noqa: S101 - every lab event names its host
    return EventLabel(
        event_id=event.event_id,
        host_id=event.host_id,
        label=label,
        scenario=scenario,
        source="lab_scenario",
        source_ref=run_id,
    )


def write_run(run: GeneratedRun, directory: Path) -> None:
    """Write ``events.jsonl``, ``labels.jsonl`` and ``attacks.json`` (never overwritten)."""
    directory.mkdir(parents=True, exist_ok=True)
    targets = [directory / name for name in ("events.jsonl", "labels.jsonl", "attacks.json")]
    if any(path.exists() for path in targets):
        raise FileExistsError("the output directory already holds a run")
    with targets[0].open("x", encoding="utf-8") as events:
        for event in run.events:
            events.write(serialize_canonical_event(event).decode() + "\n")
    with targets[1].open("x", encoding="utf-8") as labels:
        for label in run.labels:
            labels.write(label.model_dump_json() + "\n")
    targets[2].write_text(
        json.dumps(
            {
                "config": run.config.model_dump(mode="json"),
                "attacks": [attack.model_dump(mode="json") for attack in run.attacks],
                "events": len(run.events),
                "malicious_labels": sum(label.label == "malicious" for label in run.labels),
            },
            indent=2,
        ),
        encoding="utf-8",
    )


def parse_tokens(raw: str) -> str | dict[str, str]:
    """A single token, or ``host=token[,host=token...]`` for one bound token per host."""
    if "=" not in raw.split(",", 1)[0]:
        return raw.strip()
    tokens: dict[str, str] = {}
    for entry in raw.split(","):
        host, _, token = entry.strip().partition("=")
        if not host or not token:
            raise ValueError("tokens must be host=token pairs")
        tokens[host] = token
    return tokens


async def post_events(
    documents: Sequence[Mapping[str, JsonValue]],
    *,
    url: str,
    tokens: str | Mapping[str, str],
    batch_size: int = 200,
    client: httpx2.AsyncClient | None = None,
    max_attempts: int = 10,
) -> int:
    """Send ``documents`` to ``POST {url}/api/v1/events/batch``; returns events accepted.

    Events are grouped by host when a token per host is given. ``503`` and ``429`` are
    retried with backoff; any rejected event aborts with an error.
    """
    groups: dict[str, list[Mapping[str, JsonValue]]] = {}
    for document in documents:
        host = str(document.get("host_id"))
        key = host if isinstance(tokens, Mapping) else "*"
        groups.setdefault(key, []).append(document)
    owned = client is None
    http = client or httpx2.AsyncClient(timeout=30)
    accepted = 0
    try:
        for key, items in groups.items():
            token = tokens[key] if isinstance(tokens, Mapping) else tokens
            headers = {"Authorization": f"Bearer {token}"}
            for first in range(0, len(items), batch_size):
                body = {"events": list(items[first : first + batch_size])}
                accepted += await _post(
                    http, f"{url.rstrip('/')}/api/v1/events/batch", body, headers, max_attempts
                )
    finally:
        if owned:
            await http.aclose()
    return accepted


async def _post(
    http: httpx2.AsyncClient,
    endpoint: str,
    body: Mapping[str, object],
    headers: Mapping[str, str],
    max_attempts: int,
) -> int:
    for attempt in range(1, max_attempts + 1):
        response = await http.post(endpoint, json=body, headers=dict(headers))
        if response.status_code in (429, 503) and attempt < max_attempts:
            await asyncio.sleep(min(30.0, float(response.headers.get("Retry-After", 2**attempt))))
            continue
        if response.status_code != 202:
            raise RuntimeError(f"the API answered {response.status_code}")
        result = response.json()
        if result.get("rejected_count"):
            raise RuntimeError(f"the API rejected {result['rejected_count']} events")
        return int(result["accepted_count"])
    raise RuntimeError("the API stayed unavailable")


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    commands = parser.add_subparsers(dest="command", required=True)
    generate_command = commands.add_parser("generate", help="Write a labelled lab run")
    generate_command.add_argument("--out", type=Path, required=True)
    generate_command.add_argument("--run-id", required=True)
    generate_command.add_argument("--start", required=True, help="ISO 8601 with a time zone")
    generate_command.add_argument("--duration-minutes", type=int, default=360)
    generate_command.add_argument("--hosts", type=int, default=5)
    generate_command.add_argument("--benign-interval-seconds", type=float, default=60.0)
    generate_command.add_argument("--attacks", type=int, default=10)
    generate_command.add_argument("--attack-free-minutes", type=int, default=0)
    generate_command.add_argument("--seed", type=int, default=0)
    post_command = commands.add_parser("post", help="Send events.jsonl to the ingestion API")
    post_command.add_argument("events", type=Path)
    post_command.add_argument("--url", required=True)
    post_command.add_argument(
        "--token-env",
        default="LAB_INGEST_TOKENS",
        help="Variable holding one token, or host=token pairs (never pass tokens as arguments)",
    )
    post_command.add_argument("--batch-size", type=int, default=200)
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """Run a subcommand; exit code 0 on success, 2 on error."""
    args = _parser().parse_args(argv)
    try:
        if args.command == "generate":
            config = LabScenarioConfig(
                run_id=args.run_id,
                start=datetime.fromisoformat(args.start),
                duration_minutes=args.duration_minutes,
                hosts=args.hosts,
                benign_interval_seconds=args.benign_interval_seconds,
                attacks=args.attacks,
                attack_free_minutes=args.attack_free_minutes,
                seed=args.seed,
            )
            run = generate(config)
            write_run(run, args.out)
            print(json.dumps({"events": len(run.events), "attacks": len(run.attacks)}))  # noqa: T201
            return 0
        raw = os.environ.get(args.token_env, "")
        if not raw.strip():
            raise ValueError(f"{args.token_env} is not set")
        documents = [
            json.loads(line)
            for line in args.events.read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]
        accepted = asyncio.run(
            post_events(
                documents, url=args.url, tokens=parse_tokens(raw), batch_size=args.batch_size
            )
        )
        print(json.dumps({"accepted": accepted}))  # noqa: T201
        return 0
    except (ValueError, OSError, RuntimeError, httpx2.HTTPError) as error:
        print(f"error: {type(error).__name__}: {error}", file=sys.stderr)  # noqa: T201
        return 2


if __name__ == "__main__":
    sys.exit(main())
