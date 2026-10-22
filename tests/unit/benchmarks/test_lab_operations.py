"""The lab generator's ``operations`` profile (ADIS-LAB-v2's benign scheduled work)."""

from datetime import UTC, datetime
from ipaddress import ip_address

import pytest

from ml.datasets.benchmarks.lab import on_time
from ml.datasets.lab_scenarios import GeneratedRun, LabScenarioConfig, generate
from packages.events.canonical import (
    AuthenticationEvent,
    NetworkFlowEvent,
    ProcessEvent,
    serialize_canonical_event,
)
from packages.features.functions import is_external

START = datetime(2026, 7, 6, tzinfo=UTC)  # a Monday
CONFIG = LabScenarioConfig(
    run_id="ops-test",
    start=START,
    duration_minutes=3 * 24 * 60,  # Monday to Wednesday
    hosts=5,
    attacks=6,
    seed=11,
    profile="operations",
)


@pytest.fixture(scope="module")
def runs() -> tuple[GeneratedRun, GeneratedRun]:
    return generate(CONFIG.model_copy(update={"profile": "base"})), generate(CONFIG)


def test_the_base_profile_serializes_as_before_profiles_existed() -> None:
    base = CONFIG.model_copy(update={"profile": "base"})
    assert "profile" not in base.model_dump_json()
    assert '"profile":"operations"' in CONFIG.model_dump_json()
    assert LabScenarioConfig.model_validate_json(base.model_dump_json()) == base
    assert LabScenarioConfig.model_validate_json(CONFIG.model_dump_json()) == CONFIG


def test_operations_leave_the_base_traffic_and_the_attacks_unchanged(
    runs: tuple[GeneratedRun, GeneratedRun],
) -> None:
    base, operations = runs
    attack_hosts = {(a.host_id, a.start, a.end, a.kind) for a in base.attacks}
    assert attack_hosts == {(a.host_id, a.start, a.end, a.kind) for a in operations.attacks}
    # Replayed on time: the generator stamps a random trace id and the generation time.
    benign = {
        serialize_canonical_event(event)
        for event, label in zip(on_time(base.events), base.labels, strict=True)
        if label.label == "benign"
    }
    everything = {serialize_canonical_event(event) for event in on_time(operations.events)}
    assert benign <= everything
    assert len(operations.events) > 1.5 * len(base.events)


def test_every_role_does_its_work(runs: tuple[GeneratedRun, GeneratedRun]) -> None:
    _, run = runs
    flows = [e for e in run.events if isinstance(e, NetworkFlowEvent)]

    def on(host: str, port: int) -> list[NetworkFlowEvent]:
        return [f for f in flows if f.host_id == host and f.dst_port == port]

    for index in range(1, 6):
        host = f"lab-host-{index:02d}"
        assert on(host, 9100)  # monitoring everywhere
        assert on(host, 514)  # log shipping everywhere
    web = on("lab-host-01", 443)
    assert any(is_external(f.src_ip) for f in web)
    assert all(f.dst_ip == ip_address("10.20.1.1") for f in web if is_external(f.src_ip))
    assert len(on("lab-host-02", 5432)) >= 3 * 80  # three nightly batches
    rsync = on("lab-host-03", 873)
    assert rsync
    assert all(f.dst_ip == ip_address("10.20.0.250") for f in rsync)
    assert all(1 <= f.timestamp.hour <= 4 for f in rsync)
    assert sum(f.bytes_sent or 0 for f in rsync) >= 3 * 300e6
    assert any(isinstance(e, ProcessEvent) and e.host_id == "lab-host-04" for e in run.events)
    restarts = [e for e in run.events if e.event_type.startswith("system.service")]
    assert {e.host_id for e in restarts} == {"lab-host-04"}  # Wednesday
    shift = [
        e
        for e in run.events
        if isinstance(e, AuthenticationEvent)
        and e.host_id == "lab-host-05"
        and e.success
        and e.username not in ("alice", "bob", "carol", "dave", "deploy", "backup")
    ]
    assert shift
    assert all(7 <= e.timestamp.hour <= 8 for e in shift)


def test_operations_are_benign_outside_the_attack_windows(
    runs: tuple[GeneratedRun, GeneratedRun],
) -> None:
    _, run = runs
    windows = [(a.host_id, a.start, a.end) for a in run.attacks]
    for event, label in zip(run.events, run.labels, strict=True):
        inside = any(
            host == event.host_id and start <= event.timestamp <= end
            for host, start, end in windows
        )
        if not inside and label.label == "malicious":
            # only the 5-minute tail after an attack may label later events malicious
            assert any(host == event.host_id and end < event.timestamp for host, _, end in windows)


def test_the_profile_is_deterministic() -> None:
    first, second = generate(CONFIG), generate(CONFIG)
    assert [serialize_canonical_event(e) for e in on_time(first.events)] == [
        serialize_canonical_event(e) for e in on_time(second.events)
    ]
