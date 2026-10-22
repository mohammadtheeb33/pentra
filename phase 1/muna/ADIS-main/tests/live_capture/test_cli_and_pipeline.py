"""Command line safeguards, configuration, and the simulated live pipeline into Kafka."""

import json
import time
from pathlib import Path

import pytest

from adis.collectors.livecapture import __main__ as cli
from adis.collectors.livecapture.collector import LiveFlowCollector
from adis.collectors.livecapture.config import LiveCaptureConfig, load_live_config
from adis.collectors.livecapture.interfaces import InterfaceInfo
from adis.collectors.livecapture.source import CaptureStats

from .conftest import INTERFACE, SENSOR, FakeSource, meta

REPO_CONFIG = Path(__file__).resolve().parents[2] / "config" / "live_capture.toml"
LAB = InterfaceInfo(9, "Ethernet 2", "VirtualBox Host-Only Ethernet Adapter", ("192.0.2.10",))


class InstantSource:
    """Stands in for ScapyLiveSource in CLI tests: two packets, then silence (real time)."""

    created: list["InstantSource"] = []

    def __init__(self, interface, **options):
        self.interface = interface
        self.options = options
        self.stats = CaptureStats()
        self.error = None
        self.snaplen_applied = True
        self.packets = [meta(0.0), meta(0.01)]
        InstantSource.created.append(self)

    def start(self):
        pass

    def stop(self):
        pass

    def get(self, timeout):
        if self.packets:
            self.stats.ip_packets += 1
            return self.packets.pop(0)
        time.sleep(min(timeout, 0.02))
        return None


@pytest.fixture
def fake_machine(monkeypatch):
    """A computer with one lab interface on which capture is possible."""
    InstantSource.created.clear()
    monkeypatch.setattr(cli, "list_interfaces", lambda: [LAB])
    monkeypatch.setattr(cli, "capture_available", lambda: (True, "Npcap is available."))
    monkeypatch.setattr(cli, "ScapyLiveSource", InstantSource)


def run(*argv):
    return cli.main(["--config", str(REPO_CONFIG), *argv])


def test_shipped_config_matches_the_defaults_and_is_safe():
    config = load_live_config(REPO_CONFIG)

    assert config == LiveCaptureConfig()
    assert config.promiscuous is False
    assert config.local_traffic_only is True
    assert config.snaplen == 160


def test_default_duration_cannot_exceed_the_maximum():
    with pytest.raises(ValueError):
        LiveCaptureConfig(default_duration_seconds=7200, max_duration_seconds=3600)


def test_listing_interfaces_reports_capture_availability(capsys):
    assert run("--list-interfaces") == 0

    output = capsys.readouterr().out
    assert "Live capture available:" in output


def test_an_interface_must_be_chosen(fake_machine):
    assert run("--yes") == cli.EXIT_USAGE
    assert InstantSource.created == []


def test_unknown_interface_is_refused(fake_machine):
    assert run("--interface", "Ethernet", "--yes") == cli.EXIT_USAGE


def test_interface_outside_the_allow_list_is_refused(fake_machine, tmp_path):
    config = tmp_path / "live.toml"
    config.write_text('allowed_interfaces = ["Wi-Fi 3"]\n', encoding="utf-8")

    assert cli.main(["--config", str(config), "--interface", "Ethernet 2", "--yes"]) == 2


def test_promiscuous_mode_needs_authorized_networks(fake_machine):
    assert run("--interface", "Ethernet 2", "--promiscuous", "--yes") == cli.EXIT_USAGE


def test_duration_is_bounded(fake_machine):
    assert run("--interface", "Ethernet 2", "--duration", "99999", "--yes") == cli.EXIT_USAGE


def test_missing_npcap_is_reported_without_installing_anything(monkeypatch, caplog):
    monkeypatch.setattr(cli, "list_interfaces", lambda: [LAB])
    monkeypatch.setattr(cli, "capture_available", lambda: (False, "Npcap is not installed."))

    assert run("--interface", "Ethernet 2", "--yes") == cli.EXIT_NO_CAPTURE
    assert "Npcap is not installed" in caplog.text


def test_confirmation_is_required(fake_machine, capsys):
    assert run("--interface", "Ethernet 2") == cli.EXIT_USAGE  # pytest's stdin is not a terminal

    assert "promiscuous OFF" in capsys.readouterr().out
    assert InstantSource.created == []


def test_typed_confirmation_must_be_exactly_yes():
    def asked(answer):
        return cli.confirm("plan", False, ask=lambda _: answer, interactive=lambda: True)

    assert asked("YES") is True
    assert asked("yes") is False
    assert asked("") is False


def test_confirmed_dry_run_captures_and_prints_flows(fake_machine, tmp_path, capsys):
    status = tmp_path / "status.json"

    code = run("--interface", "Ethernet 2", "--duration", "1.5", "--yes", "--dry-run",
               "--sensor", SENSOR, "--status-file", str(status))

    assert code == 0
    (source,) = InstantSource.created
    assert source.options["promiscuous"] is False
    assert source.options["local_addresses"] == {"192.0.2.10", "127.0.0.1", "::1"}
    assert "host 192.0.2.10" in source.options["capture_filter"]
    assert "not tcp port 9092" in source.options["capture_filter"]
    printed = capsys.readouterr().out
    assert "About to capture network packet HEADERS" in printed
    event = json.loads(printed[printed.index("{"): printed.rindex("}") + 1])
    assert event["source"] == "live_capture"
    assert event["metadata"]["capture_interface"] == "Ethernet 2"
    assert json.loads(status.read_text(encoding="utf-8"))["state"] == "stopped"


def test_promiscuous_lab_capture_is_limited_to_the_named_networks(fake_machine, capsys, tmp_path):
    code = run("--interface", "Ethernet 2", "--promiscuous", "--allow-network", "192.0.2.0/24",
               "--duration", "0.5", "--yes", "--dry-run",
               "--status-file", str(tmp_path / "status.json"))

    assert code == 0
    (source,) = InstantSource.created
    assert source.options["promiscuous"] is True
    assert source.options["local_addresses"] is None
    assert "(net 192.0.2.0/24)" in source.options["capture_filter"]
    assert "promiscuous ON" in capsys.readouterr().out


def test_simulated_live_flows_reach_kafka_network_flows(clock, gateway_send, fake_kafka, tmp_path):
    source = FakeSource(clock, [(0.1, meta(0.1)), (0.2, meta(0.2, sport=50001))])
    collector = LiveFlowCollector(
        LiveCaptureConfig(),
        source,
        gateway_send(),
        sensor=SENSOR,
        interface_name=INTERFACE,
        status_file=None,
        clock=clock,
        wall_ns=clock.wall_ns,
        sleep=clock.sleep,
    )

    summary = collector.run(duration=5)

    assert summary.delivered == 2
    assert {record.topic for record in fake_kafka.records} == {"network_flows"}
    stored = [record.json() for record in fake_kafka.records]
    assert {event["source"] for event in stored} == {"live_capture"}
    assert {event["metadata"]["flow_source"] for event in stored} == {"pcap_derived"}
