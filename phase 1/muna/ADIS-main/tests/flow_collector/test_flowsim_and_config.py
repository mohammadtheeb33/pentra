"""Synthetic export encoders, the simulator's safety rules, and collector configuration."""

import argparse
import struct
from pathlib import Path

import pytest
from pydantic import ValidationError

from adis.collectors.base_config import read_toml
from adis.collectors.flowcollector import __main__ as collector_cli
from adis.collectors.flowcollector.config import FlowCollectorConfig, ListenConfig
from adis.collectors.flowcollector.goflow2 import command_line, parse_metrics
from adis.flowsim import scenario
from adis.flowsim.__main__ import main as simulate
from adis.flowsim.__main__ import parse_target
from adis.flowsim.encode import (
    REVERSE_PEN,
    FieldSpec,
    V5Record,
    data_set,
    ipfix_message,
    ipfix_template_set,
    netflow_v5,
)

from .conftest import ROOT


def test_netflow_v5_layout():
    packet = netflow_v5(
        [V5Record("10.0.0.1", "10.0.0.2", 6, 3, 300, 1000, 2000, 1234, 80)] * 2,
        sys_uptime_ms=5000, unix_secs=1_791_643_000, flow_sequence=42, sampling_interval=100,
    )  # fmt: skip

    version, count, _, _, _, sequence, _, _, sampling = struct.unpack("!HHIIIIBBH", packet[:24])
    assert (len(packet), version, count, sequence, sampling & 0x3FFF) == (120, 5, 2, 42, 100)


def test_ipfix_message_lengths_padding_and_enterprise_fields():
    fields = [FieldSpec(8, 4), FieldSpec(1, 8, REVERSE_PEN)]
    message = ipfix_message(
        [ipfix_template_set({256: fields}), data_set(256, fields, [("10.0.0.1", 5)])],
        export_time=1_791_643_000, sequence=7, domain_id=3,
    )  # fmt: skip

    assert struct.unpack("!HH", message[:4]) == (10, len(message))
    template = message[16:]
    assert struct.unpack("!HH", template[:4])[0] == 2
    assert struct.unpack("!H", template[12:14])[0] == 1 | 0x8000  # enterprise bit
    assert struct.unpack("!I", template[16:20])[0] == REVERSE_PEN
    data = template[struct.unpack("!H", template[2:4])[0]:]
    assert struct.unpack("!H", data[2:4])[0] % 4 == 0


def test_scenario_uses_loopback_exporters_only():
    normal = scenario.build(1_791_643_000)
    with_edge_cases = scenario.build(1_791_643_000, edge_cases=True)

    assert (len(normal), len(with_edge_cases)) == (7, 15)
    allowed = {*scenario.EXPORTERS, scenario.UNAUTHORIZED_SOURCE}
    assert {p.source for p in with_edge_cases} <= allowed
    assert all(p.source.startswith("127.") for p in with_edge_cases)


@pytest.mark.parametrize("target", ["192.168.1.10:2055", "10.0.0.1:2055", "0.0.0.0:2055"])
def test_simulator_refuses_non_loopback_targets(target):
    with pytest.raises(argparse.ArgumentTypeError):
        parse_target(target)
    with pytest.raises(SystemExit):
        simulate(["--collector", target])


def test_shipped_configuration_matches_the_defaults_apart_from_exporters():
    shipped = FlowCollectorConfig.model_validate(read_toml(ROOT / "config" / "flow_collector.toml"))

    assert shipped.model_dump(exclude={"exporters"}) == FlowCollectorConfig().model_dump(
        exclude={"exporters"}
    )
    assert [e.id for e in shipped.exporters] == [
        "lab-edge-router", "lab-core-switch", "lab-branch-firewall", "lab-access-router",
    ]  # fmt: skip


@pytest.mark.parametrize(
    "listen",
    [
        {"address": "0.0.0.0"},
        {"address": "::", "allow_non_loopback": True},
        {"address": "192.168.56.1"},
    ],
)
def test_collector_never_listens_everywhere_or_off_loopback_without_approval(listen):
    with pytest.raises(ValidationError):
        ListenConfig.model_validate(listen)


def test_approved_management_interface_is_accepted():
    listen = ListenConfig.model_validate({"address": "192.168.56.1", "allow_non_loopback": True})
    assert str(listen.address) == "192.168.56.1"


@pytest.mark.parametrize(
    "data",
    [
        {"goflow2": {"metrics_address": "0.0.0.0:8080"}},
        {"goflow2": {"metrics_address": ":8080"}},
        {"gateway_url": "http://127.0.0.1:8010/somewhere-else"},
        {"exporters": [{"id": "a", "address": "10.0.0.1"}, {"id": "a", "address": "10.0.0.2"}]},
        {"exporters": [{"id": "a", "address": "10.0.0.1"}, {"id": "b", "address": "10.0.0.1"}]},
        {"exporters": [{"id": "Not A Name!", "address": "10.0.0.1"}]},
    ],
)
def test_unsafe_or_inconsistent_configuration_is_refused(data):
    with pytest.raises(ValidationError):
        FlowCollectorConfig.model_validate(data)


def test_goflow2_is_started_with_explicit_local_addresses():
    config = FlowCollectorConfig.model_validate(
        {"listen": {"sflow_port": 6343}, "goflow2": {"workers": 1}}
    )

    command = command_line(config.goflow2, config.listen, Path("C:/adis"))

    listen = command[command.index("-listen") + 1]
    assert listen == (
        "netflow://127.0.0.1:2055?workers=1&queue_size=100000,"
        "sflow://127.0.0.1:6343?workers=1&queue_size=100000"
    )
    assert command[command.index("-addr") + 1] == "127.0.0.1:18080"
    assert command[command.index("-format") + 1] == "json"
    assert Path(command[0]).name == "goflow2-2.2.7-windows-amd64.exe"


def test_ipv6_listen_address_is_bracketed():
    config = FlowCollectorConfig.model_validate({"listen": {"address": "::1"}})
    listen = command_line(config.goflow2, config.listen, Path("."))[2]
    assert listen.startswith("netflow://[::1]:2055?")


def test_goflow2_metrics_are_read_per_exporter():
    text = "\n".join([
        '# HELP goflow2_flow_traffic_packets_total x',
        'goflow2_flow_traffic_packets_total{local_ip="127.0.0.1",local_port="2055",'
        'remote_ip="127.0.0.11",type="NetFlow"} 6',
        'goflow2_flow_dropped_packets_total{local_ip="127.0.0.1",local_port="2055",'
        'remote_ip="127.0.0.11"} 2',
        'goflow2_flow_process_nf_errors_total{error="template",router="127.0.0.11"} 1',
        'goflow2_flow_decoder_error_total{name="netflow",router="127.0.0.11"} 1',
    ])  # fmt: skip

    metrics = parse_metrics(text)

    assert metrics["per_exporter"]["127.0.0.11"] == {
        "decoder_errors": 1, "packets_dropped": 2, "packets_received": 6, "processing_errors": 1,
    }  # fmt: skip
    assert metrics["processing_errors_by_type"] == {"template": 1}


def test_collector_refuses_to_start_without_exporters(tmp_path, capsys):
    config = tmp_path / "empty.toml"
    config.write_text('gateway_url = "http://127.0.0.1:8010/api/security-event"\n')

    assert collector_cli.main(["--config", str(config)]) == collector_cli.EXIT_USAGE


def test_print_command_shows_the_goflow2_command(capsys):
    assert collector_cli.main(["--print-command"]) == 0
    assert "-listen netflow://127.0.0.1:2055" in capsys.readouterr().out
