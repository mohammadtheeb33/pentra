"""Sensor configurations are exactly what the agent itself accepts, and carry no token."""

import pytest

from packages.control.sensors import TOKEN_PLACEHOLDER, agent_environment, env_file

SERVER = "http://127.0.0.1:8000"


def environment(
    source_kind: str, settings: dict[str, object], cidrs: list[str] | None = None
) -> dict[str, str]:
    return agent_environment(
        name="lab-net",
        source_kind=source_kind,
        cidrs=cidrs if cidrs is not None else ["192.168.56.0/24"],
        settings={**settings, "deployment": "this_host"},
        server_url=SERVER,
        data_dir="/var/lib/adis/lab-net",
    )


def test_live_capture_is_authorized_and_scoped_to_the_listed_networks() -> None:
    env = environment(
        "live_capture", {"interface": "Ethernet", "promiscuous": False, "snaplen": 160}
    )
    assert env["AGENT_LIVE_CAPTURE_INTERFACE"] == "Ethernet"
    assert env["AGENT_LIVE_CAPTURE_AUTHORIZED"] == "true"
    assert env["AGENT_FLOW_ALLOWED_NETWORKS"] == "192.168.56.0/24"
    assert env["AGENT_SIMULATE_FLOWS_PER_MINUTE"] == "0"
    assert "AGENT_TOKEN" not in env


def test_listeners_open_beyond_loopback_only_when_configured_so() -> None:
    netflow = environment(
        "netflow",
        {
            "exporters": ["edge=192.168.56.1"],
            "listen": "192.168.56.10:2055",
            "records_file": "f.json",
        },
    )
    assert netflow["AGENT_NETFLOW_ALLOW_NON_LOOPBACK"] == "true"
    assert netflow["AGENT_NETFLOW_RECORDS_FILE"] == "f.json"
    with pytest.raises(ValueError, match=r"never 0\.0\.0\.0"):
        environment(
            "netflow",
            {"exporters": ["edge=192.168.56.1"], "listen": "0.0.0.0:2055", "records_file": "f"},
        )
    syslog = environment(
        "syslog", {"udp_listen": "127.0.0.1:5514", "allowed_senders": ["127.0.0.0/8"]}
    )
    assert syslog["AGENT_SYSLOG_ALLOW_NON_LOOPBACK"] == "false"
    assert syslog["AGENT_SYSLOG_ALLOWED_SENDERS"] == "127.0.0.0/8"


def test_files_and_windows_logs_map_to_their_collectors() -> None:
    pcap = environment("pcap", {"files": ["a.pcap", "b.pcapng"]})
    assert pcap["AGENT_PCAP_FILES"] == "a.pcap,b.pcapng"
    logs = environment("log_files", {"files": ["app.log"], "read_from_start": True})
    assert logs["AGENT_LOG_READ_FROM_START"] == "true"
    windows = environment(
        "windows_logs", {"channels": ["System"], "security_enabled": True, "backfill_minutes": 30}
    )
    assert windows["AGENT_WINDOWS_EVENTLOG_CHANNELS"] == "System"
    assert windows["AGENT_WINDOWS_SECURITY_ENABLED"] == "true"


def test_the_agent_rejects_what_the_profile_would_otherwise_allow() -> None:
    with pytest.raises(ValueError, match="AGENT_NAME"):
        agent_environment(
            name="bad name!",
            source_kind="pcap",
            cidrs=[],
            settings={"files": ["a.pcap"]},
            server_url=SERVER,
            data_dir="d",
        )


def test_the_generated_file_asks_for_a_token_instead_of_containing_one() -> None:
    text = env_file(environment("pcap", {"files": ["a.pcap"]}))
    assert f"AGENT_TOKEN={TOKEN_PLACEHOLDER}" in text
    assert "AGENT_PCAP_FILES=a.pcap" in text
