"""The Phase 1 demo network (infrastructure/demo/compose.yaml, scripts/demo_network.py).

The compose checks resolve the file with ``docker compose config`` and are skipped where
Docker is not installed; they only read the configuration and never start a container.
"""

import importlib.util
import json
import subprocess
from pathlib import Path
from types import ModuleType
from typing import Any, Final

import pytest

from apps.agent.settings import AgentServiceSettings

REPO: Final = Path(__file__).resolve().parents[3]
DEMO: Final = REPO / "infrastructure/demo"
LAB_NETWORKS: Final = {"office", "servers"}
DUMMY_ENV: Final = {
    "DEMO_DB_PASSWORD": "test-db-password",
    "DEMO_AGENT_TOKEN": "test-agent-token-0123456789abcdef",
    "DEMO_GRAFANA_PASSWORD": "test-grafana-password",
}


def _script() -> ModuleType:
    spec = importlib.util.spec_from_file_location("demo_network", REPO / "scripts/demo_network.py")
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.fixture(scope="module")
def compose(tmp_path_factory: pytest.TempPathFactory) -> dict[str, Any]:
    """The resolved demo compose project, with throwaway secrets."""
    env_file = tmp_path_factory.mktemp("demo") / "demo.env"
    env_file.write_text("".join(f"{k}={v}\n" for k, v in DUMMY_ENV.items()), encoding="utf-8")
    try:
        result = subprocess.run(  # noqa: S603 - fixed command
            [  # noqa: S607 - docker from PATH
                "docker",
                "compose",
                "-f",
                str(DEMO / "compose.yaml"),
                "--env-file",
                str(env_file),
                "config",
                "--format",
                "json",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
    except OSError:
        pytest.skip("docker is not installed")
    if result.returncode != 0:
        pytest.skip(f"docker compose is unavailable: {result.stderr.strip()[:200]}")
    resolved: dict[str, Any] = json.loads(result.stdout)
    return resolved


def test_published_ports_bind_to_loopback_only(compose: dict[str, Any]) -> None:
    for name, service in compose["services"].items():
        for port in service.get("ports", []):
            assert port.get("host_ip") == "127.0.0.1", name


def test_no_service_is_privileged_or_shares_the_host_namespaces(
    compose: dict[str, Any],
) -> None:
    for name, service in compose["services"].items():
        assert not service.get("privileged", False), name
        assert service.get("network_mode", "") != "host", name
        assert service.get("pid") != "host", name


def test_simulated_hosts_sit_on_one_lab_segment_only(compose: dict[str, Any]) -> None:
    for name in ("ws-alice", "ws-bob", "ws-guest", "dns", "intranet", "ssh"):
        networks = set(compose["services"][name]["networks"])
        assert len(networks) == 1, name
        assert networks <= LAB_NETWORKS, name


def test_the_agent_is_the_gateway_sensor(compose: dict[str, Any]) -> None:
    agent = compose["services"]["agent"]
    router = compose["services"]["router"]
    assert agent["network_mode"] == "service:router"
    assert set(router["networks"]) == {"office", "servers", "soc"}
    assert agent["cap_add"] == ["NET_RAW", "NET_ADMIN"]
    assert agent["cap_drop"] == ["ALL"]


def test_the_agent_configuration_passes_the_collector_safeguards(
    compose: dict[str, Any],
) -> None:
    environment = compose["services"]["agent"]["environment"]
    settings = AgentServiceSettings(
        _env_file=None,
        **{key.lower(): value for key, value in environment.items()},
    )
    assert settings.agent_live_capture_interface == "lan-servers"
    assert settings.agent_live_capture_promiscuous
    assert set(settings.agent_flow_allowed_networks.split(",")) == {
        "10.66.10.0/24",
        "10.66.20.0/24",
    }


def test_the_gateway_forwards_only_between_the_lab_segments() -> None:
    router = (DEMO / "scripts/router.sh").read_text(encoding="utf-8")
    assert "iptables -P FORWARD DROP" in router
    accepts = [line for line in router.splitlines() if "-j ACCEPT" in line]
    assert len(accepts) == 2
    assert all('"$OFFICE"' in line and '"$SERVERS"' in line for line in accepts)


def test_every_simulated_host_routes_through_the_gateway() -> None:
    for script in ("workstation.sh", "suspicious.sh"):
        text = (DEMO / "scripts" / script).read_text(encoding="utf-8")
        assert "ip route replace default via 10.66.10.254" in text, script
    for script in ("web.sh", "dns.sh"):
        text = (DEMO / "scripts" / script).read_text(encoding="utf-8")
        assert "ip route replace default via 10.66.20.254" in text, script
    sshd = (DEMO / "sshd/entrypoint.sh").read_text(encoding="utf-8")
    assert "ip route replace default via 10.66.20.254" in sshd


def test_the_misbehaving_host_targets_only_lab_servers() -> None:
    text = (DEMO / "scripts/suspicious.sh").read_text(encoding="utf-8")
    servers = next(line for line in text.splitlines() if line.startswith("SERVERS="))
    assert all(address.startswith("10.66.20.") for address in servers[9:-1].split())


def test_the_dns_server_has_no_upstream() -> None:
    config = (DEMO / "config/dnsmasq.conf").read_text(encoding="utf-8").splitlines()
    assert "no-resolv" in config
    assert not [line for line in config if line.startswith("server=")]


def test_secrets_are_created_once_and_kept(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    script = _script()
    monkeypatch.setattr(script, "DEMO_DIR", tmp_path / ".adis-demo")
    monkeypatch.setattr(script, "DEMO_ENV", tmp_path / ".adis-demo/demo.env")
    monkeypatch.setattr(script, "CAPTURES", tmp_path / ".adis-demo/captures")
    first = script._demo_secrets()
    second = script._demo_secrets()
    assert first == second
    assert set(first) == set(DUMMY_ENV)
    assert all(len(value) >= 24 for value in first.values())
    assert (tmp_path / ".adis-demo/captures").is_dir()


def test_compose_commands_use_the_demo_project_and_env_file() -> None:
    script = _script()
    command = script._compose("ps")
    assert command[:2] == ["docker", "compose"]
    assert command[command.index("-f") + 1] == str(script.COMPOSE_FILE)
    assert command[command.index("--env-file") + 1] == str(script.DEMO_ENV)
    assert command[-1] == "ps"
