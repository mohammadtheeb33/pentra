"""The ADIS agent configuration that collects one network profile's telemetry.

A sensor is the existing endpoint agent (``python -m apps.agent run``) with exactly the
collectors of its profile enabled and simulation off. The same environment is used by
the control worker to start a sensor on its own host, and shown to the operator to run
the agent on another host. It never contains the ingest token: the worker adds its own,
and the generated file asks the operator for one.
"""

from collections.abc import Mapping
from ipaddress import ip_address
from typing import Any, Final

from pydantic import SecretStr, ValidationError

from packages.config import AgentSettings
from packages.control.contracts import (
    LiveCaptureSettings,
    LogFilesSettings,
    NetflowSettings,
    PcapSettings,
    SyslogSettings,
    WindowsLogsSettings,
    source_settings,
)

TOKEN_PLACEHOLDER: Final = "<ingest token for this agent from API_INGEST_TOKENS>"  # noqa: S105 - placeholder text, not a secret
_VALIDATION_TOKEN: Final = SecretStr("validation-only-token-not-used-for-anything")


def _loopback(listen: str) -> bool:
    host = listen.rsplit(":", 1)[0].strip("[]")
    return ip_address(host).is_loopback


def _flag(value: bool) -> str:
    return "true" if value else "false"


def agent_environment(
    *,
    name: str,
    source_kind: str,
    cidrs: list[str],
    settings: Mapping[str, Any],
    server_url: str,
    data_dir: str,
) -> dict[str, str]:
    """``AGENT_*`` variables (without ``AGENT_TOKEN``) for one profile.

    Raises:
        ValueError: The stored settings or the resulting agent configuration are invalid.
    """
    parsed = source_settings(source_kind, dict(settings))
    env: dict[str, str] = {
        "AGENT_SERVER_URL": server_url,
        "AGENT_NAME": name,
        "AGENT_DATA_DIR": data_dir,
        "AGENT_SIMULATE_AUTH_PER_MINUTE": "0",
        "AGENT_SIMULATE_FLOWS_PER_MINUTE": "0",
    }
    networks = ",".join(cidrs)
    match parsed:
        case LiveCaptureSettings():
            env |= {
                "AGENT_LIVE_CAPTURE_INTERFACE": parsed.interface,
                "AGENT_LIVE_CAPTURE_AUTHORIZED": "true",
                "AGENT_LIVE_CAPTURE_PROMISCUOUS": _flag(parsed.promiscuous),
                "AGENT_LIVE_CAPTURE_SNAPLEN": str(parsed.snaplen),
                "AGENT_FLOW_ALLOWED_NETWORKS": networks,
            }
        case NetflowSettings():
            env |= {
                "AGENT_NETFLOW_EXPORTERS": ",".join(parsed.exporters),
                "AGENT_NETFLOW_LISTEN": parsed.listen,
                "AGENT_NETFLOW_ALLOW_NON_LOOPBACK": _flag(not _loopback(parsed.listen)),
            }
            if parsed.goflow2_path:
                env["AGENT_NETFLOW_GOFLOW2_PATH"] = parsed.goflow2_path
            else:
                env["AGENT_NETFLOW_RECORDS_FILE"] = parsed.records_file
        case SyslogSettings():
            listens = [value for value in (parsed.udp_listen, parsed.tcp_listen) if value]
            env |= {
                "AGENT_SYSLOG_UDP_LISTEN": parsed.udp_listen,
                "AGENT_SYSLOG_TCP_LISTEN": parsed.tcp_listen,
                "AGENT_SYSLOG_ALLOWED_SENDERS": ",".join(parsed.allowed_senders),
                "AGENT_SYSLOG_ALLOW_NON_LOOPBACK": _flag(
                    any(not _loopback(listen) for listen in listens)
                ),
            }
        case PcapSettings():
            env |= {"AGENT_PCAP_FILES": ",".join(parsed.files)}
            if networks:
                env["AGENT_FLOW_ALLOWED_NETWORKS"] = networks
        case WindowsLogsSettings():
            env |= {
                "AGENT_WINDOWS_EVENTLOG_CHANNELS": ",".join(parsed.channels),
                "AGENT_WINDOWS_SECURITY_ENABLED": _flag(parsed.security_enabled),
                "AGENT_WINDOWS_EVENTLOG_BACKFILL_MINUTES": str(parsed.backfill_minutes),
            }
        case LogFilesSettings():
            env |= {
                "AGENT_LOG_FILES": ",".join(parsed.files),
                "AGENT_LOG_READ_FROM_START": _flag(parsed.read_from_start),
            }
    validate_agent_environment(env)
    return env


def validate_agent_environment(env: Mapping[str, str]) -> None:
    """Check ``env`` with the agent's own settings model, without reading ``.env``.

    Raises:
        ValueError: The agent would refuse this configuration.
    """
    values: dict[str, Any] = {key.lower(): value for key, value in env.items()}
    values["agent_token"] = _VALIDATION_TOKEN
    try:
        AgentSettings.model_validate(values)
    except ValidationError as error:
        detail = error.errors(include_url=False, include_input=False)[0]
        where = ".".join(str(part) for part in detail.get("loc", ())).upper()
        raise ValueError(f"agent configuration rejected: {where} {detail['msg']}") from None


def env_file(env: Mapping[str, str]) -> str:
    """A ``.env`` text for running the agent on another host (token left to the operator)."""
    lines = [
        "# ADIS sensor configuration generated by the operator console.",
        "# Run: python -m apps.agent run   (from an ADIS checkout with this file as .env)",
        f"AGENT_TOKEN={TOKEN_PLACEHOLDER}",
    ]
    lines += [f"{key}={value}" for key, value in env.items()]
    return "\n".join(lines) + "\n"
