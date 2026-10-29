"""What the control worker reports about its host: interfaces, services, safe configuration.

Only an explicit allowlist of configuration keys is reported (switches and versions,
never URLs, tokens or keys), because the report is shown to every operator role.
"""

import asyncio
import ipaddress
import json
import platform
import sys
from pathlib import Path
from typing import Any, Final

from dotenv import dotenv_values

from apps.control_worker.settings import ControlWorkerSettings
from packages.control.contracts import SERVICES

REPORTED_CONFIGURATION: Final[tuple[str, ...]] = (
    "APP_ENV",
    "DRY_RUN",
    "RESPONSE_LAB_MODE",
    "RESPONSE_ENABLED_ACTIONS",
    "RESPONSE_AUTOMATIC_ACTIONS",
    "FUSION_ALGORITHM",
    "FEATURE_GENERATOR_FEATURE_SET",
    "DETECTOR_MODEL_NAME",
    "IMMUNE_DQN_ENABLED",
    "IMMUNE_MEMORY_CACHE_ENABLED",
)
INFRASTRUCTURE: Final[tuple[str, ...]] = ("kafka", "redis", "prometheus", "grafana")


async def _output(argv: list[str], *, cwd: Path, limit_seconds: float) -> tuple[int, str]:
    try:
        process = await asyncio.create_subprocess_exec(
            *argv,
            cwd=str(cwd),
            stdin=asyncio.subprocess.DEVNULL,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.DEVNULL,
        )
    except OSError:  # the tool is not installed (e.g. no Docker on this host)
        return -1, ""
    try:
        stdout, _ = await asyncio.wait_for(process.communicate(), timeout=limit_seconds)
    except TimeoutError:
        process.kill()
        await process.wait()
        return -1, ""
    return process.returncode or 0, stdout.decode("utf-8", errors="replace")


async def interfaces(settings: ControlWorkerSettings) -> dict[str, Any]:
    """``python -m apps.agent interfaces``: names, addresses, and whether capture works."""
    code, text = await _output(
        [sys.executable, "-m", "apps.agent", "interfaces"], cwd=settings.root, limit_seconds=60
    )
    lines = text.splitlines()
    start = next((index for index, line in enumerate(lines) if line.strip() == "{"), None)
    if code != 0 or start is None:
        return {"available": False, "error": "interface listing failed", "interfaces": []}
    try:
        listing = json.loads("\n".join(lines[start:]))
    except json.JSONDecodeError:
        return {"available": False, "error": "interface listing unreadable", "interfaces": []}
    return {
        "available": True,
        "capture_available": bool(listing.get("capture_available")),
        "local_network": _local_network(listing.get("local_network")),
        "interfaces": [
            {
                "name": str(item.get("name", "")),
                "description": str(item.get("description", "")),
                "addresses": [str(address) for address in item.get("addresses", [])],
            }
            for item in listing.get("interfaces", [])
        ][:64],
    }


def _local_network(value: object) -> dict[str, str] | None:
    """The default route's private network, re-validated (it is shown and reused as input)."""
    if not isinstance(value, dict):
        return None
    try:
        network = ipaddress.IPv4Network(str(value["cidr"]), strict=True)
        address = ipaddress.IPv4Address(str(value["address"]))
        gateway = ipaddress.IPv4Address(str(value["gateway"]))
    except (KeyError, ValueError):
        return None
    if not network.is_private or address not in network:
        return None
    return {
        "interface": str(value.get("interface", ""))[:256],
        "description": str(value.get("description", ""))[:256],
        "address": str(address),
        "gateway": str(gateway),
        "cidr": str(network),
    }


async def services(settings: ControlWorkerSettings) -> dict[str, Any]:
    """State of the pipeline and infrastructure containers of this compose project."""
    code, text = await _output(
        [
            settings.control_docker_bin,
            "compose",
            "-f",
            str(settings.compose_file),
            "--profile",
            "app",
            "ps",
            "--all",
            "--format",
            "json",
        ],
        cwd=settings.root,
        limit_seconds=30,
    )
    if code != 0:
        return {"available": False, "items": []}
    rows: list[dict[str, Any]] = []
    stripped = text.strip()
    if stripped.startswith("["):
        rows = json.loads(stripped)
    else:
        rows = [json.loads(line) for line in stripped.splitlines() if line.strip()]
    known = {row.get("Service"): row for row in rows}
    items = []
    for name in (*SERVICES, *INFRASTRUCTURE):
        row = known.get(name)
        items.append(
            {
                "service": name,
                "controllable": name in SERVICES,
                "state": row.get("State", "unknown") if row else "absent",
                "health": (row.get("Health") or None) if row else None,
                "status": row.get("Status", "") if row else "not created",
            }
        )
    return {"available": True, "items": items}


def configuration(settings: ControlWorkerSettings) -> dict[str, str | None]:
    """The allowlisted switches from ``.env``; unset keys use the code's defaults."""
    values = dotenv_values(settings.root / ".env")
    return {key: values.get(key) for key in REPORTED_CONFIGURATION}


def runtime() -> dict[str, str]:
    """The worker's own runtime."""
    return {
        "python": platform.python_version(),
        "platform": platform.platform(),
    }
