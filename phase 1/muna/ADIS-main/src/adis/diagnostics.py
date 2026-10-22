"""adis-doctor: check what the Phase 1 pipeline needs and report what is missing.

Read-only: it changes nothing, installs nothing and asks for no extra rights.

    .\\.venv\\Scripts\\adis-doctor.exe
    .\\.venv\\Scripts\\adis-doctor.exe --gateway-url http://127.0.0.1:8010/api/security-event
"""

import argparse
import asyncio
import json
import os
import sys
import urllib.error
import urllib.request
from collections.abc import Sequence
from dataclasses import dataclass
from importlib import metadata
from pathlib import Path
from urllib.parse import urlsplit

OK, INFO, WARN, FAIL = "OK", "INFO", "WARN", "FAIL"
REPO_ROOT = Path(__file__).resolve().parents[2]
PACKAGES = ["fastapi", "uvicorn", "pydantic", "pydantic-settings", "aiokafka", "scapy"]


@dataclass(frozen=True)
class Check:
    status: str
    name: str
    detail: str

    def __str__(self) -> str:
        return f"[{self.status:^4}] {self.name}: {self.detail}"


def check_python() -> Check:
    version = ".".join(map(str, sys.version_info[:3]))
    status = OK if sys.version_info >= (3, 11) else FAIL
    return Check(status, "Python", f"{version} at {sys.executable}")


def check_packages() -> list[Check]:
    names = PACKAGES + (["pywin32"] if sys.platform == "win32" else [])
    checks = []
    for name in names:
        try:
            checks.append(Check(OK, f"package {name}", metadata.version(name)))
        except metadata.PackageNotFoundError:
            hint = 'missing: run .\\.venv\\Scripts\\python.exe -m pip install -e ".[dev]"'
            checks.append(Check(FAIL, f"package {name}", hint))
    return checks


def check_configs(root: Path) -> list[Check]:
    from adis.collectors.livecapture.config import load_live_config
    from adis.collectors.pcap.config import load_pcap_config
    from adis.collectors.windows_auth.config import load_auth_config
    from adis.collectors.windows_eventlog.config import load_config
    from adis.common.config import Settings

    checks = []
    try:
        settings = Settings()
        checks.append(
            Check(
                OK,
                "gateway settings",
                f"port {settings.port}, Kafka {'on' if settings.kafka_enabled else 'off'} at "
                f"{settings.kafka_bootstrap_servers}",
            )
        )
    except Exception as exc:
        checks.append(Check(FAIL, "gateway settings (ADIS_* / .env)", str(exc).splitlines()[0]))
    for file_name, loader in (
        ("windows_eventlog.toml", load_config),
        ("windows_auth.toml", load_auth_config),
        ("pcap.toml", load_pcap_config),
        ("live_capture.toml", load_live_config),
    ):
        path = root / "config" / file_name
        if not path.is_file():
            checks.append(Check(WARN, f"config/{file_name}", "not found; defaults are used"))
            continue
        try:
            loader(path)
            checks.append(Check(OK, f"config/{file_name}", "valid"))
        except Exception as exc:
            checks.append(Check(FAIL, f"config/{file_name}", str(exc).splitlines()[0]))
    return checks


def _get_json(url: str) -> tuple[int, dict]:
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(url, timeout=5) as response:
            return response.status, json.loads(response.read() or b"{}")
    except urllib.error.HTTPError as exc:
        return exc.code, json.loads(exc.read() or b"{}")


def check_gateway(gateway_url: str) -> list[Check]:
    parts = urlsplit(gateway_url)
    base = f"{parts.scheme}://{parts.netloc}"
    try:
        status, body = _get_json(f"{base}/health")
    except (OSError, ValueError) as exc:
        return [
            Check(
                WARN,
                "gateway",
                f"not reachable at {base} ({exc}). Start it: $env:ADIS_PORT = "
                f"\"{parts.port or 80}\"; .\\.venv\\Scripts\\python.exe -m adis.gateway",
            )
        ]
    checks = [Check(OK, "gateway", f"{base} is up (version {body.get('version', '?')})")]
    try:
        status, ready = _get_json(f"{base}/health/ready")
    except (OSError, ValueError) as exc:
        return [*checks, Check(WARN, "gateway readiness", str(exc))]
    kafka = ready.get("components", {}).get("kafka", {})
    if ready.get("ready") and kafka.get("status") == "ok":
        checks.append(Check(OK, "gateway readiness", kafka.get("detail", "ready")))
    elif kafka.get("status") == "disabled":
        checks.append(Check(WARN, "gateway readiness", "Kafka publishing is disabled"))
    else:
        checks.append(Check(WARN, "gateway readiness", kafka.get("detail", f"HTTP {status}")))
    return checks


def check_kafka(bootstrap_servers: str) -> Check:
    from adis.common.config import Settings
    from adis.kafka.publisher import KafkaEventPublisher

    async def probe() -> tuple[bool, str]:
        publisher = KafkaEventPublisher(
            Settings(kafka_bootstrap_servers=bootstrap_servers, kafka_connect_timeout_seconds=5)
        )
        try:
            health = await publisher.check()
        finally:
            await publisher.close()
        return health.ok, health.detail

    ok, detail = asyncio.run(probe())
    if ok:
        return Check(OK, "Kafka", detail)
    hint = (
        " Start it: powershell -ExecutionPolicy Bypass -File "
        "deploy\\kafka\\windows\\kafka-native.ps1 start"
    )
    return Check(WARN, "Kafka", detail + hint)


def check_windows_logs() -> list[Check]:
    if sys.platform != "win32":
        return [Check(INFO, "Windows Event Log", "not on Windows; collectors unavailable")]
    from adis.collectors.windows_eventlog.reader import ChannelUnavailable, WindowsEventLogReader

    reader = WindowsEventLogReader()
    checks = []
    for channel in ("System", "Application", "Security"):
        try:
            newest = reader.newest_record_id(channel)
            checks.append(Check(OK, f"{channel} log", f"readable (newest record {newest})"))
        except ChannelUnavailable as exc:
            status = WARN if exc.access_denied else FAIL
            detail = exc.reason
            if channel == "Security" and exc.access_denied:
                detail = (
                    "not readable from this window: authentication collection needs an "
                    "elevated PowerShell or membership of 'Event Log Readers'."
                )
            checks.append(Check(status, f"{channel} log", detail))
    return checks


def check_live_capture() -> Check:
    from adis.collectors.livecapture.interfaces import capture_available

    available, reason = capture_available()
    if available:
        return Check(OK, "live capture", reason)
    return Check(WARN, "live capture", "Npcap not installed: live capture unavailable "
                 "(offline PCAP processing works).")


def check_local_state(root: Path) -> Check:
    state = root / ".adis"
    files = sorted(p.name for p in state.glob("*.json")) if state.is_dir() else []
    native = (state / "kafka").is_dir()
    detail = f"state files: {', '.join(files) or 'none'}; native Kafka installed: {native}"
    return Check(INFO, "local state (.adis)", detail)


def default_gateway_url() -> str:
    from adis.collectors.cli import GATEWAY_URL_ENV
    from adis.common.config import Settings

    configured = os.environ.get(GATEWAY_URL_ENV)
    return configured or f"http://127.0.0.1:{Settings().port}/api/security-event"


def run_checks(gateway_url: str, bootstrap_servers: str, root: Path) -> list[Check]:
    return [
        check_python(),
        *check_packages(),
        *check_configs(root),
        *check_gateway(gateway_url),
        check_kafka(bootstrap_servers),
        *check_windows_logs(),
        check_live_capture(),
        check_local_state(root),
    ]


def main(argv: Sequence[str] | None = None) -> int:
    from adis.common.config import Settings

    parser = argparse.ArgumentParser(
        prog="adis-doctor", description="Check the ADIS Phase 1 prerequisites (read-only)."
    )
    parser.add_argument("--gateway-url", help="Gateway URL (default: ADIS_GATEWAY_URL or port).")
    parser.add_argument("--bootstrap-servers", help="Kafka address (default: gateway settings).")
    parser.add_argument("--root", type=Path, default=REPO_ROOT, help="Project folder.")
    args = parser.parse_args(argv)
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(errors="backslashreplace")

    checks = run_checks(
        args.gateway_url or default_gateway_url(),
        args.bootstrap_servers or Settings().kafka_bootstrap_servers,
        args.root,
    )
    for check in checks:
        print(check)
    counts = {status: sum(c.status == status for c in checks) for status in (OK, WARN, FAIL)}
    print(f"\n{counts[OK]} OK, {counts[WARN]} warnings, {counts[FAIL]} failures.")
    return 1 if counts[FAIL] else 0


if __name__ == "__main__":
    sys.exit(main())
