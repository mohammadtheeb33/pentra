"""Run GoFlow2 as the collector's protocol decoder, and read its metrics.

GoFlow2 receives NetFlow v5/v9, IPFIX (and optionally sFlow) on the configured address only,
handles templates and sampling options, and writes one JSON line per flow record to its standard
output, which the collector reads. Its HTTP endpoint (metrics, health, templates) is bound to a
loopback address. ADIS never downloads, installs or registers GoFlow2: the executable comes from
deploy/goflow2/windows/goflow2-setup.ps1, run by you.
"""

import logging
import os
import re
import signal
import subprocess
import sys
import urllib.error
import urllib.request
from collections import defaultdict
from pathlib import Path
from typing import Any

from adis.collectors.flowcollector.config import GoFlow2Config, ListenConfig

logger = logging.getLogger("adis.flowcollector.goflow2")

_METRIC_LINE = re.compile(r'^(goflow2_[a-z_]+)(?:\{([^}]*)\})?\s+([0-9.eE+-]+)$')
_LABEL = re.compile(r'(\w+)="((?:[^"\\]|\\.)*)"')


class GoFlow2Unavailable(RuntimeError):
    """GoFlow2 could not be started (missing executable, port in use, bad arguments)."""


def _host(address: Any) -> str:
    text = str(address)
    return f"[{text}]" if ":" in text else text


def command_line(
    goflow2: GoFlow2Config, listen: ListenConfig, project_root: Path
) -> list[str]:
    """The exact GoFlow2 command: explicit listen and HTTP addresses, JSON on stdout."""
    executable = Path(goflow2.executable)
    mapping = Path(goflow2.mapping_file)
    if not executable.is_absolute():
        executable = project_root / executable
    if not mapping.is_absolute():
        mapping = project_root / mapping
    options = f"workers={goflow2.workers}&queue_size={goflow2.queue_size}"
    urls = [f"netflow://{_host(listen.address)}:{listen.netflow_port}?{options}"]
    if listen.sflow_port:
        urls.append(f"sflow://{_host(listen.address)}:{listen.sflow_port}?{options}")
    return [
        str(executable),
        "-listen", ",".join(urls),
        "-addr", goflow2.metrics_address,
        "-format", "json",
        "-transport", "file",  # no -transport.file: standard output
        "-mapping", str(mapping),
        "-produce", "sample",
        "-loglevel", "info",
    ]  # fmt: skip


class GoFlow2Process:
    """GoFlow2 as a child process whose stdout carries the flow records."""

    def __init__(self, command: list[str]) -> None:
        self.command = command
        self.process: subprocess.Popen[bytes] | None = None

    def start(self) -> None:
        executable = Path(self.command[0])
        if not executable.is_file():
            raise GoFlow2Unavailable(
                f"GoFlow2 not found at {executable}. Run (once): powershell -ExecutionPolicy "
                "Bypass -File deploy\\goflow2\\windows\\goflow2-setup.ps1"
            )
        flags = subprocess.CREATE_NEW_PROCESS_GROUP if sys.platform == "win32" else 0
        try:
            self.process = subprocess.Popen(
                self.command,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                creationflags=flags,
            )
        except OSError as exc:
            raise GoFlow2Unavailable(f"GoFlow2 could not be started: {exc}") from exc

    @property
    def pid(self) -> int | None:
        return self.process.pid if self.process else None

    def running(self) -> bool:
        return self.process is not None and self.process.poll() is None

    def stop(self, timeout: float = 5.0) -> int | None:
        """Ask GoFlow2 to stop (Ctrl+Break on Windows, SIGTERM elsewhere), then kill it."""
        process = self.process
        if process is None or process.poll() is not None:
            return process.returncode if process else None
        try:
            if sys.platform == "win32":
                os.kill(process.pid, signal.CTRL_BREAK_EVENT)
            else:
                process.terminate()
            return process.wait(timeout=timeout)
        except (OSError, subprocess.TimeoutExpired):
            process.kill()
            return process.wait(timeout=timeout)


def parse_metrics(text: str) -> dict[str, Any]:
    """Per-exporter and total counters from GoFlow2's Prometheus text output."""
    per_router: dict[str, dict[str, float]] = defaultdict(lambda: defaultdict(float))
    totals: dict[str, float] = defaultdict(float)
    errors: dict[str, float] = defaultdict(float)

    for line in text.splitlines():
        match = _METRIC_LINE.match(line.strip())
        if not match:
            continue
        name, labels_text, value_text = match.groups()
        labels = dict(_LABEL.findall(labels_text or ""))
        value = float(value_text)
        router = labels.get("router") or labels.get("remote_ip")
        key = {
            "goflow2_flow_traffic_packets_total": "packets_received",
            "goflow2_flow_dropped_packets_total": "packets_dropped",
            "goflow2_flow_decoder_error_total": "decoder_errors",
            "goflow2_flow_process_nf_errors_total": "processing_errors",
            "goflow2_flow_process_nf_templates_total": "template_updates",
            "goflow2_flow_process_nf_total": "exports_decoded",
        }.get(name)
        if key is None:
            continue
        totals[key] += value
        if router:
            per_router[router][key] += value
        if key == "processing_errors":
            errors[labels.get("error", "unknown")] += value
    return {
        "totals": {key: int(value) for key, value in sorted(totals.items())},
        "processing_errors_by_type": {key: int(value) for key, value in sorted(errors.items())},
        "per_exporter": {
            router: {key: int(value) for key, value in sorted(values.items())}
            for router, values in sorted(per_router.items())
        },
    }


def fetch_metrics(metrics_address: str, timeout: float = 2.0) -> dict[str, Any] | None:
    """Read GoFlow2's metrics endpoint (loopback, no proxy). None if it does not answer."""
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(f"http://{metrics_address}/metrics", timeout=timeout) as response:
            return parse_metrics(response.read().decode("utf-8", "replace"))
    except (urllib.error.URLError, OSError, ValueError):
        return None
