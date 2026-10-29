"""Sensors: ADIS agent processes the control worker runs for monitored networks.

Each sensor runs ``python -m apps.agent run`` in its own directory under the work dir, so
the checkout's ``.env`` (which may enable other collectors or simulation) is not read:
the agent sees exactly its profile's environment, built by
``packages.control.sensors.agent_environment`` and validated there. The ingest token comes
from the worker's environment and is passed to the child only.
"""

import asyncio
import contextlib
import os
import sys
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import IO, Any

from apps.control_worker.runner import stop_process
from apps.control_worker.settings import ControlWorkerSettings
from packages.control.sensors import agent_environment
from packages.database.models import NetworkProfileRecord
from packages.observability.redaction import redact_text

START_CHECK_SECONDS = 6.0
AGENT_ID_FILE = "agent_id"
"""The agent's identity file in its data directory (``apps.agent.identity``)."""
LOG_TAIL_CHARS = 4_000


class SensorError(Exception):
    """A sensor could not be started or stopped."""


@dataclass(slots=True)
class Sensor:
    """One running (or exited) agent process."""

    network_id: str
    name: str
    source_kind: str
    process: asyncio.subprocess.Process
    log_path: Path
    started_at: datetime
    log_handle: IO[bytes] | None = field(default=None, repr=False)
    stopped: bool = False
    """Stopped by an operator's request (not a crash), whatever its exit status."""

    @property
    def running(self) -> bool:
        """Whether the process has not exited."""
        return self.process.returncode is None


def log_tail(path: Path, limit: int = LOG_TAIL_CHARS) -> str:
    """The end of a sensor log, redacted."""
    try:
        with path.open("rb") as handle:
            handle.seek(0, os.SEEK_END)
            size = handle.tell()
            handle.seek(max(0, size - limit))
            return redact_text(handle.read().decode("utf-8", errors="replace"))
    except OSError:
        return ""


class SensorSupervisor:
    """Starts, stops and reports the sensors of this host."""

    def __init__(self, settings: ControlWorkerSettings) -> None:
        self.settings = settings
        self.sensors: dict[str, Sensor] = {}

    def _directory(self, profile: NetworkProfileRecord) -> Path:
        """The sensor's own directory, by network id (names repeat across workspaces)."""
        directory = self.settings.work_dir / "sensors" / str(profile.id)
        directory.mkdir(parents=True, exist_ok=True)
        return directory

    def _identity(self, profile: NetworkProfileRecord, directory: Path) -> None:
        """Give the agent the identity registered for the network before it first starts.

        Events are attributed to a network by their agent's id, so the sensor must speak
        with exactly that id; an existing, different identity file is refused.

        Raises:
            SensorError: The network has no agent identity, or the directory holds another.
        """
        if profile.agent_id is None:
            raise SensorError("this network has no agent identity: register it again")
        data = directory / "data"
        data.mkdir(parents=True, exist_ok=True)
        path = data / AGENT_ID_FILE
        wanted = str(profile.agent_id)
        try:
            existing = path.read_text(encoding="utf-8").strip()
        except FileNotFoundError:
            existing = ""
        if existing and existing != wanted:
            raise SensorError(f"{path} holds another agent identity; move it away first")
        if not existing:
            path.write_text(f"{wanted}\n", encoding="utf-8")

    def environment(self, profile: NetworkProfileRecord) -> dict[str, str]:
        """The child's whole environment: inherited non-agent variables plus the sensor's."""
        token = self.settings.sensor_token
        if token is None:
            raise SensorError("set AGENT_TOKEN (or CONTROL_SENSOR_TOKEN) for the control worker")
        directory = self._directory(profile)
        try:
            sensor = agent_environment(
                name=profile.name,
                source_kind=profile.source_kind,
                cidrs=list(profile.cidrs),
                settings=profile.settings,
                server_url=self.settings.control_sensor_server_url,
                data_dir=str(directory / "data"),
            )
        except ValueError as error:
            raise SensorError(str(error)) from error
        inherited = {
            key: value for key, value in os.environ.items() if not key.upper().startswith("AGENT_")
        }
        mapping = self.settings.root / "infrastructure" / "goflow2" / "adis-mapping.yaml"
        return {
            **inherited,
            **sensor,
            "AGENT_TOKEN": token.get_secret_value(),
            "AGENT_NETFLOW_MAPPING_FILE": str(mapping),
            "APP_ENV": self.settings.app_env.value,
            "PYTHONPATH": str(self.settings.root),
            "PYTHONUNBUFFERED": "1",
        }

    async def start(self, profile: NetworkProfileRecord) -> dict[str, Any]:
        """Start the profile's sensor and confirm it is still running a few seconds later.

        Raises:
            SensorError: Already running, misconfigured, or exited right away.
        """
        key = str(profile.id)
        current = self.sensors.get(key)
        if current is not None and current.running:
            raise SensorError(f"the sensor of {profile.name} is already running")
        env = self.environment(profile)
        directory = self._directory(profile)
        self._identity(profile, directory)
        log_path = directory / "sensor.log"
        handle = log_path.open("ab")
        handle.write(f"\n--- sensor start {datetime.now(UTC).isoformat()} ---\n".encode())
        handle.flush()
        process = await asyncio.create_subprocess_exec(
            sys.executable,
            "-m",
            "apps.agent",
            "run",
            cwd=str(directory),
            env=env,
            stdin=asyncio.subprocess.DEVNULL,
            stdout=handle,
            stderr=asyncio.subprocess.STDOUT,
        )
        sensor = Sensor(
            network_id=key,
            name=profile.name,
            source_kind=profile.source_kind,
            process=process,
            log_path=log_path,
            started_at=datetime.now(UTC),
            log_handle=handle,
        )
        self.sensors[key] = sensor
        with contextlib.suppress(TimeoutError):
            await asyncio.wait_for(process.wait(), timeout=START_CHECK_SECONDS)
        if not sensor.running:
            handle.close()
            raise SensorError(
                f"the sensor exited with status {process.returncode}: "
                + log_tail(log_path, 1_500).strip()[-1_500:]
            )
        return {
            "pid": process.pid,
            "log": str(log_path),
            "started_at": sensor.started_at.isoformat(),
        }

    async def stop(self, network_id: str) -> dict[str, Any]:
        """Stop a running sensor.

        Raises:
            SensorError: No running sensor for that network on this host.
        """
        sensor = self.sensors.get(network_id)
        if sensor is None or not sensor.running:
            raise SensorError("no running sensor for this network on this host")
        sensor.stopped = True
        await stop_process(sensor.process)
        if sensor.log_handle is not None:
            sensor.log_handle.close()
        return {"exit_code": sensor.process.returncode}

    async def stop_all(self) -> None:
        """Stop every sensor (worker shutdown)."""
        for sensor in self.sensors.values():
            if sensor.running:
                await stop_process(sensor.process)
            if sensor.log_handle is not None:
                sensor.log_handle.close()

    def report(self) -> list[dict[str, Any]]:
        """Every sensor this worker started since it began, running or not."""
        return [
            {
                "network_id": sensor.network_id,
                "name": sensor.name,
                "source_kind": sensor.source_kind,
                "pid": sensor.process.pid,
                "running": sensor.running,
                "exit_code": sensor.process.returncode,
                "stopped": sensor.stopped,
                "started_at": sensor.started_at.isoformat(),
                "log_tail": log_tail(sensor.log_path, 1_500),
            }
            for sensor in self.sensors.values()
        ]
