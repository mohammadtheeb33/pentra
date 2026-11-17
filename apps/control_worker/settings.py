"""Control worker configuration: where it runs jobs and how sensors reach the ingestion API."""

import socket
from pathlib import Path
from typing import Annotated

from pydantic import Field, SecretStr

from packages.config import (
    AppSettings,
    DatabaseSettings,
    DetectionLifecycleSettings,
    ProfileSettings,
    RetentionSettings,
    SensorHealthSettings,
)


def _default_worker_id() -> str:
    name = socket.gethostname()
    host = "".join(char if char.isalnum() or char in "._-" else "-" for char in name)
    return f"control-{host.lower()}"[:128]


class ControlWorkerSettings(
    AppSettings,
    DatabaseSettings,
    DetectionLifecycleSettings,
    RetentionSettings,
    ProfileSettings,
    SensorHealthSettings,
):
    """Settings of ``python -m apps.control_worker``.

    The worker runs on the deployment host (it needs Docker for training in the detector
    image and for service actions, and the host's interfaces for sensors). It reads
    ``AGENT_TOKEN`` for its sensors unless ``CONTROL_SENSOR_TOKEN`` is set; the token never
    leaves this process's environment. It schedules a ``monitor_detection`` job for every
    enforcing network each ``DETECTION_MONITOR_INTERVAL_SECONDS`` and, with
    ``RETENTION_ENABLED``, a ``retention_run`` each ``RETENTION_INTERVAL_SECONDS``; with
    ``PROFILES_SCHEDULE_ENABLED``, the closed day's ``build_profiles`` of every
    entity-scoped network.
    """

    control_worker_id: Annotated[str, Field(pattern=r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")] = Field(
        default_factory=_default_worker_id
    )
    control_project_root: Path = Path()
    control_compose_file: Path = Path("docker-compose.yml")
    control_work_dir: Path = Path(".verification/control")
    control_docker_bin: str = "docker"
    control_runtime_service: str = "fusion"
    """Compose service whose image runs training and registry commands (the detector's
    exact library versions; artifacts trained elsewhere are rejected at load)."""
    control_poll_seconds: Annotated[float, Field(gt=0, le=60)] = 2.0
    control_heartbeat_seconds: Annotated[float, Field(ge=5, le=300)] = 15.0
    control_training_timeout_seconds: Annotated[int, Field(ge=60, le=86_400)] = 7_200
    control_command_timeout_seconds: Annotated[int, Field(ge=10, le=3_600)] = 600
    control_sensor_server_url: str = "http://127.0.0.1:8000"
    control_sensor_token: SecretStr | None = None
    agent_token: SecretStr | None = None
    """The checkout's agent token, used for sensors when no ``CONTROL_SENSOR_TOKEN`` is set."""

    @property
    def sensor_token(self) -> SecretStr | None:
        """The ingest token sensors send with, if one is configured."""
        for token in (self.control_sensor_token, self.agent_token):
            if token is not None and token.get_secret_value().strip():
                return token
        return None

    @property
    def root(self) -> Path:
        """The ADIS checkout, absolute."""
        return self.control_project_root.resolve()

    @property
    def work_dir(self) -> Path:
        """Job files, baselines and sensor data, absolute."""
        path = self.control_work_dir
        return (path if path.is_absolute() else self.root / path).resolve()

    @property
    def compose_file(self) -> Path:
        """The compose file, absolute."""
        path = self.control_compose_file
        return (path if path.is_absolute() else self.root / path).resolve()
