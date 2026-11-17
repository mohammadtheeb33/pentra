"""The control worker: executes what administrators requested in the operator console.

One job runs at a time, in request order. Every step is recorded: the job row (status,
output tail, result) and the shared audit journal (``control.started``,
``control.succeeded``/``failed``/``cancelled``). Parameters are re-validated here from the
stored row; the worker trusts nothing it reads back.

What each kind does:

- ``train_isolation_forest`` / ``train_autoencoder``: the registry training command in the
  detector's image (``docker compose run`` of ``control_runtime_service``), so the artifact
  matches the runtime that loads it. The result is a *candidate*; nothing activates it.
- ``learn_novelty_baseline`` / ``check_novelty_drift``: the novelty baseline command in the
  same image; the baseline file stays under the work dir with its SHA-256.
- ``activate_model`` / ``retire_model``: the registry command with the requester as actor
  and the request's reason. Running detectors keep their model until restarted.
- ``service_action``: ``docker compose start|stop|restart`` (``up -d`` to create) of an
  allowlisted service. The response engine is only started with ``DRY_RUN=true`` and lab
  mode off in ``.env``.
- ``start_sensor`` / ``stop_sensor``: an agent process for a network profile on this host.
- the detection lifecycle (``train_network_detectors``, ``calibrate_network_fusion``,
  ``activate_detector_bundle``, ``start_detection_test``, ``evaluate_detection_gates``,
  ``set_detection_mode``, ``monitor_detection``): ``python -m ml.training.network_lifecycle``
  in the detector's image, with the stored job as a file. A refused job keeps its report
  (the reason and what was measured) as its result. The worker itself schedules
  ``monitor_detection`` for every enforcing network once per monitoring interval.
- ``retention_run``: one retention pass in this process (``packages/database/retention.py``);
  a dry run only counts. With ``RETENTION_ENABLED`` the worker queues one every
  ``RETENTION_INTERVAL_SECONDS``, dry unless ``RETENTION_DRY_RUN`` is false.
"""

import asyncio
import contextlib
import hashlib
import json
import logging
import os
import socket
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from uuid import UUID

from dotenv import dotenv_values
from pydantic import BaseModel
from sqlalchemy import select

from apps.control_worker import host
from apps.control_worker.runner import RunOutcome, run_process
from apps.control_worker.sensors import SensorError, SensorSupervisor
from apps.control_worker.settings import ControlWorkerSettings
from packages.control.contracts import (
    NETWORK_JOBS,
    AutoencoderTrainParams,
    BuildProfilesParams,
    ContextEntryParams,
    ModelActionParams,
    NoveltyCheckParams,
    NoveltyLearnParams,
    RangeRolesParams,
    RetentionParams,
    SensorParams,
    ServiceActionParams,
    TrainParams,
    parse_params,
)
from packages.control.repository import ControlRepository
from packages.database import Database
from packages.database.detection_context import ContextError, ContextStore, SensorHealth
from packages.database.models import (
    ControlJobRecord,
    ModelVersionRecord,
    NetworkProfileRecord,
    ProfileSnapshotRecord,
)
from packages.database.profiles import ProfileError, ProfileStore, closed_day
from packages.database.range_roles import RangeRolesError, RangeRolesStore
from packages.database.retention import RetentionError, RetentionPass

logger = logging.getLogger("adis.control_worker")
WORKER_ACTOR = "system:control-worker"
MAX_RESULT_BYTES = 60_000
INTERFACE_REFRESH_SECONDS = 300.0
FINISH_ATTEMPTS = 5
LIFECYCLE_JOBS = NETWORK_JOBS - {
    "start_sensor",
    "stop_sensor",
    "build_profiles",
    "manage_context_entry",
    "set_range_roles",
}


class JobFailedError(Exception):
    """The job ran and failed; the message is stored as its error, ``result`` as its result."""

    def __init__(self, message: str, result: dict[str, Any] | None = None) -> None:
        super().__init__(message)
        self.result = result


class JobCancelledError(Exception):
    """An operator cancelled the running job."""


class ControlWorker:
    """Heartbeat, job loop and sensors of one deployment host."""

    def __init__(self, settings: ControlWorkerSettings, database: Database) -> None:
        self.settings = settings
        self.database = database
        self.sensors = SensorSupervisor(settings)
        self.started_at = datetime.now(UTC)
        self._interfaces: dict[str, Any] = {}
        self._interfaces_at = 0.0
        self.current_job: str | None = None

    # --- lifecycle ----------------------------------------------------------------

    async def run(self, stop: asyncio.Event) -> None:
        """Run until ``stop`` is set; sensors are stopped on the way out."""
        self.settings.work_dir.mkdir(parents=True, exist_ok=True)
        async with self.database.transaction() as session:
            abandoned = await ControlRepository(session).fail_abandoned(
                self.settings.control_worker_id
            )
        if abandoned:
            logger.warning(
                "failed jobs left running by a previous run",
                extra={"action": "control_jobs_abandoned", "count": abandoned},
            )
        await self.restore_sensors()
        heartbeat = asyncio.create_task(self._heartbeat_loop(stop))
        monitoring = asyncio.create_task(self._monitor_loop(stop))
        retention = asyncio.create_task(self._retention_loop(stop))
        profiles = asyncio.create_task(self._profiles_loop(stop))
        sensors = asyncio.create_task(self._sensor_health_loop(stop))
        try:
            while not stop.is_set():
                try:
                    ran = await self.run_next()
                except Exception:  # e.g. the database briefly unreachable: retry after a pause
                    logger.exception(
                        "control job loop failed", extra={"action": "control_loop_failed"}
                    )
                    ran = False
                if not ran:
                    with contextlib.suppress(TimeoutError):
                        await asyncio.wait_for(
                            stop.wait(), timeout=self.settings.control_poll_seconds
                        )
        finally:
            for task in (heartbeat, monitoring, retention, profiles, sensors):
                task.cancel()
                with contextlib.suppress(asyncio.CancelledError):
                    await task
            await self.sensors.stop_all()
            with contextlib.suppress(Exception):
                await self.heartbeat()

    async def _heartbeat_loop(self, stop: asyncio.Event) -> None:
        while not stop.is_set():
            try:
                await self.heartbeat()
            except Exception:  # a failed report must not stop job execution
                logger.exception("control heartbeat failed", extra={"action": "heartbeat_failed"})
            with contextlib.suppress(TimeoutError):
                await asyncio.wait_for(stop.wait(), timeout=self.settings.control_heartbeat_seconds)

    async def heartbeat(self) -> None:
        """Write this host's report: interfaces, services, sensors, safe configuration."""
        loop = asyncio.get_running_loop()
        if not self._interfaces or loop.time() - self._interfaces_at > INTERFACE_REFRESH_SECONDS:
            self._interfaces = await host.interfaces(self.settings)
            self._interfaces_at = loop.time()
        report = {
            "interfaces": self._interfaces,
            "services": await host.services(self.settings),
            "sensors": self.sensors.report(),
            "configuration": host.configuration(self.settings),
            "runtime": host.runtime(),
            "current_job": self.current_job,
            "sensor_token_configured": self.settings.sensor_token is not None,
            "sensor_server_url": self.settings.control_sensor_server_url,
        }
        async with self.database.transaction() as session:
            await ControlRepository(session).heartbeat(
                worker_id=self.settings.control_worker_id,
                hostname=socket.gethostname(),
                started_at=self.started_at,
                report=report,
            )

    async def restore_sensors(self) -> None:
        """Restart sensors whose latest succeeded sensor job on this worker was a start."""
        async with self.database.session() as session:
            rows = list(
                (
                    await session.execute(
                        select(ControlJobRecord)
                        .where(
                            ControlJobRecord.kind.in_(["start_sensor", "stop_sensor"]),
                            ControlJobRecord.status == "succeeded",
                            ControlJobRecord.worker_id == self.settings.control_worker_id,
                        )
                        .order_by(ControlJobRecord.finished_at)
                    )
                ).scalars()
            )
            latest: dict[str, str] = {}
            for row in rows:
                latest[str(row.params.get("network_id"))] = row.kind
            profiles = [
                profile
                for network_id, kind in latest.items()
                if kind == "start_sensor"
                and (profile := await session.get(NetworkProfileRecord, UUID(network_id)))
                is not None
                and profile.status == "active"
            ]
        for profile in profiles:
            try:
                await self.sensors.start(profile)
                logger.info(
                    "sensor restored", extra={"action": "sensor_restored", "host_id": profile.name}
                )
            except SensorError as error:
                logger.warning(
                    "sensor could not be restored",
                    extra={"action": "sensor_restore_failed", "error": str(error)[:200]},
                )

    # --- jobs ---------------------------------------------------------------------

    async def run_next(self) -> bool:
        """Claim and execute the oldest queued job; ``False`` when there is none."""
        async with self.database.transaction() as session:
            repository = ControlRepository(session)
            job = await repository.claim_next(self.settings.control_worker_id)
            if job is None:
                return False
            job_id, kind, params, actor, reason = (
                job.id,
                job.kind,
                dict(job.params),
                job.requested_by,
                job.reason,
            )
            await repository.audit(
                event_type="control.started",
                actor_id=WORKER_ACTOR,
                resource_type="control_job",
                resource_id=job_id,
                after_state={"kind": kind, "status": "running"},
                metadata={"worker_id": self.settings.control_worker_id},
            )
        self.current_job = str(job_id)
        status, result, error = "succeeded", None, None
        try:
            result = await self.execute(job_id, kind, params, actor=actor, reason=reason)
        except JobCancelledError:
            status, error = "cancelled", "cancelled by an operator while running"
        except JobFailedError as failure:
            status, error, result = "failed", str(failure), failure.result
        except Exception as unexpected:  # recorded, then the loop continues
            logger.exception("control job crashed", extra={"action": "control_job_crashed"})
            status, error = "failed", f"internal error: {type(unexpected).__name__}"
        finally:
            self.current_job = None
        for attempt in range(1, FINISH_ATTEMPTS + 1):
            try:
                await self._record_finish(job_id, kind, status, _bounded(result), error)
                break
            except Exception:  # the job ran; keep trying to record its outcome
                if attempt == FINISH_ATTEMPTS:
                    raise
                logger.exception(
                    "control job outcome not recorded, retrying",
                    extra={"action": "control_job_finish_retry", "event_id": str(job_id)},
                )
                await asyncio.sleep(self.settings.control_poll_seconds * attempt)
        logger.info(
            "control job finished",
            extra={"action": f"control_job_{status}", "event_id": str(job_id)},
        )
        return True

    async def _record_finish(
        self,
        job_id: UUID,
        kind: str,
        status: str,
        result: dict[str, Any] | None,
        error: str | None,
    ) -> None:
        async with self.database.transaction() as session:
            repository = ControlRepository(session)
            await repository.finish(job_id, status=status, result=result, error=error)
            await repository.audit(
                event_type=f"control.{status}",  # type: ignore[arg-type]
                actor_id=WORKER_ACTOR,
                resource_type="control_job",
                resource_id=job_id,
                after_state={"kind": kind, "status": status},
                metadata={"error": error} if error else {},
            )

    async def execute(
        self, job_id: UUID, kind: str, params: dict[str, Any], *, actor: str, reason: str
    ) -> dict[str, Any] | None:
        """Dispatch one job by kind."""
        try:
            parsed = parse_params(kind, params)
        except ValueError as error:
            raise JobFailedError(f"invalid stored parameters: {error}") from error
        job_dir = self.settings.work_dir / "jobs" / str(job_id)
        job_dir.mkdir(parents=True, exist_ok=True)
        match parsed:
            case AutoencoderTrainParams():
                return await self._train_autoencoder(job_id, job_dir, parsed, actor, reason)
            case TrainParams():
                return await self._train_forest(job_id, job_dir, parsed, actor)
            case NoveltyLearnParams():
                return await self._learn_baseline(job_id, job_dir, parsed)
            case NoveltyCheckParams():
                return await self._check_drift(job_id, job_dir, parsed)
            case ModelActionParams():
                return await self._model_action(job_id, kind, parsed, actor, reason)
            case ServiceActionParams():
                return await self._service_action(job_id, parsed)
            case SensorParams():
                return await self._sensor(job_id, kind, parsed)
            case BuildProfilesParams():
                try:
                    return await ProfileStore(self.database).build_day(
                        parsed.network_id, parsed.day
                    )
                except ProfileError as error:
                    raise JobFailedError(f"refused: {error}") from error
            case ContextEntryParams():
                try:
                    return await ContextStore(self.database).apply(
                        parsed, actor=actor, reason=reason
                    )
                except ContextError as error:
                    raise JobFailedError(f"refused: {error}") from error
            case RangeRolesParams():
                try:
                    return await RangeRolesStore(self.database).apply(parsed, actor=actor)
                except RangeRolesError as error:
                    raise JobFailedError(f"refused: {error}") from error
            case RetentionParams():
                try:
                    return await RetentionPass(self.database, self.settings).run(
                        dry_run=parsed.dry_run
                    )
                except RetentionError as error:
                    raise JobFailedError(f"refused: {error}") from error
        if kind in LIFECYCLE_JOBS:
            return await self._lifecycle(job_id, job_dir, kind, parsed, actor, reason)
        raise JobFailedError(f"no executor for {kind}")

    async def _log(self, job_id: UUID, chunk: str) -> None:
        async with self.database.transaction() as session:
            await ControlRepository(session).append_log(job_id, chunk)

    async def _run(self, job_id: UUID, argv: list[str], *, limit_seconds: float) -> RunOutcome:
        async def output(chunk: str) -> None:
            await self._log(job_id, chunk)

        async def cancelled() -> bool:
            async with self.database.session() as session:
                return await ControlRepository(session).cancel_requested(job_id)

        await self._log(job_id, "$ " + " ".join(_display(argv)) + "\n")
        try:
            outcome = await run_process(
                argv,
                cwd=self.settings.root,
                env=os.environ,
                timeout_seconds=limit_seconds,
                on_output=output,
                should_cancel=cancelled,
                poll_seconds=self.settings.control_poll_seconds,
            )
        except OSError as error:
            raise JobFailedError(f"cannot run {argv[0]}: {error.strerror or error}") from error
        if outcome.cancelled:
            raise JobCancelledError
        if outcome.timed_out:
            raise JobFailedError(f"timed out after {int(limit_seconds)} s")
        if not outcome.succeeded:
            raise JobFailedError(f"command exited with status {outcome.returncode}; see the output")
        return outcome

    def _compose(self, *arguments: str) -> list[str]:
        return [
            self.settings.control_docker_bin,
            "compose",
            "-f",
            str(self.settings.compose_file),
            "--profile",
            "app",
            *arguments,
        ]

    def _in_runtime(self, *command: str) -> list[str]:
        """``command`` inside the detector's image, with the checkout and job files mounted."""
        jobs = (self.settings.work_dir / "jobs").as_posix()
        return self._compose(
            "run",
            "--rm",
            "--no-deps",
            "-v",
            f"{self.settings.root.as_posix()}:/repo",
            "-v",
            f"{jobs}:/jobs",
            "-w",
            "/repo",
            "-e",
            "PYTHONPATH=/repo",
            self.settings.control_runtime_service,
            *command,
        )

    async def _train_forest(
        self, job_id: UUID, job_dir: Path, params: TrainParams, actor: str
    ) -> dict[str, Any]:
        (job_dir / "split.json").write_text(json.dumps(params.split_plan()), encoding="utf-8")
        await self._run(
            job_id,
            self._in_runtime(
                "python",
                "-m",
                "ml.training",
                "--split-plan",
                f"/jobs/{job_id}/split.json",
                "--model-name",
                params.model_name,
                "--model-version",
                params.model_version,
                "--actor",
                actor,
                "--max-vectors",
                str(params.max_vectors),
                "--report",
                f"/jobs/{job_id}/report.json",
            ),
            limit_seconds=self.settings.control_training_timeout_seconds,
        )
        return {
            "model_name": params.model_name,
            "model_version": params.model_version,
            "status": "candidate",
            "report": _read_json(job_dir / "report.json"),
        }

    async def _train_autoencoder(
        self, job_id: UUID, job_dir: Path, params: AutoencoderTrainParams, actor: str, reason: str
    ) -> dict[str, Any]:
        (job_dir / "split.json").write_text(json.dumps(params.split_plan()), encoding="utf-8")
        policy = {
            "mode": "reviewed_normal",
            "reason": reason[:512],
            "host_ids": params.normal_hosts,
        }
        (job_dir / "normal_policy.json").write_text(json.dumps(policy), encoding="utf-8")
        await self._run(
            job_id,
            self._in_runtime(
                "python",
                "-m",
                "ml.training.autoencoder_cli",
                "--split-plan",
                f"/jobs/{job_id}/split.json",
                "--normal-policy",
                f"/jobs/{job_id}/normal_policy.json",
                "--model-name",
                params.model_name,
                "--model-version",
                params.model_version,
                "--actor",
                actor,
                "--max-vectors",
                str(params.max_vectors),
                "--checkpoint",
                f"/jobs/{job_id}/checkpoint.pt",
                "--report",
                f"/jobs/{job_id}/report.json",
            ),
            limit_seconds=self.settings.control_training_timeout_seconds,
        )
        return {
            "model_name": params.model_name,
            "model_version": params.model_version,
            "status": "candidate",
            "report": _read_json(job_dir / "report.json"),
        }

    async def _learn_baseline(
        self, job_id: UUID, job_dir: Path, params: NoveltyLearnParams
    ) -> dict[str, Any]:
        await self._run(
            job_id,
            self._in_runtime(
                "python",
                "-m",
                "ml.training.novelty_baseline",
                "learn",
                "--out",
                f"/jobs/{job_id}/baseline.json",
                "--since",
                params.since.isoformat(),
                "--until",
                params.until.isoformat(),
                "--max-vectors",
                str(params.max_vectors),
                "--budgets",
                *(str(budget) for budget in params.budgets),
            ),
            limit_seconds=self.settings.control_training_timeout_seconds,
        )
        baseline = job_dir / "baseline.json"
        if not baseline.is_file():
            raise JobFailedError("the baseline file was not written")
        from packages.fusion.novelty import NoveltyBaseline

        loaded = NoveltyBaseline.model_validate_json(baseline.read_bytes())
        digest = loaded.sha256 if isinstance(loaded.sha256, str) else loaded.sha256()
        relative = baseline.relative_to(self.settings.root).as_posix()
        return {
            "baseline_path": relative,
            "baseline_sha256": digest,
            "file_sha256": hashlib.sha256(baseline.read_bytes()).hexdigest(),
            "apply": {
                "FUSION_ALGORITHM": "weighted-mean-v5",
                "FUSION_NOVELTY_BASELINE_PATH": "<the baseline file as mounted in the fusion "
                "container>",
                "FUSION_NOVELTY_BASELINE_SHA256": digest,
            },
        }

    async def _check_drift(
        self, job_id: UUID, job_dir: Path, params: NoveltyCheckParams
    ) -> dict[str, Any]:
        source = self.settings.work_dir / "jobs" / str(params.baseline_job_id) / "baseline.json"
        if not source.is_file():
            raise JobFailedError("the baseline of that learning job is no longer on this host")
        await self._run(
            job_id,
            self._in_runtime(
                "python",
                "-m",
                "ml.training.novelty_baseline",
                "check",
                "--baseline",
                f"/jobs/{params.baseline_job_id}/baseline.json",
                "--report",
                f"/jobs/{job_id}/drift.json",
                "--since",
                params.since.isoformat(),
                "--until",
                params.until.isoformat(),
                "--max-vectors",
                str(params.max_vectors),
            ),
            limit_seconds=self.settings.control_training_timeout_seconds,
        )
        return {"report": _read_json(job_dir / "drift.json")}

    async def _model_action(
        self, job_id: UUID, kind: str, params: ModelActionParams, actor: str, reason: str
    ) -> dict[str, Any]:
        async with self.database.session() as session:
            model_type = await session.scalar(
                select(ModelVersionRecord.model_type).where(
                    ModelVersionRecord.model_name == params.model_name,
                    ModelVersionRecord.version == params.version,
                )
            )
        if model_type is None:
            raise JobFailedError("model version not found")
        action = "activate" if kind == "activate_model" else "retire"
        await self._run(
            job_id,
            self._in_runtime(
                "python",
                "-m",
                "packages.model_registry",
                action,
                "--model-type",
                model_type,
                "--model-name",
                params.model_name,
                "--version",
                params.version,
                "--actor",
                actor,
                "--reason",
                reason,
            ),
            limit_seconds=self.settings.control_command_timeout_seconds,
        )
        return {
            "model_type": model_type,
            "model_name": params.model_name,
            "version": params.version,
            "action": action,
            "next_step": "restart the fusion service so detectors load the active versions",
        }

    async def _service_action(self, job_id: UUID, params: ServiceActionParams) -> dict[str, Any]:
        if params.service == "response-engine" and params.action != "stop":
            values = dotenv_values(self.settings.root / ".env")
            dry_run = str(values.get("DRY_RUN", "true")).strip().lower()
            lab = str(values.get("RESPONSE_LAB_MODE", "false")).strip().lower()
            if dry_run != "true" or lab == "true":
                raise JobFailedError(
                    "refused: the response engine is started from the console only with "
                    "DRY_RUN=true and RESPONSE_LAB_MODE off in .env"
                )
        if params.action == "start":
            arguments = ["up", "-d", "--no-deps", params.service]
        else:
            arguments = [params.action, params.service]
        await self._run(
            job_id,
            self._compose(*arguments),
            limit_seconds=self.settings.control_command_timeout_seconds,
        )
        state = await host.services(self.settings)
        after = next((item for item in state["items"] if item["service"] == params.service), None)
        return {"service": params.service, "action": params.action, "state": after}

    async def _lifecycle(
        self,
        job_id: UUID,
        job_dir: Path,
        kind: str,
        params: BaseModel,
        actor: str,
        reason: str,
    ) -> dict[str, Any]:
        job = {
            "kind": kind,
            "params": params.model_dump(mode="json"),
            "actor": actor,
            "reason": reason,
        }
        (job_dir / "job.json").write_text(json.dumps(job), encoding="utf-8")
        report_path = job_dir / "report.json"
        long_running = kind in {
            "train_network_detectors",
            "calibrate_network_fusion",
            "evaluate_detection_gates",
            "monitor_detection",
            "train_known_threat",
        }
        try:
            await self._run(
                job_id,
                self._in_runtime(
                    "python",
                    "-m",
                    "ml.training.network_lifecycle",
                    "--job",
                    f"/jobs/{job_id}/job.json",
                    "--report",
                    f"/jobs/{job_id}/report.json",
                    "--work-dir",
                    f"/jobs/{job_id}",
                ),
                limit_seconds=self.settings.control_training_timeout_seconds
                if long_running
                else self.settings.control_command_timeout_seconds,
            )
        except JobFailedError as failure:
            report = _read_json(report_path)
            if isinstance(report, dict) and report.get("ok") is False:
                raise JobFailedError(str(report.get("error")), result=report) from failure
            raise
        report = _read_json(report_path)
        if not isinstance(report, dict):
            raise JobFailedError("the lifecycle job wrote no report")
        return report

    async def schedule_monitoring(self) -> int:
        """Queue ``monitor_detection`` for every enforcing network without one pending."""
        queued = 0
        async with self.database.transaction() as session:
            profiles = (
                await session.scalars(
                    select(NetworkProfileRecord).where(
                        NetworkProfileRecord.detection_mode == "enforcing",
                        NetworkProfileRecord.status == "active",
                    )
                )
            ).all()
            repository = ControlRepository(session)
            for profile in profiles:
                params = {"network_id": str(profile.id)}
                pending = await session.scalar(
                    select(ControlJobRecord.id).where(
                        ControlJobRecord.kind == "monitor_detection",
                        ControlJobRecord.status.in_(["queued", "running"]),
                        ControlJobRecord.params == params,
                    )
                )
                if pending is not None:
                    continue
                job = await repository.enqueue(
                    kind="monitor_detection",
                    params=params,
                    requested_by=WORKER_ACTOR,
                    reason="scheduled post-enforcement monitoring of the alert budgets",
                    workspace_id=profile.workspace_id,
                )
                await repository.audit(
                    event_type="control.requested",
                    actor_id=WORKER_ACTOR,
                    resource_type="control_job",
                    resource_id=job.id,
                    after_state={"kind": job.kind, "params": params, "status": job.status},
                    metadata={"scheduled": True},
                )
                queued += 1
        return queued

    async def _monitor_loop(self, stop: asyncio.Event) -> None:
        while not stop.is_set():
            with contextlib.suppress(TimeoutError):
                await asyncio.wait_for(
                    stop.wait(), timeout=self.settings.detection_monitor_interval_seconds
                )
            if stop.is_set():
                return
            try:
                await self.schedule_monitoring()
            except Exception:  # scheduling must not stop job execution
                logger.exception(
                    "monitoring could not be scheduled", extra={"action": "monitor_schedule_failed"}
                )

    async def schedule_retention(self) -> bool:
        """Queue a ``retention_run`` unless one is pending; ``True`` when one was queued."""
        params = {"dry_run": self.settings.retention_dry_run}
        async with self.database.transaction() as session:
            pending = await session.scalar(
                select(ControlJobRecord.id).where(
                    ControlJobRecord.kind == "retention_run",
                    ControlJobRecord.status.in_(["queued", "running"]),
                )
            )
            if pending is not None:
                return False
            repository = ControlRepository(session)
            job = await repository.enqueue(
                kind="retention_run",
                params=params,
                requested_by=WORKER_ACTOR,
                reason="scheduled retention pass of the detection tables",
                workspace_id=None,
            )
            await repository.audit(
                event_type="control.requested",
                actor_id=WORKER_ACTOR,
                resource_type="control_job",
                resource_id=job.id,
                after_state={"kind": job.kind, "params": params, "status": job.status},
                metadata={"scheduled": True},
            )
        return True

    async def schedule_profiles(self, now: datetime | None = None) -> list[UUID]:
        """Queue ``build_profiles`` of the day just closed for every entity-scoped network.

        A network whose day is built, or that has a pending profile job, is skipped.
        Returns the networks a job was queued for.
        """
        day = closed_day(now or datetime.now(UTC))
        queued: list[UUID] = []
        async with self.database.transaction() as session:
            networks = list(
                await session.execute(
                    select(NetworkProfileRecord.id, NetworkProfileRecord.workspace_id).where(
                        NetworkProfileRecord.scope_mode == "entity"
                    )
                )
            )
            repository = ControlRepository(session)
            for network_id, workspace_id in networks:
                built = await session.get(ProfileSnapshotRecord, (network_id, day))
                pending = await session.scalar(
                    select(ControlJobRecord.id).where(
                        ControlJobRecord.kind == "build_profiles",
                        ControlJobRecord.status.in_(["queued", "running"]),
                        ControlJobRecord.params["network_id"].astext == str(network_id),
                    )
                )
                if built is not None or pending is not None:
                    continue
                params = {"network_id": str(network_id), "day": day.isoformat()}
                job = await repository.enqueue(
                    kind="build_profiles",
                    params=params,
                    requested_by=WORKER_ACTOR,
                    reason="scheduled daily entity profiles of the closed day",
                    workspace_id=workspace_id,
                )
                await repository.audit(
                    event_type="control.requested",
                    actor_id=WORKER_ACTOR,
                    resource_type="control_job",
                    resource_id=job.id,
                    after_state={"kind": job.kind, "params": params, "status": job.status},
                    metadata={"scheduled": True},
                )
                queued.append(network_id)
        return queued

    async def _profiles_loop(self, stop: asyncio.Event) -> None:
        if not self.settings.profiles_schedule_enabled:
            return
        while not stop.is_set():
            try:
                await self.schedule_profiles()
            except Exception:  # scheduling must not stop job execution
                logger.exception(
                    "entity profiles could not be scheduled",
                    extra={"action": "profiles_schedule_failed"},
                )
            with contextlib.suppress(TimeoutError):
                await asyncio.wait_for(
                    stop.wait(), timeout=self.settings.profiles_schedule_interval_seconds
                )

    async def _sensor_health_loop(self, stop: asyncio.Event) -> None:
        """Open and close ``SILENT`` sensor gaps (packages/database/detection_context.py)."""
        if not self.settings.sensor_health_enabled:
            return
        health = SensorHealth(self.database, silent_seconds=self.settings.sensor_silent_seconds)
        while not stop.is_set():
            try:
                await health.check()
            except Exception:  # a failed check must not stop job execution
                logger.exception(
                    "sensor health could not be checked",
                    extra={"action": "sensor_health_failed"},
                )
            with contextlib.suppress(TimeoutError):
                await asyncio.wait_for(
                    stop.wait(), timeout=self.settings.sensor_health_interval_seconds
                )

    async def _retention_loop(self, stop: asyncio.Event) -> None:
        if not self.settings.retention_enabled:
            return
        while not stop.is_set():
            with contextlib.suppress(TimeoutError):
                await asyncio.wait_for(
                    stop.wait(), timeout=self.settings.retention_interval_seconds
                )
            if stop.is_set():
                return
            try:
                await self.schedule_retention()
            except Exception:  # scheduling must not stop job execution
                logger.exception(
                    "retention could not be scheduled",
                    extra={"action": "retention_schedule_failed"},
                )

    async def _sensor(self, job_id: UUID, kind: str, params: SensorParams) -> dict[str, Any]:
        async with self.database.session() as session:
            profile = await session.get(NetworkProfileRecord, params.network_id)
        if profile is None:
            raise JobFailedError("network not found")
        try:
            if kind == "start_sensor":
                if profile.status != "active":
                    raise JobFailedError("the network is archived")
                outcome = await self.sensors.start(profile)
                await self._log(job_id, f"sensor {profile.name} started (pid {outcome['pid']})\n")
            else:
                outcome = await self.sensors.stop(str(profile.id))
                await self._log(job_id, f"sensor {profile.name} stopped\n")
        except SensorError as error:
            raise JobFailedError(str(error)) from error
        return {"network": profile.name, **outcome}


def _read_json(path: Path) -> object:
    if not path.is_file():
        return None
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None


def _bounded(result: dict[str, Any] | None) -> dict[str, Any] | None:
    """Keep results small: an oversized report is replaced by its keys."""
    if result is None:
        return None
    text = json.dumps(result, default=str)
    if len(text.encode()) <= MAX_RESULT_BYTES:
        bounded: dict[str, Any] = json.loads(text)
        return bounded
    report = result.get("report")
    trimmed = {key: value for key, value in result.items() if key != "report"}
    if isinstance(report, dict):
        trimmed["report"] = {"truncated": True, "keys": sorted(report)[:64]}
    return trimmed


def _display(argv: list[str]) -> list[str]:
    """The command as logged: the reason argument may be long, so it is shortened."""
    shown = []
    for index, part in enumerate(argv):
        shown.append(part if index == 0 or argv[index - 1] != "--reason" else '"<reason>"')
    return shown
