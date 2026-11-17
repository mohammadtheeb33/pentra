"""Control-plane endpoints: networks, training, model lifecycle, services and sensors.

Everything happens inside the request's workspace: an operator sees that workspace's
networks and their sensor jobs, plus (platform administrators only) the platform jobs and
the host report. Every mutation needs ``control:manage`` (admin), administration of the
workspace for its networks, and a reason; it only *records* a request. The control worker
on the deployment host executes it and writes progress back, so the API process never
trains, starts services or opens a capture itself.
"""

from datetime import UTC, datetime, timedelta
from typing import Annotated, Any, Literal
from uuid import UUID, uuid4

from fastapi import APIRouter, HTTPException, Query, Request, Response
from pydantic import BaseModel, Field, ValidationError
from sqlalchemy import ColumnElement, func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from apps.operator_api import readers
from apps.operator_api.app import PageNumber, PageSize, Space, User, _state
from packages.control.contracts import (
    FINISHED,
    NETWORK_JOBS,
    NetworkProfileInput,
    NoveltyLearnParams,
    TrainParams,
    canonical_params,
    first_error,
)
from packages.control.readiness import baseline_readiness, data_range, training_readiness
from packages.control.repository import ControlError, ControlRepository
from packages.control.sensors import agent_environment, env_file
from packages.database.models import (
    AgentRecord,
    ControlJobRecord,
    ControlWorkerRecord,
    ModelVersionEventRecord,
    ModelVersionRecord,
    NetworkProfileRecord,
    SecurityEventRecord,
)
from packages.security.authorization import AuthorizationError, Principal, authorize
from packages.workspaces import WorkspaceContext, is_platform_admin
from packages.workspaces import scope as in_space

router = APIRouter(prefix="/api/v1/operator", tags=["control"])
WORKER_STALE_AFTER = timedelta(seconds=90)
"""A worker whose last heartbeat is older is reported offline."""


class JobRequest(BaseModel):
    """A control job as an administrator submits it."""

    kind: str = Field(max_length=32)
    params: dict[str, Any]
    reason: str = Field(min_length=10, max_length=1000)


class ReasonBody(BaseModel):
    """The audited reason of a profile status change or a cancellation."""

    reason: str = Field(min_length=10, max_length=1000)


class ThisDeviceRequest(BaseModel):
    """Connect the network this ADIS host is on, as the worker detected it."""

    name: str = Field(default="home", pattern=r"^[a-z0-9][a-z0-9-]{1,62}$")
    description: str = Field(default="", max_length=500)
    authorized: Literal[True]
    """The operator confirms they own this network or may monitor it."""
    capture: Literal["auto", "packets", "windows_logs"] = "auto"
    """``auto``: packet capture when Npcap/libpcap works on the host, else Windows logs."""


class ReadinessRequest(BaseModel):
    """A training or baseline request to measure before it is queued."""

    kind: Literal["train", "baseline"]
    params: dict[str, Any]


def _require_admin(user: Principal) -> None:
    try:
        authorize(user, "control:manage")
    except AuthorizationError as error:
        raise HTTPException(
            status_code=403, detail="Only an admin may change the system"
        ) from error


def _require_workspace_admin(space: WorkspaceContext) -> None:
    if not space.can_manage:
        raise HTTPException(
            status_code=403, detail="Only this workspace's admins may change its networks"
        )


def _visible_jobs(user: Principal, space: WorkspaceContext) -> ColumnElement[bool]:
    """Jobs of the workspace's networks; platform jobs for platform administrators."""
    here = ControlJobRecord.workspace_id == space.id
    if is_platform_admin(user):
        return or_(here, ControlJobRecord.workspace_id.is_(None))
    return here


def _iso(value: datetime | None) -> str | None:
    return readers.iso(value)


def job_view(row: ControlJobRecord, *, with_log: bool = False) -> dict[str, Any]:
    """A job without its log unless asked; the log is the bounded process output tail."""
    view: dict[str, Any] = {
        "id": str(row.id),
        "kind": row.kind,
        "params": row.params,
        "status": row.status,
        "requested_by": row.requested_by,
        "reason": row.reason,
        "worker_id": row.worker_id,
        "result": row.result,
        "error": row.error,
        "cancel_requested_at": _iso(row.cancel_requested_at),
        "created_at": _iso(row.created_at),
        "started_at": _iso(row.started_at),
        "finished_at": _iso(row.finished_at),
    }
    if with_log:
        view["log"] = row.log
    return view


def profile_view(row: NetworkProfileRecord) -> dict[str, Any]:
    """A monitored network; its settings never hold a credential."""
    return {
        "id": str(row.id),
        "workspace_id": str(row.workspace_id),
        "agent_id": str(row.agent_id) if row.agent_id else None,
        "name": row.name,
        "description": row.description,
        "source_kind": row.source_kind,
        "cidrs": row.cidrs,
        "settings": row.settings,
        "deployment": row.settings.get("deployment", "this_host"),
        "scope_mode": row.scope_mode,
        "status": row.status,
        "authorized_by": row.authorized_by,
        "authorization_note": row.authorization_note,
        "created_at": _iso(row.created_at),
        "updated_at": _iso(row.updated_at),
    }


def _worker_view(
    row: ControlWorkerRecord, now: datetime, *, full: bool, networks: set[str]
) -> dict[str, Any]:
    """A worker, with its host report for platform administrators.

    Other operators see only its sensors of the workspace's networks.
    """
    report = row.report
    if not full:
        sensors = report.get("sensors") if isinstance(report, dict) else None
        report = {
            "sensors": [
                sensor
                for sensor in sensors or []
                if isinstance(sensor, dict) and sensor.get("network_id") in networks
            ]
        }
    return {
        "worker_id": row.worker_id,
        "hostname": row.hostname if full else "",
        "started_at": _iso(row.started_at),
        "heartbeat_at": _iso(row.heartbeat_at),
        "online": now - row.heartbeat_at <= WORKER_STALE_AFTER,
        "report": report,
    }


# --- overview, workers and jobs ---------------------------------------------------------


@router.get("/control/overview")
async def control_overview(request: Request, user: User, space: Space) -> dict[str, Any]:
    """Control workers with their host reports, and visible job counts by status."""
    async with _state(request).database.session() as session:
        now = await session.scalar(select(func.now()))
        networks = {
            str(network_id)
            for network_id in (await session.execute(in_space.network_ids(space))).scalars()
        }
        workers = list(
            (
                await session.execute(
                    select(ControlWorkerRecord).order_by(ControlWorkerRecord.heartbeat_at.desc())
                )
            ).scalars()
        )
        counts = (
            await session.execute(
                select(ControlJobRecord.status, func.count())
                .where(_visible_jobs(user, space))
                .group_by(ControlJobRecord.status)
            )
        ).all()
    if now is None:  # pragma: no cover - now() always returns a value
        raise HTTPException(status_code=503, detail="Database clock unavailable")
    return {
        "now": _iso(now),
        "workers": [
            _worker_view(worker, now, full=is_platform_admin(user), networks=networks)
            for worker in workers
        ],
        "platform_admin": is_platform_admin(user),
        "jobs": {status: int(count) for status, count in counts},
    }


@router.get("/control/jobs")
async def jobs(
    request: Request,
    user: User,
    space: Space,
    page: PageNumber = 1,
    size: PageSize = 50,
    status: Annotated[str | None, Query(max_length=16)] = None,
    kind: Annotated[str | None, Query(max_length=32)] = None,
) -> dict[str, Any]:
    """Visible requested jobs, newest first."""
    statement = select(ControlJobRecord).where(_visible_jobs(user, space))
    if status:
        statement = statement.where(ControlJobRecord.status == status)
    if kind:
        statement = statement.where(ControlJobRecord.kind == kind)
    statement = statement.order_by(ControlJobRecord.created_at.desc(), ControlJobRecord.id.desc())
    async with _state(request).database.session() as session:
        return await readers.page(
            session, statement, page_number=page, page_size=size, projector=job_view
        )


@router.get("/control/jobs/{job_id}")
async def job_detail(request: Request, user: User, space: Space, job_id: UUID) -> dict[str, Any]:
    """One visible job with its output tail."""
    async with _state(request).database.session() as session:
        row = await session.scalar(
            select(ControlJobRecord).where(
                ControlJobRecord.id == job_id, _visible_jobs(user, space)
            )
        )
    if row is None:
        raise HTTPException(status_code=404, detail="Job not found")
    return job_view(row, with_log=True)


@router.post("/control/jobs", status_code=201)
async def create_job(
    request: Request, user: User, space: Space, body: JobRequest
) -> dict[str, Any]:
    """Record an administrator's request for the control worker."""
    _require_admin(user)
    try:
        params = canonical_params(body.kind, body.params)
    except (ValidationError, ValueError) as error:
        raise HTTPException(status_code=422, detail=first_error(error)) from error
    async with _state(request).database.transaction() as session:
        workspace_id = await _check_preconditions(session, body.kind, params, space)
        repository = ControlRepository(session)
        job = await repository.enqueue(
            kind=body.kind,
            params=params,
            requested_by=user.actor_id,
            reason=body.reason,
            workspace_id=workspace_id,
        )
        await repository.audit(
            event_type="control.requested",
            actor_id=user.actor_id,
            resource_type="control_job",
            resource_id=job.id,
            after_state={"kind": job.kind, "params": params, "status": job.status},
            metadata={"reason": body.reason},
        )
        return job_view(job, with_log=True)


@router.post("/control/jobs/{job_id}/cancel")
async def cancel_job(
    request: Request, user: User, space: Space, job_id: UUID, body: ReasonBody
) -> dict[str, Any]:
    """Cancel a queued job, or ask the worker to stop a running one."""
    _require_admin(user)
    async with _state(request).database.transaction() as session:
        visible = await session.scalar(
            select(ControlJobRecord.id).where(
                ControlJobRecord.id == job_id, _visible_jobs(user, space)
            )
        )
        if visible is None:
            raise HTTPException(status_code=409, detail="job not found")
        repository = ControlRepository(session)
        try:
            job = await repository.request_cancel(job_id)
        except ControlError as error:
            raise HTTPException(status_code=409, detail=str(error)) from error
        await repository.audit(
            event_type=(
                "control.cancelled" if job.status == "cancelled" else "control.cancel_requested"
            ),
            actor_id=user.actor_id,
            resource_type="control_job",
            resource_id=job.id,
            after_state={"kind": job.kind, "status": job.status},
            metadata={"reason": body.reason},
        )
        return job_view(job, with_log=True)


async def _check_preconditions(
    session: AsyncSession, kind: str, params: dict[str, Any], space: WorkspaceContext
) -> UUID | None:
    """Refuse requests the worker could only fail, with a reason the operator can act on.

    Returns the workspace of the network a network job acts on (``None`` for platform jobs).
    """
    workspace_id = None
    if kind in NETWORK_JOBS:
        profile = await session.scalar(
            select(NetworkProfileRecord).where(
                NetworkProfileRecord.id == UUID(params["network_id"]), in_space.networks(space)
            )
        )
        if profile is None:
            raise HTTPException(status_code=404, detail="Network not found")
        _require_workspace_admin(space)
        workspace_id = space.id
        if kind in {"train_network_detectors", "calibrate_network_fusion", "train_known_threat"}:
            await _check_network_versions(session, kind, params)
        if kind == "start_sensor" and profile.status != "active":
            raise HTTPException(status_code=409, detail="Reactivate the network first")
        if kind in {"start_sensor", "stop_sensor"} and (
            profile.settings.get("deployment") == "remote_host"
        ):
            raise HTTPException(
                status_code=409,
                detail="This network's sensor runs on another host: use its agent configuration",
            )
    elif kind == "check_novelty_drift":
        baseline = await session.get(ControlJobRecord, UUID(params["baseline_job_id"]))
        if (
            baseline is None
            or baseline.kind != "learn_novelty_baseline"
            or baseline.status != "succeeded"
        ):
            raise HTTPException(
                status_code=409, detail="Choose a baseline from a succeeded learning job"
            )
    elif kind in {"activate_model", "retire_model"}:
        version = await session.scalar(
            select(ModelVersionRecord).where(
                ModelVersionRecord.model_name == params["model_name"],
                ModelVersionRecord.version == params["version"],
            )
        )
        if version is None:
            raise HTTPException(status_code=404, detail="Model version not found")
        allowed = {"candidate", "retired"} if kind == "activate_model" else {"active"}
        if version.status not in allowed:
            verb = "activated" if kind == "activate_model" else "retired"
            raise HTTPException(
                status_code=409, detail=f"A {version.status} version cannot be {verb}"
            )
    elif kind in {"train_isolation_forest", "train_autoencoder"}:
        taken = await session.scalar(
            select(ModelVersionRecord.id).where(
                ModelVersionRecord.model_name == params["model_name"],
                ModelVersionRecord.version == params["model_version"],
            )
        )
        if taken is not None:
            raise HTTPException(status_code=409, detail="That model version already exists")
    pending = await session.scalar(
        select(func.count())
        .select_from(ControlJobRecord)
        .where(ControlJobRecord.status.not_in(FINISHED), ControlJobRecord.kind == kind)
        .where(ControlJobRecord.params == params)
    )
    if pending:
        raise HTTPException(status_code=409, detail="The same request is already queued or running")
    return workspace_id


async def _check_network_versions(session: AsyncSession, kind: str, params: dict[str, Any]) -> None:
    """Refuse a network job whose model versions already exist (versions are immutable)."""
    network = UUID(params["network_id"])
    prefixes = {
        "train_network_detectors": ("if", "ae", "novelty"),
        "calibrate_network_fusion": ("calibration",),
        "train_known_threat": ("known",),
    }[kind]
    names = [f"{prefix}-{network.hex}" for prefix in prefixes]
    taken = await session.scalar(
        select(ModelVersionRecord.id).where(
            ModelVersionRecord.model_name.in_(names),
            ModelVersionRecord.version == params["model_version"],
        )
    )
    if taken is not None:
        raise HTTPException(status_code=409, detail="That model version already exists")


# --- training -------------------------------------------------------------------------


@router.get("/training/data-range")
async def training_data_range(request: Request, user: User) -> dict[str, Any]:
    """The stored feature vectors' time ranges, hosts and feature schemas."""
    async with _state(request).database.session() as session:
        return await data_range(session)


@router.post("/training/readiness")
async def readiness(request: Request, user: User, body: ReadinessRequest) -> dict[str, Any]:
    """Measure a training or baseline request against the stored data, without queuing it."""
    try:
        if body.kind == "train":
            plan = TrainParams.model_validate(body.params)
        else:
            window = NoveltyLearnParams.model_validate(body.params)
    except ValidationError as error:
        raise HTTPException(status_code=422, detail=first_error(error)) from error
    async with _state(request).database.session() as session:
        if body.kind == "train":
            return await training_readiness(session, plan)
        return await baseline_readiness(session, window)


@router.get("/models/{version_id}/events")
async def model_events(request: Request, user: User, version_id: UUID) -> dict[str, Any]:
    """A model version's lifecycle journal (registration, candidate, activation, ...)."""
    async with _state(request).database.session() as session:
        rows = list(
            (
                await session.execute(
                    select(ModelVersionEventRecord)
                    .where(ModelVersionEventRecord.version_id == version_id)
                    .order_by(ModelVersionEventRecord.created_at)
                    .limit(200)
                )
            ).scalars()
        )
    return {
        "items": [
            {
                "id": str(row.id),
                "action": row.action,
                "from_status": row.from_status,
                "to_status": row.to_status,
                "actor": row.actor,
                "reason": row.reason,
                "created_at": _iso(row.created_at),
            }
            for row in rows
        ]
    }


# --- networks -------------------------------------------------------------------------


@router.get("/networks")
async def networks(
    request: Request,
    user: User,
    space: Space,
    page: PageNumber = 1,
    size: PageSize = 50,
    status: Annotated[Literal["active", "archived"] | None, Query()] = None,
) -> dict[str, Any]:
    """The workspace's monitored networks, newest first."""
    statement = select(NetworkProfileRecord).where(in_space.networks(space))
    if status:
        statement = statement.where(NetworkProfileRecord.status == status)
    statement = statement.order_by(NetworkProfileRecord.created_at.desc())
    async with _state(request).database.session() as session:
        return await readers.page(
            session, statement, page_number=page, page_size=size, projector=profile_view
        )


@router.post("/networks", status_code=201)
async def create_network(
    request: Request, user: User, space: Space, body: dict[str, Any]
) -> dict[str, Any]:
    """Register, in the workspace, a network its owner is authorized to monitor."""
    _require_admin(user)
    _require_workspace_admin(space)
    try:
        profile = NetworkProfileInput.model_validate(body)
        settings = profile.stored_settings()
        agent_environment(
            name=profile.name,
            source_kind=profile.source_kind,
            cidrs=profile.cidrs,
            settings=settings,
            server_url=_state(request).sensor_server_url,
            data_dir=".adis-sensors/validation",
        )
    except (ValidationError, ValueError) as error:
        raise HTTPException(status_code=422, detail=first_error(error)) from error
    async with _state(request).database.transaction() as session:
        repository = ControlRepository(session)
        try:
            row = await repository.create_profile(
                workspace_id=space.id,
                agent_id=uuid4(),
                name=profile.name,
                description=profile.description,
                source_kind=profile.source_kind,
                cidrs=profile.cidrs,
                settings=settings,
                authorized_by=user.actor_id,
                authorization_note=profile.authorization_note,
                scope_mode=profile.effective_scope_mode,
            )
        except ControlError as error:
            raise HTTPException(status_code=409, detail=str(error)) from error
        await repository.audit(
            event_type="network.registered",
            actor_id=user.actor_id,
            resource_type="network",
            resource_id=row.id,
            after_state={
                "workspace_id": str(space.id),
                "name": row.name,
                "source_kind": row.source_kind,
                "cidrs": row.cidrs,
                "settings": settings,
                "scope_mode": row.scope_mode,
            },
            metadata={"authorization_note": row.authorization_note},
        )
        return profile_view(row)


@router.get("/networks/{network_id}")
async def network_detail(
    request: Request, user: User, space: Space, network_id: UUID
) -> dict[str, Any]:
    """A network with its sensor's telemetry: agent registration and recent event counts."""
    async with _state(request).database.session() as session:
        row = await _network(session, network_id, space)
        agent = await session.get(AgentRecord, row.agent_id) if row.agent_id is not None else None
        now = datetime.now(UTC)
        counts: dict[str, int] = {}
        for label, hours in (("last_hour", 1), ("last_day", 24)):
            counts[label] = int(
                await session.scalar(
                    select(func.count())
                    .select_from(SecurityEventRecord)
                    .where(
                        SecurityEventRecord.network_id == row.id,
                        SecurityEventRecord.received_at >= now - timedelta(hours=hours),
                    )
                )
                or 0
            )
        latest = await session.scalar(
            select(func.max(SecurityEventRecord.received_at)).where(
                SecurityEventRecord.network_id == row.id
            )
        )
    return {
        **profile_view(row),
        "agent": readers.agent(agent) if agent is not None else None,
        "events": counts,
        "latest_event_at": _iso(latest),
    }


@router.get("/networks/{network_id}/agent-env")
async def network_agent_env(
    request: Request, user: User, space: Space, network_id: UUID
) -> Response:
    """The agent ``.env`` to run this network's sensor on another host (no token inside).

    Its first lines say which agent identity to install: events count for this network
    only when the agent speaks with that id.
    """
    async with _state(request).database.session() as session:
        row = await _network(session, network_id, space)
    try:
        env = agent_environment(
            name=row.name,
            source_kind=row.source_kind,
            cidrs=row.cidrs,
            settings=row.settings,
            server_url=_state(request).sensor_server_url,
            data_dir=".adis-agent",
        )
    except ValueError as error:
        raise HTTPException(status_code=409, detail=str(error)) from error
    identity = (
        f"# Network {row.name}: before the first start, write this line to\n"
        f"# <AGENT_DATA_DIR>/agent_id so the sensor's events reach this network:\n"
        f"# {row.agent_id}\n"
    )
    return Response(
        content=identity + env_file(env),
        media_type="text/plain; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="adis-sensor-{row.name}.env"'},
    )


@router.post("/networks/{network_id}/{command}")
async def network_status(
    request: Request,
    user: User,
    space: Space,
    network_id: UUID,
    command: Literal["archive", "activate"],
    body: ReasonBody,
) -> dict[str, Any]:
    """Archive or reactivate a network (networks are never deleted)."""
    _require_admin(user)
    _require_workspace_admin(space)
    async with _state(request).database.transaction() as session:
        await _network(session, network_id, space)
        repository = ControlRepository(session)
        try:
            row = await repository.set_profile_status(
                network_id, "archived" if command == "archive" else "active"
            )
        except ControlError as error:
            raise HTTPException(status_code=404, detail=str(error)) from error
        await repository.audit(
            event_type="network.archived" if command == "archive" else "network.activated",
            actor_id=user.actor_id,
            resource_type="network",
            resource_id=row.id,
            after_state={"status": row.status},
            metadata={"reason": body.reason},
        )
        return profile_view(row)


async def _network(
    session: AsyncSession, network_id: UUID, space: WorkspaceContext
) -> NetworkProfileRecord:
    """A network of the workspace.

    Raises:
        HTTPException: 404 when it does not exist here.
    """
    row = await session.scalar(
        select(NetworkProfileRecord).where(
            NetworkProfileRecord.id == network_id, in_space.networks(space)
        )
    )
    if row is None:
        raise HTTPException(status_code=404, detail="Network not found")
    return row


async def _this_host(session: AsyncSession) -> tuple[dict[str, Any], bool]:
    """The detected local network and capture support of the freshest online worker.

    Raises:
        HTTPException: 409 when no worker is online or it found no private network.
    """
    now = await session.scalar(select(func.now()))
    worker = await session.scalar(
        select(ControlWorkerRecord).order_by(ControlWorkerRecord.heartbeat_at.desc()).limit(1)
    )
    if worker is None or now is None or now - worker.heartbeat_at > WORKER_STALE_AFTER:
        raise HTTPException(
            status_code=409, detail="Start the control worker on this computer first"
        )
    listing = worker.report.get("interfaces") if isinstance(worker.report, dict) else None
    listing = listing if isinstance(listing, dict) else {}
    network = listing.get("local_network")
    if not isinstance(network, dict) or not network.get("cidr"):
        raise HTTPException(
            status_code=409, detail="This computer is not connected to a private network"
        )
    return network, bool(listing.get("capture_available"))


@router.post("/networks/this-device", status_code=201)
async def connect_this_device(
    request: Request, user: User, space: Space, body: ThisDeviceRequest
) -> dict[str, Any]:
    """Connect the network this computer is on, and start its sensor, in one request.

    The worker's host report supplies the interface and the network (its default route's
    private subnet). With packet capture available the sensor records flows on that
    interface (this computer's own traffic: promiscuous mode stays off); otherwise it
    reads this computer's Windows System and Application logs.
    """
    _require_admin(user)
    _require_workspace_admin(space)
    async with _state(request).database.session() as session:
        detected, capture = await _this_host(session)
    use_packets = body.capture == "packets" or (body.capture == "auto" and capture)
    if body.capture == "packets" and not capture:
        raise HTTPException(
            status_code=409, detail="Packet capture needs Npcap on this computer: install it first"
        )
    source: dict[str, Any] = (
        {"interface": detected["interface"], "promiscuous": False, "snaplen": 160}
        if use_packets
        else {"channels": ["System", "Application"], "security_enabled": False}
    )
    gateway = detected.get("gateway") or "?"
    note = (
        f"Connected from the console by its owner: the network of this computer "
        f"({detected['address']} via {gateway}), confirmed as owned or authorized."
    )
    try:
        profile = NetworkProfileInput.model_validate(
            {
                "name": body.name,
                "description": body.description
                or f"{detected['cidr']} via {detected.get('interface', '')}",
                "source_kind": "live_capture" if use_packets else "windows_logs",
                "cidrs": [detected["cidr"]],
                "settings": source,
                "deployment": "this_host",
                "authorization_note": note,
                "authorized": True,
            }
        )
        settings = profile.stored_settings()
    except (ValidationError, ValueError) as error:
        raise HTTPException(status_code=422, detail=first_error(error)) from error
    async with _state(request).database.transaction() as session:
        repository = ControlRepository(session)
        try:
            row = await repository.create_profile(
                workspace_id=space.id,
                agent_id=uuid4(),
                name=profile.name,
                description=profile.description,
                source_kind=profile.source_kind,
                cidrs=profile.cidrs,
                settings=settings,
                authorized_by=user.actor_id,
                authorization_note=profile.authorization_note,
                scope_mode=profile.effective_scope_mode,
            )
        except ControlError as error:
            raise HTTPException(status_code=409, detail=str(error)) from error
        await repository.audit(
            event_type="network.registered",
            actor_id=user.actor_id,
            resource_type="network",
            resource_id=row.id,
            after_state={
                "workspace_id": str(space.id),
                "name": row.name,
                "source_kind": row.source_kind,
                "cidrs": row.cidrs,
                "settings": settings,
                "scope_mode": row.scope_mode,
            },
            metadata={"authorization_note": note, "connected_from": "this_device"},
        )
        params = canonical_params("start_sensor", {"network_id": str(row.id)})
        reason = f"Start the sensor of {row.name}, connected from this device"
        job = await repository.enqueue(
            kind="start_sensor",
            params=params,
            requested_by=user.actor_id,
            reason=reason,
            workspace_id=space.id,
        )
        await repository.audit(
            event_type="control.requested",
            actor_id=user.actor_id,
            resource_type="control_job",
            resource_id=job.id,
            after_state={"kind": job.kind, "params": params, "status": job.status},
            metadata={"reason": reason},
        )
        return {"network": profile_view(row), "job": job_view(job, with_log=True)}
