"""Authenticated, bounded REST and WebSocket surface for ADIS operators."""

import asyncio
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from datetime import UTC, datetime, timedelta
from typing import Annotated, Any, Literal, cast
from uuid import UUID

import httpx
from fastapi import (
    APIRouter,
    Depends,
    FastAPI,
    HTTPException,
    Query,
    Request,
    WebSocket,
    WebSocketDisconnect,
)
from fastapi.middleware.cors import CORSMiddleware
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from pydantic import BaseModel, Field
from sqlalchemy import select, tuple_
from starlette.datastructures import State

from apps.operator_api import readers
from apps.operator_api.auth import AuthenticationError, OperatorAuthenticator
from apps.operator_api.settings import OperatorApiSettings
from apps.response_engine.settings import config_version
from packages.database import Database
from packages.database.models import (
    AgentRecord,
    AnomalyResultRecord,
    AuditLogRecord,
    ImmuneMemoryRecord,
    ModelVersionRecord,
    ResponseActionRecord,
    SecurityEventRecord,
    ThreatRecord,
)
from packages.execution.errors import InvalidRequestError, NotFoundError
from packages.execution.operations import OperatorPolicy, ResponseOperations
from packages.security.authorization import AuthorizationError, Principal

router = APIRouter(prefix="/api/v1/operator", tags=["operator"])
bearer = HTTPBearer(auto_error=False)


class CommandBody(BaseModel):
    """Reason recorded in the Phase 4 audit for a response command."""

    reason: str = Field(min_length=10, max_length=1000)


def _state(request: Request) -> State:
    return cast(State, request.app.state)


async def principal(
    request: Request,
    credentials: Annotated[HTTPAuthorizationCredentials | None, Depends(bearer)],
) -> Principal:
    """Authenticate a browser's Supabase access token on every HTTP request."""
    if credentials is None or credentials.scheme.lower() != "bearer":
        raise HTTPException(status_code=401, detail="Sign in to continue")
    try:
        authenticator: OperatorAuthenticator = _state(request).authenticator
        return await authenticator.authenticate(credentials.credentials)
    except AuthenticationError as error:
        raise HTTPException(status_code=401, detail="Session expired or access denied") from error


User = Annotated[Principal, Depends(principal)]
PageNumber = Annotated[int, Query(ge=1, le=1000)]
PageSize = Annotated[int, Query(ge=1, le=100)]


@router.get("/me")
async def me(user: User) -> dict[str, Any]:
    """Return the role and server-authorized permissions for the current subject."""
    return {"id": user.actor_id, "role": user.role, "permissions": sorted(user.permissions)}


@router.get("/status")
async def status(request: Request, user: User) -> dict[str, Any]:
    """Report only dependency states this service can measure."""
    health = await _state(request).database.health_check()
    return {
        "api": "healthy",
        "database": "healthy" if health.healthy else "unavailable",
        "kafka": "unknown",
        "redis": "unknown",
        "detector": "unknown",
        "response_engine": "unknown",
    }


@router.get("/overview")
async def overview(request: Request, user: User, range_hours: int = 24) -> dict[str, Any]:
    """Return database-side aggregates for a bounded operator time range."""
    if range_hours not in {1, 24, 168, 720}:
        raise HTTPException(status_code=422, detail="Choose 1, 24, 168 or 720 hours")
    async with _state(request).database.session() as session:
        return await readers.overview(session, range_hours)


@router.get("/events")
async def events(
    request: Request,
    user: User,
    page: PageNumber = 1,
    size: PageSize = 50,
    severity: str | None = None,
    event_type: str | None = None,
    host: str | None = None,
    source: str | None = None,
    search: Annotated[str | None, Query(max_length=64)] = None,
) -> dict[str, Any]:
    """Paginate projected events without returning raw telemetry payloads."""
    statement = select(SecurityEventRecord)
    if severity:
        statement = statement.where(SecurityEventRecord.severity_hint == severity)
    if event_type:
        statement = statement.where(SecurityEventRecord.event_type == event_type)
    if host:
        statement = statement.where(SecurityEventRecord.host_id == host)
    if source:
        statement = statement.where(SecurityEventRecord.source_name == source)
    if search:
        statement = statement.where(SecurityEventRecord.host_id.icontains(search, autoescape=True))
    statement = statement.order_by(
        SecurityEventRecord.timestamp.desc(), SecurityEventRecord.id.desc()
    )
    async with _state(request).database.session() as session:
        return await readers.page(
            session, statement, page_number=page, page_size=size, projector=readers.event
        )


@router.get("/anomalies")
async def anomalies(
    request: Request,
    user: User,
    page: PageNumber = 1,
    size: PageSize = 50,
    level: Literal["none", "low", "medium", "high", "critical", "unleveled"] | None = None,
    host: Annotated[str | None, Query(max_length=255)] = None,
    degraded: bool | None = None,
) -> dict[str, Any]:
    """Paginate final fusion results, preserving component/final score distinction.

    ``level=unleveled`` selects results stored before dynamic detection levels existed.
    """
    statement = select(AnomalyResultRecord)
    if level == "unleveled":
        statement = statement.where(AnomalyResultRecord.detection_level.is_(None))
    elif level:
        statement = statement.where(AnomalyResultRecord.detection_level == level)
    if host:
        statement = statement.where(AnomalyResultRecord.host_id == host)
    if degraded is not None:
        statement = statement.where(AnomalyResultRecord.degraded.is_(degraded))
    statement = statement.order_by(
        AnomalyResultRecord.created_at.desc(), AnomalyResultRecord.id.desc()
    )
    async with _state(request).database.session() as session:
        return await readers.page(
            session, statement, page_number=page, page_size=size, projector=readers.anomaly
        )


@router.get("/threats")
async def threats(
    request: Request,
    user: User,
    page: PageNumber = 1,
    size: PageSize = 50,
    status: str | None = None,
    severity: str | None = None,
    known: bool | None = None,
    host: str | None = None,
    cluster: UUID | None = None,
    range_hours: int | None = None,
    search: Annotated[str | None, Query(max_length=64)] = None,
) -> dict[str, Any]:
    """Filter and paginate threats using indexed database columns."""
    if range_hours is not None and range_hours not in {1, 24, 168, 720}:
        raise HTTPException(status_code=422, detail="Choose 1, 24, 168 or 720 hours")
    statement = select(ThreatRecord)
    if status:
        statement = statement.where(ThreatRecord.status == status)
    if severity:
        statement = statement.where(ThreatRecord.severity == severity)
    if known is not None:
        statement = statement.where(ThreatRecord.known_threat.is_(known))
    if host:
        statement = statement.where(ThreatRecord.host_id == host)
    if cluster:
        statement = statement.where(ThreatRecord.cluster_id == cluster)
    if range_hours:
        statement = statement.where(
            ThreatRecord.last_seen >= datetime.now(UTC) - timedelta(hours=range_hours)
        )
    if search:
        statement = statement.where(ThreatRecord.host_id.icontains(search, autoescape=True))
    statement = statement.order_by(ThreatRecord.last_seen.desc(), ThreatRecord.id.desc())
    async with _state(request).database.session() as session:
        return await readers.page(
            session, statement, page_number=page, page_size=size, projector=readers.threat
        )


@router.get("/threats/{threat_id}")
async def threat_detail(request: Request, user: User, threat_id: UUID) -> dict[str, Any]:
    """Trace one threat through its real events, anomalies, decisions and responses."""
    async with _state(request).database.session() as session:
        result = await readers.threat_detail(session, threat_id)
    if result is None:
        raise HTTPException(status_code=404, detail="Threat not found")
    return result


@router.get("/threats/{threat_id}/graph")
async def threat_graph(request: Request, user: User, threat_id: UUID) -> dict[str, Any]:
    """A small graph made only from stored threat-scoped relationships."""
    async with _state(request).database.session() as session:
        detail = await readers.threat_detail(session, threat_id)
    if detail is None:
        raise HTTPException(status_code=404, detail="Threat not found")
    root = f"threat:{threat_id}"
    host = f"host:{detail['host_id']}"
    nodes: list[dict[str, str]] = [
        {
            "id": root,
            "type": "threat",
            "label": str(threat_id)[:8],
            "severity": detail["severity"],
            "at": detail["last_seen"],
        },
        {"id": host, "type": "host", "label": detail["host_id"]},
    ]
    edges: list[dict[str, str]] = [{"source": host, "target": root, "type": "affected_by"}]
    for category, relation in (
        ("events", "contains"),
        ("anomalies", "associated_with"),
        ("responses", "responded_by"),
    ):
        for item in detail[category]:
            node_id = f"{category[:-1]}:{item['id']}"
            node: dict[str, str] = {
                "id": node_id,
                "type": category[:-1],
                "label": item["id"][:8],
            }
            if category == "events":
                node["at"] = item["timestamp"]
                if item["severity"]:
                    node["severity"] = item["severity"]
            elif category == "anomalies":
                node["at"] = item["created_at"]
            else:
                node["at"] = item["created_at"]
            nodes.append(node)
            edges.append({"source": root, "target": node_id, "type": relation})
    if detail["cluster_id"]:
        cluster_id = f"cluster:{detail['cluster_id']}"
        nodes.append({"id": cluster_id, "type": "cluster", "label": detail["cluster_id"][:8]})
        edges.append({"source": root, "target": cluster_id, "type": "belongs_to"})
    return {"nodes": nodes, "edges": edges, "truncated": detail["lineage_truncated"]}


@router.get("/memory")
async def memory(
    request: Request, user: User, page: PageNumber = 1, size: PageSize = 50
) -> dict[str, Any]:
    """Expose persisted known-threat flags without fabricating memory aggregates."""
    statement = (
        select(ThreatRecord)
        .where(ThreatRecord.known_threat.is_(True))
        .order_by(ThreatRecord.last_seen.desc(), ThreatRecord.id.desc())
    )
    async with _state(request).database.session() as session:
        result = await readers.page(
            session, statement, page_number=page, page_size=size, projector=readers.threat
        )
    result["aggregate_available"] = False
    return result


@router.get("/memory/aggregates")
async def memory_aggregates(
    request: Request, user: User, page: PageNumber = 1, size: PageSize = 50
) -> dict[str, Any]:
    """Phase 5 immune memory per behavior fingerprint: advisory context, never authorization."""
    statement = select(ImmuneMemoryRecord).order_by(
        ImmuneMemoryRecord.last_seen.desc(), ImmuneMemoryRecord.id.desc()
    )
    async with _state(request).database.session() as session:
        return await readers.page(
            session, statement, page_number=page, page_size=size, projector=readers.memory_aggregate
        )


@router.get("/models")
async def models(
    request: Request, user: User, page: PageNumber = 1, size: PageSize = 50
) -> dict[str, Any]:
    """List measured registry versions; model lifecycle stays on its audited backend CLI."""
    statement = select(ModelVersionRecord).order_by(ModelVersionRecord.created_at.desc())
    async with _state(request).database.session() as session:
        return await readers.page(
            session, statement, page_number=page, page_size=size, projector=readers.model
        )


@router.get("/agents")
async def agents(
    request: Request, user: User, page: PageNumber = 1, size: PageSize = 50
) -> dict[str, Any]:
    """List registered telemetry agents and their last contact."""
    statement = select(AgentRecord).order_by(AgentRecord.last_seen.desc().nulls_last())
    async with _state(request).database.session() as session:
        return await readers.page(
            session, statement, page_number=page, page_size=size, projector=readers.agent
        )


@router.get("/responses")
async def responses(
    request: Request,
    user: User,
    page: PageNumber = 1,
    size: PageSize = 50,
    status: str | None = None,
    action: str | None = None,
    dry_run: bool | None = None,
) -> dict[str, Any]:
    """Paginate response states without exposing adapter internals."""
    statement = select(ResponseActionRecord)
    if status:
        statement = statement.where(ResponseActionRecord.status == status)
    if action:
        statement = statement.where(ResponseActionRecord.action_type == action)
    if dry_run is not None:
        statement = statement.where(ResponseActionRecord.dry_run.is_(dry_run))
    statement = statement.order_by(ResponseActionRecord.created_at.desc())
    async with _state(request).database.session() as session:
        return await readers.page(
            session, statement, page_number=page, page_size=size, projector=readers.response
        )


@router.get("/responses/{response_id}")
async def response_detail(request: Request, user: User, response_id: UUID) -> dict[str, Any]:
    """Return one response's current lifecycle state."""
    async with _state(request).database.session() as session:
        row = await session.get(ResponseActionRecord, response_id)
    if row is None:
        raise HTTPException(status_code=404, detail="Response not found")
    return readers.response(row)


@router.post("/responses/{response_id}/{command}")
async def command_response(
    request: Request,
    user: User,
    response_id: UUID,
    command: Literal["approve", "reject", "rollback"],
    body: CommandBody,
) -> dict[str, str]:
    """Record an operator decision through Phase 4's audited, locked operations."""
    operations: ResponseOperations = _state(request).operations
    method = {
        "approve": operations.approve,
        "reject": operations.reject,
        "rollback": operations.request_rollback,
    }[command]
    try:
        result = await method(response_id, actor=user.actor_id, reason=body.reason)
    except AuthorizationError as error:
        raise HTTPException(status_code=403, detail="Not permitted for this response") from error
    except NotFoundError as error:
        raise HTTPException(status_code=404, detail="Response not found") from error
    except InvalidRequestError as error:
        raise HTTPException(status_code=409, detail=str(error)) from error
    return {"id": str(result.resource_id), "status": result.status}


@router.get("/audit")
async def audit(
    request: Request,
    user: User,
    page: PageNumber = 1,
    size: PageSize = 50,
    action: str | None = None,
    actor: str | None = None,
    response_id: UUID | None = None,
) -> dict[str, Any]:
    """Return a redacted, read-only slice of the append-only audit journal."""
    statement = select(AuditLogRecord)
    if action:
        statement = statement.where(AuditLogRecord.event_type == action)
    if actor:
        statement = statement.where(AuditLogRecord.actor_id == actor)
    if response_id:
        statement = statement.where(AuditLogRecord.response_id == response_id)
    statement = statement.order_by(AuditLogRecord.occurred_at.desc(), AuditLogRecord.seq.desc())
    async with _state(request).database.session() as session:
        return await readers.page(
            session, statement, page_number=page, page_size=size, projector=readers.audit
        )


async def _stream_events(websocket: WebSocket, app: FastAPI) -> None:
    origin = websocket.headers.get("origin")
    if origin not in app.state.settings.cors_origins:
        await websocket.close(code=4403)
        return
    await websocket.accept()
    try:
        hello = await asyncio.wait_for(websocket.receive_json(), timeout=5)
        if not isinstance(hello, dict) or hello.get("type") != "auth":
            raise AuthenticationError("missing authentication")
        token = hello.get("token")
        if not isinstance(token, str):
            raise AuthenticationError("missing access token")
        after_event_id = hello.get("after_event_id")
        if after_event_id is not None:
            if not isinstance(after_event_id, str):
                raise AuthenticationError("invalid resume cursor")
            after_event_id = UUID(after_event_id)
        await app.state.authenticator.authenticate(token)
    except WebSocketDisconnect:
        return
    except (AuthenticationError, ValueError, TimeoutError):
        await websocket.close(code=4401)
        return
    async with app.state.database.session() as session:
        latest = None
        if after_event_id is not None:
            latest = (
                await session.execute(
                    select(SecurityEventRecord.created_at, SecurityEventRecord.id).where(
                        SecurityEventRecord.event_id == after_event_id
                    )
                )
            ).one_or_none()
        resumed = after_event_id is not None and latest is not None
        if latest is None:
            latest = (
                await session.execute(
                    select(SecurityEventRecord.created_at, SecurityEventRecord.id)
                    .order_by(SecurityEventRecord.created_at.desc(), SecurityEventRecord.id.desc())
                    .limit(1)
                )
            ).one_or_none()
    cursor = latest
    await websocket.send_json({"type": "ready", "resumed": resumed})
    try:
        while True:
            await asyncio.sleep(2)
            try:
                await app.state.authenticator.authenticate(token)
            except AuthenticationError:
                await websocket.close(code=4401)
                return
            statement = select(SecurityEventRecord)
            if cursor is not None:
                statement = statement.where(
                    tuple_(SecurityEventRecord.created_at, SecurityEventRecord.id)
                    > tuple_(cursor[0], cursor[1])
                )
            statement = statement.order_by(
                SecurityEventRecord.created_at, SecurityEventRecord.id
            ).limit(100)
            async with app.state.database.session() as session:
                rows = list((await session.execute(statement)).scalars())
            if rows:
                cursor = (rows[-1].created_at, rows[-1].id)
                await websocket.send_json(
                    {"type": "events", "items": [readers.event(row) for row in rows]}
                )
            else:
                await websocket.send_json({"type": "heartbeat"})
    except (RuntimeError, OSError, WebSocketDisconnect):
        return


def create_app(
    settings: OperatorApiSettings,
    *,
    database: Database | None = None,
    client: httpx.AsyncClient | None = None,
) -> FastAPI:
    """Build the operator service without changing the ingestion API."""
    own_database = database is None
    own_client = client is None
    database = database or Database.from_settings(settings, application_name="adis-operator-api")
    client = client or httpx.AsyncClient()

    @asynccontextmanager
    async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
        try:
            yield
        finally:
            if own_client:
                await client.aclose()
            if own_database:
                await database.dispose()

    app = FastAPI(title="ADIS Operator API", version="0.1.0", lifespan=lifespan)
    app.state.settings = settings
    app.state.database = database
    app.state.authenticator = OperatorAuthenticator(settings, client)
    app.state.operations = ResponseOperations(
        database,
        OperatorPolicy(dict(settings.response_operators), config_version(settings)),
    )
    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origins,
        allow_credentials=False,
        allow_methods=["GET", "POST"],
        allow_headers=["Authorization", "Content-Type"],
    )
    app.state.sensor_server_url = settings.operator_sensor_server_url
    app.include_router(router)
    # Imported here: the control router reuses this module's dependencies.
    from apps.operator_api.control import router as control_router

    app.include_router(control_router)

    @app.websocket("/api/v1/operator/live/events")
    async def live_events(websocket: WebSocket) -> None:
        """Send a bounded stream of newly stored events after an auth message."""
        await _stream_events(websocket, app)

    return app
