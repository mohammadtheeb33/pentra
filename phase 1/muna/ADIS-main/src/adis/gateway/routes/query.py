"""Read-only database query API (enabled with ADIS_DB_API_ENABLED=true).

Every request needs the header X-ADIS-API-Key:

* ADIS_API_READ_KEY       network, system-event, inventory and collector data
* ADIS_API_AUTH_READ_KEY  also authentication and user-activity data (accounts, source IPs)

Queries run as adis_readonly (read-only transactions, statement timeout), use bound parameters
only, return at most ADIS_DB_API_MAX_PAGE_SIZE rows per page and cover at most 31 days. The
ingestion endpoints never wait for these queries.
"""

import hmac
import ipaddress
import logging
from datetime import UTC, datetime, timedelta
from typing import Annotated, Any, Literal

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from fastapi.encoders import jsonable_encoder
from sqlalchemy import Engine, Select, cast, func, select, text
from sqlalchemy.dialects.postgresql import CIDR, INET
from sqlalchemy.exc import DBAPIError, OperationalError

from adis.db import models
from adis.db.engine import DatabaseNotConfigured, DbRole, create_db_engine

logger = logging.getLogger("adis.gateway.query")

MAX_RANGE = timedelta(days=31)
DEFAULT_RANGE = timedelta(hours=24)
MAX_OFFSET = 100_000

FLOWS = models.NetworkFlow.__table__
SYSTEM = models.SystemEvent.__table__
AUTH = models.AuthenticationEvent.__table__
ACTIVITY = models.UserActivityEvent.__table__
SUMMARIES = models.FlowSummary.__table__
ASSETS = models.NetworkAsset.__table__
SEGMENTS = models.NetworkSegment.__table__
EXPORTERS = models.NetworkExporter.__table__
SOURCES = models.CollectionSource.__table__
HEALTH = models.CollectorHealth.__table__
PROTOCOLS = {"tcp": 6, "udp": 17, "icmp": 1, "icmpv6": 58, "gre": 47, "esp": 50, "sctp": 132}

router = APIRouter(tags=["database (read-only)"])


# --- access control and database access ---------------------------------------------------


def _key_matches(given: str, expected: Any) -> bool:
    return expected is not None and bool(expected.get_secret_value()) and hmac.compare_digest(
        given.encode(), expected.get_secret_value().encode()
    )


def require_key(scope: Literal["read", "auth"]):  # noqa: ANN201
    def check(request: Request) -> None:
        settings = request.app.state.settings
        if not (settings.api_read_key or settings.api_auth_read_key):
            raise HTTPException(503, "The query API has no API key configured (ADIS_API_*_KEY).")
        given = request.headers.get("x-adis-api-key", "")
        auth_ok = _key_matches(given, settings.api_auth_read_key)
        if auth_ok or (scope == "read" and _key_matches(given, settings.api_read_key)):
            return
        logger.warning("query API: refused %s %s (missing or wrong key for scope %s)",
                       request.method, request.url.path, scope)
        raise HTTPException(
            401 if not given else 403,
            "Missing API key (X-ADIS-API-Key)." if not given
            else "This API key may not read this data.",
        )

    return Depends(check)


def readonly_engine(request: Request) -> Engine:
    engine = getattr(request.app.state, "db_engine", None)
    if engine is None:
        settings = request.app.state.settings
        try:
            engine = create_db_engine(
                settings, DbRole.READONLY,
                statement_timeout_ms=settings.db_statement_timeout_ms, pool_size=3,
            )  # fmt: skip
        except DatabaseNotConfigured as exc:
            raise HTTPException(503, str(exc)) from None
        request.app.state.db_engine = engine
    return engine


EngineDep = Annotated[Engine, Depends(readonly_engine)]


def run(engine: Engine, statement: Any) -> list[dict[str, Any]]:
    try:
        with engine.connect() as connection:
            return [dict(row) for row in connection.execute(statement).mappings()]
    except OperationalError as exc:
        if getattr(getattr(exc, "orig", None), "sqlstate", None) == "57014":  # query_canceled
            raise HTTPException(504, "The query took too long; narrow the time range.") from None
        raise HTTPException(503, "The database is unavailable.") from None
    except DBAPIError:
        logger.exception("query API: database error")
        raise HTTPException(500, "Database error.") from None


# --- shared query parameters -------------------------------------------------------------


class Page:
    def __init__(
        self,
        request: Request,
        limit: Annotated[
            int | None, Query(ge=1, description="Rows per page (default 50 or the cap).")
        ] = None,
        offset: Annotated[int, Query(ge=0, le=MAX_OFFSET)] = 0,
    ) -> None:
        cap = request.app.state.settings.db_api_max_page_size
        if limit is not None and limit > cap:
            raise HTTPException(422, f"limit must be at most {cap} (ADIS_DB_API_MAX_PAGE_SIZE).")
        self.limit, self.offset = limit or min(50, cap), offset

    def apply(self, statement: Select) -> Select:
        return statement.limit(self.limit + 1).offset(self.offset)

    def wrap(self, rows: list[dict[str, Any]], **extra: Any) -> dict[str, Any]:
        more = len(rows) > self.limit
        return jsonable_encoder({
            "items": rows[: self.limit],
            "limit": self.limit,
            "offset": self.offset,
            "next_offset": self.offset + self.limit if more else None,
            **extra,
        })  # fmt: skip


class TimeRange:
    def __init__(
        self,
        start: Annotated[datetime | None, Query(description="ISO 8601 with offset.")] = None,
        end: Annotated[datetime | None, Query(description="ISO 8601 with offset.")] = None,
    ) -> None:
        for value in (start, end):
            if value is not None and value.tzinfo is None:
                raise HTTPException(422, "start/end need a UTC offset, e.g. 2026-10-11T08:00:00Z")
        self.end = end or datetime.now(UTC)
        self.start = start or self.end - DEFAULT_RANGE
        if self.start >= self.end:
            raise HTTPException(422, "start must be before end.")
        if self.end - self.start > MAX_RANGE:
            raise HTTPException(422, "The time range may cover at most 31 days.")

    def where(self, column: Any) -> list[Any]:
        return [column >= self.start, column < self.end]

    def info(self) -> dict[str, str]:
        return {"start": self.start.isoformat(), "end": self.end.isoformat()}


def ip_filter(column: Any, value: str | None, name: str) -> list[Any]:
    """Exact address (192.0.2.10) or network (192.0.2.0/24)."""
    if value is None:
        return []
    try:
        if "/" in value:
            return [column.op("<<=")(cast(str(ipaddress.ip_network(value, strict=False)), CIDR))]
        return [column == cast(str(ipaddress.ip_address(value)), INET)]
    except ValueError:
        raise HTTPException(422, f"{name} must be an IP address or network.") from None


def protocol_number(value: str | None) -> int | None:
    if value is None:
        return None
    if value.isdigit() and 0 <= int(value) <= 255:
        return int(value)
    if value.lower() in PROTOCOLS:
        return PROTOCOLS[value.lower()]
    raise HTTPException(422, f"protocol must be 0-255 or one of {', '.join(PROTOCOLS)}.")


Origin = Annotated[
    Literal["telemetry", "synthetic"] | None,
    Query(description="Only real telemetry or only synthetic test data."),
]


# --- endpoints ------------------------------------------------------------------------------


@router.get("/api/database/health", dependencies=[require_key("read")])
def database_health(engine: EngineDep) -> dict[str, Any]:
    started = datetime.now(UTC)
    rows = run(engine, text(
        "SELECT current_setting('server_version') AS server_version, "
        "(SELECT version_num FROM adis.alembic_version) AS migration_revision, "
        "current_setting('TimeZone') AS timezone"
    ))  # fmt: skip
    latency = (datetime.now(UTC) - started).total_seconds() * 1000
    return {"status": "ok", "latency_ms": round(latency, 1), **rows[0]}


@router.get("/api/network/flows", dependencies=[require_key("read")])
def network_flows(
    engine: EngineDep,
    page: Annotated[Page, Depends()],
    window: Annotated[TimeRange, Depends()],
    source_ip: str | None = None,
    destination_ip: str | None = None,
    protocol: str | None = None,
    destination_port: Annotated[int | None, Query(ge=0, le=65535)] = None,
    exporter_id: int | None = None,
    segment_id: Annotated[int | None, Query(description="Source or destination segment.")] = None,
    data_origin: Origin = None,
    include_metadata: bool = False,
) -> dict[str, Any]:
    columns = [c for c in FLOWS.c if include_metadata or c.name != "metadata"]
    conditions = window.where(FLOWS.c.event_timestamp)
    conditions += ip_filter(FLOWS.c.source_ip, source_ip, "source_ip")
    conditions += ip_filter(FLOWS.c.destination_ip, destination_ip, "destination_ip")
    if (number := protocol_number(protocol)) is not None:
        conditions.append(FLOWS.c.protocol == number)
    if destination_port is not None:
        conditions.append(FLOWS.c.destination_port == destination_port)
    if exporter_id is not None:
        conditions.append(FLOWS.c.exporter_id == exporter_id)
    if segment_id is not None:
        in_segment = FLOWS.c.source_segment_id == segment_id
        conditions.append(in_segment | (FLOWS.c.destination_segment_id == segment_id))
    if data_origin:
        conditions.append(FLOWS.c.data_origin == data_origin)
    statement = select(*columns).where(*conditions).order_by(
        FLOWS.c.event_timestamp.desc(), FLOWS.c.id.desc()
    )
    return page.wrap(run(engine, page.apply(statement)), window=window.info())


@router.get("/api/network/summary", dependencies=[require_key("read")])
def network_summary(
    engine: EngineDep,
    page: Annotated[Page, Depends()],
    window: Annotated[TimeRange, Depends()],
    interval: Annotated[
        int | None, Query(ge=10, le=86_400, description="Window length in seconds, e.g. 60 or 300.")
    ] = None,
    scope: Literal["network", "segment", "exporter"] | None = None,
    segment_id: int | None = None,
    exporter_id: int | None = None,
    data_origin: Origin = None,
) -> dict[str, Any]:
    conditions = window.where(SUMMARIES.c.window_start)
    if data_origin:
        conditions.append(SUMMARIES.c.data_origin == data_origin)
    if interval:
        conditions.append(SUMMARIES.c.aggregation_interval == interval)
    if scope:
        conditions.append(SUMMARIES.c.scope == scope)
    if segment_id is not None:
        conditions.append(SUMMARIES.c.segment_id == segment_id)
    if exporter_id is not None:
        conditions.append(SUMMARIES.c.exporter_id == exporter_id)
    statement = select(SUMMARIES).where(*conditions).order_by(
        SUMMARIES.c.window_start.desc(), SUMMARIES.c.aggregation_interval, SUMMARIES.c.id
    )
    return page.wrap(run(engine, page.apply(statement)), window=window.info())


@router.get("/api/network/assets", dependencies=[require_key("read")])
def network_assets(
    engine: EngineDep,
    page: Annotated[Page, Depends()],
    segment_id: int | None = None,
    ip: Annotated[str | None, Query(description="Address or network.")] = None,
    hostname: Annotated[str | None, Query(max_length=253)] = None,
    device_type: Annotated[str | None, Query(max_length=32)] = None,
    asset_status: Annotated[str | None, Query(max_length=32)] = None,
    data_origin: Annotated[Literal["configured", "observed", "synthetic"] | None, Query()] = None,
) -> dict[str, Any]:
    conditions = ip_filter(ASSETS.c.ip_address, ip, "ip")
    if segment_id is not None:
        conditions.append(ASSETS.c.segment_id == segment_id)
    if hostname:
        conditions.append(func.lower(ASSETS.c.hostname) == hostname.lower())
    if device_type:
        conditions.append(ASSETS.c.device_type == device_type)
    if asset_status:
        conditions.append(ASSETS.c.asset_status == asset_status)
    if data_origin:
        conditions.append(ASSETS.c.data_origin == data_origin)
    statement = select(ASSETS).where(*conditions).order_by(ASSETS.c.id)
    return page.wrap(run(engine, page.apply(statement)))


@router.get("/api/network/segments", dependencies=[require_key("read")])
def network_segments(engine: EngineDep, page: Annotated[Page, Depends()]) -> dict[str, Any]:
    statement = select(SEGMENTS).order_by(SEGMENTS.c.subnet_cidr)
    return page.wrap(run(engine, page.apply(statement)))


@router.get("/api/security/system-events", dependencies=[require_key("read")])
def system_events(
    engine: EngineDep,
    page: Annotated[Page, Depends()],
    window: Annotated[TimeRange, Depends()],
    hostname: Annotated[str | None, Query(max_length=253)] = None,
    event_id: Annotated[int | None, Query(ge=0, le=65535)] = None,
    event_type: Annotated[str | None, Query(max_length=64)] = None,
    channel: Annotated[str | None, Query(max_length=256)] = None,
    severity: Literal["informational", "low", "medium", "high", "critical"] | None = None,
    data_origin: Origin = None,
) -> dict[str, Any]:
    conditions = window.where(SYSTEM.c.event_timestamp)
    if hostname:
        conditions.append(SYSTEM.c.hostname == hostname.lower())
    if event_id is not None:
        conditions.append(SYSTEM.c.event_id == event_id)
    if event_type:
        conditions.append(SYSTEM.c.event_type == event_type)
    if channel:
        conditions.append(SYSTEM.c.channel == channel)
    if severity:
        conditions.append(SYSTEM.c.severity == severity)
    if data_origin:
        conditions.append(SYSTEM.c.data_origin == data_origin)
    statement = select(SYSTEM).where(*conditions).order_by(
        SYSTEM.c.event_timestamp.desc(), SYSTEM.c.id.desc()
    )
    return page.wrap(run(engine, page.apply(statement)), window=window.info())


@router.get("/api/security/auth-events", dependencies=[require_key("auth")])
def auth_events(
    engine: EngineDep,
    page: Annotated[Page, Depends()],
    window: Annotated[TimeRange, Depends()],
    hostname: Annotated[str | None, Query(max_length=253)] = None,
    event_id: Annotated[int | None, Query(ge=0, le=65535)] = None,
    event_type: Annotated[str | None, Query(max_length=64)] = None,
    status: Literal["success", "failure", "logoff", "explicit_credentials", "lockout", "other"]
    | None = None,
    source_ip: str | None = None,
    account: Annotated[str | None, Query(max_length=256, description="Exact match.")] = None,
    data_origin: Origin = None,
) -> dict[str, Any]:
    conditions = window.where(AUTH.c.event_timestamp)
    conditions += ip_filter(AUTH.c.source_ip, source_ip, "source_ip")
    if hostname:
        conditions.append(AUTH.c.hostname == hostname.lower())
    if event_id is not None:
        conditions.append(AUTH.c.event_id == event_id)
    if event_type:
        conditions.append(AUTH.c.event_type == event_type)
    if status:
        conditions.append(AUTH.c.authentication_status == status)
    if account:
        conditions.append(AUTH.c.account_identifier == account)
    if data_origin:
        conditions.append(AUTH.c.data_origin == data_origin)
    statement = select(AUTH).where(*conditions).order_by(
        AUTH.c.event_timestamp.desc(), AUTH.c.id.desc()
    )
    return page.wrap(run(engine, page.apply(statement)), window=window.info())


@router.get("/api/security/user-activity", dependencies=[require_key("auth")])
def user_activity(
    engine: EngineDep,
    page: Annotated[Page, Depends()],
    window: Annotated[TimeRange, Depends()],
    activity_type: Annotated[str | None, Query(max_length=64)] = None,
    account: Annotated[str | None, Query(max_length=256)] = None,
    data_origin: Origin = None,
) -> dict[str, Any]:
    conditions = window.where(ACTIVITY.c.event_timestamp)
    if activity_type:
        conditions.append(ACTIVITY.c.activity_type == activity_type)
    if account:
        conditions.append(ACTIVITY.c.account_identifier == account)
    if data_origin:
        conditions.append(ACTIVITY.c.data_origin == data_origin)
    statement = select(ACTIVITY).where(*conditions).order_by(
        ACTIVITY.c.event_timestamp.desc(), ACTIVITY.c.id.desc()
    )
    return page.wrap(run(engine, page.apply(statement)), window=window.info())


@router.get("/api/collectors/status", dependencies=[require_key("read")])
def collectors_status(engine: EngineDep) -> dict[str, Any]:
    latest = (
        select(HEALTH)
        .distinct(HEALTH.c.collector_name)
        .order_by(HEALTH.c.collector_name, HEALTH.c.observed_at.desc())
        .where(HEALTH.c.observed_at >= datetime.now(UTC) - timedelta(days=7))
    )
    sources = select(SOURCES).order_by(SOURCES.c.source_name)
    exporters = select(
        EXPORTERS.c.id, EXPORTERS.c.exporter_name, EXPORTERS.c.exporter_type,
        EXPORTERS.c.exporter_ip, EXPORTERS.c.observation_domain_id,
        EXPORTERS.c.operational_status, EXPORTERS.c.last_seen, EXPORTERS.c.data_origin,
    ).order_by(EXPORTERS.c.exporter_name)  # fmt: skip
    return jsonable_encoder({
        "collector_health": run(engine, latest),
        "collection_sources": run(engine, sources),
        "network_exporters": run(engine, exporters),
    })  # fmt: skip
