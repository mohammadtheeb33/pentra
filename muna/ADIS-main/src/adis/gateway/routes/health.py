"""Health checks."""

from datetime import UTC, datetime

from fastapi import APIRouter, Response

from adis import __version__
from adis.gateway.dependencies import PublisherDep, SettingsDep
from adis.gateway.models import ComponentStatus, HealthResponse, ReadinessResponse

router = APIRouter(prefix="/health", tags=["health"])


@router.get("", response_model=HealthResponse, summary="Liveness: the API process is up")
async def health(settings: SettingsDep) -> HealthResponse:
    return HealthResponse(
        service=settings.app_name,
        version=__version__,
        environment=settings.environment,
        timestamp=datetime.now(UTC),
    )


@router.get(
    "/ready",
    response_model=ReadinessResponse,
    summary="Readiness: Kafka is reachable and the ADIS topics exist",
)
async def readiness(response: Response, publisher: PublisherDep) -> ReadinessResponse:
    if publisher is None:
        kafka = ComponentStatus(
            status="disabled",
            detail="ADIS_KAFKA_ENABLED=false: events are validated only, not published.",
        )
    else:
        broker = await publisher.check()
        kafka = ComponentStatus(status="ok" if broker.ok else "error", detail=broker.detail)

    components = {"event_validation": ComponentStatus(status="ok"), "kafka": kafka}
    ready = all(component.status != "error" for component in components.values())
    if not ready:
        response.status_code = 503
    return ReadinessResponse(ready=ready, components=components)
