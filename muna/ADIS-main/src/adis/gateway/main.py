"""FastAPI application for the ADIS Phase 1 ingestion gateway.

Start it with ``python -m adis.gateway`` or ``uvicorn adis.gateway.main:app``.
"""

import logging
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from fastapi import FastAPI

from adis import __version__
from adis.common.config import Settings, get_settings
from adis.common.log import configure_logging
from adis.gateway.errors import register_exception_handlers
from adis.gateway.middleware import BodySizeLimitMiddleware
from adis.gateway.routes import events, health
from adis.kafka.publisher import EventPublisher, KafkaEventPublisher

logger = logging.getLogger("adis.gateway")

_DESCRIPTION = """
Phase 1 ingestion gateway for **ADIS - Adaptive Digital Immune System**.

`POST /api/security-event` validates one security event, normalizes it and publishes it to
the Kafka topic for its category. A success response (`"status": "published"`) is sent only
after Kafka has acknowledged the record; if Kafka is unavailable the request fails with a
503 or 504 error instead of dropping the event. `POST /api/security-events/batch` does the
same for many events per request, with one result per event.

With `ADIS_DB_API_ENABLED=true`, read-only endpoints query the PostgreSQL database
(header `X-ADIS-API-Key` required).
"""


@asynccontextmanager
async def _lifespan(app: FastAPI) -> AsyncIterator[None]:
    settings: Settings = app.state.settings
    publisher: EventPublisher | None = app.state.publisher
    logger.info(
        "ADIS gateway %s starting (%s): Kafka %s; Swagger UI %s.",
        __version__,
        settings.environment,
        f"enabled at {settings.kafka_bootstrap_servers}"
        if publisher is not None
        else "disabled (validation only)",
        "at /docs" if settings.docs_enabled else "disabled",
    )
    if publisher is not None:
        await publisher.start()
    try:
        yield
    finally:
        if publisher is not None:
            await publisher.close()
        engine = getattr(app.state, "db_engine", None)
        if engine is not None:
            engine.dispose()


def create_app(
    settings: Settings | None = None, *, publisher: EventPublisher | None = None
) -> FastAPI:
    """Build the gateway app.

    ``publisher`` replaces the Kafka publisher (tests pass an in-memory fake). Without it,
    a ``KafkaEventPublisher`` is used when ``kafka_enabled`` is true; otherwise events are
    only validated.
    """
    settings = settings or get_settings()
    if publisher is None and settings.kafka_enabled:
        publisher = KafkaEventPublisher(settings)
    configure_logging(settings.log_level)

    docs = settings.docs_enabled
    app = FastAPI(
        title=settings.app_name,
        version=__version__,
        description=_DESCRIPTION,
        docs_url="/docs" if docs else None,
        redoc_url="/redoc" if docs else None,
        openapi_url="/openapi.json" if docs else None,
        lifespan=_lifespan,
    )
    app.state.settings = settings
    app.state.publisher = publisher
    app.add_middleware(
        BodySizeLimitMiddleware,
        max_bytes=settings.max_body_bytes,
        path_limits={
            "/api/security-events/batch": (
                settings.max_batch_body_bytes,
                "ADIS_MAX_BATCH_BODY_BYTES",
            )
        },
    )
    register_exception_handlers(app)
    app.include_router(health.router)
    app.include_router(events.router)
    if settings.db_api_enabled:
        from adis.gateway.routes import query

        app.include_router(query.router)
    return app


app = create_app()
