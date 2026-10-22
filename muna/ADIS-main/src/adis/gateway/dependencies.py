"""FastAPI dependencies shared by the gateway routes."""

from typing import Annotated

from fastapi import Depends, HTTPException, Request

from adis.common.config import Settings
from adis.kafka.publisher import EventPublisher


def get_app_settings(request: Request) -> Settings:
    """Settings the running app was created with (lets tests inject their own)."""
    return request.app.state.settings


def get_publisher(request: Request) -> EventPublisher | None:
    """The event publisher, or None when Kafka publishing is disabled."""
    return request.app.state.publisher


SettingsDep = Annotated[Settings, Depends(get_app_settings)]
PublisherDep = Annotated[EventPublisher | None, Depends(get_publisher)]


async def require_json_content_type(request: Request) -> None:
    """Reject bodies that are not declared as JSON with HTTP 415."""
    media_type = request.headers.get("content-type", "").split(";", 1)[0].strip().lower()
    if media_type != "application/json" and not media_type.endswith("+json"):
        raise HTTPException(status_code=415, detail="Content-Type must be 'application/json'.")
