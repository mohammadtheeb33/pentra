"""ASGI middleware that caps the size of request bodies."""

from collections.abc import Mapping

from fastapi import HTTPException
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from adis.gateway.errors import error_response


class BodySizeLimitMiddleware:
    """Reject request bodies larger than the limit with HTTP 413.

    ``max_bytes`` applies to every path except those in ``path_limits``, which maps a path to
    its own ``(limit, setting name)``. A declared ``Content-Length`` is checked before anything
    is read; bodies sent without one (chunked uploads) are counted while they stream in.
    """

    def __init__(
        self,
        app: ASGIApp,
        max_bytes: int,
        path_limits: Mapping[str, tuple[int, str]] | None = None,
    ) -> None:
        self.app = app
        self.max_bytes = max_bytes
        self.path_limits = dict(path_limits or {})

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        limit, setting = self.path_limits.get(
            scope.get("path", ""), (self.max_bytes, "ADIS_MAX_BODY_BYTES")
        )
        message = (
            f"The request body is larger than the {limit}-byte limit ({setting})."
        )
        declared = _declared_length(scope)
        if declared is not None and declared > limit:
            response = error_response(413, "payload_too_large", message)
            await response(scope, receive, send)
            return

        received = 0

        async def limited_receive() -> Message:
            nonlocal received
            message_ = await receive()
            if message_["type"] == "http.request":
                received += len(message_.get("body", b""))
                if received > limit:
                    raise HTTPException(status_code=413, detail=message)
            return message_

        await self.app(scope, limited_receive, send)


def _declared_length(scope: Scope) -> int | None:
    for name, value in scope.get("headers", []):
        if name == b"content-length":
            try:
                return int(value)
            except ValueError:
                return None
    return None
