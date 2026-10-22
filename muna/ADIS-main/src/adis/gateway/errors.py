"""Structured JSON error responses for the ingestion gateway.

Every error has the same shape::

    {"status": "rejected", "error": {"code": "...", "message": "...", "details": [...]}}

Submitted values are never echoed back, so a secret sent by mistake is not reflected into
responses or logs.
"""

import logging
from http import HTTPStatus
from typing import Any, Literal
from uuid import UUID

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field
from starlette.exceptions import HTTPException as StarletteHTTPException

from adis.common.normalize import EventPolicyError
from adis.common.schema import SecurityEvent
from adis.common.schema.metadata import compact_key
from adis.kafka.publisher import PublishError, PublishFailure

logger = logging.getLogger(__name__)


class ErrorDetail(BaseModel):
    field: str = Field(description="Where the problem is, e.g. 'category' or 'metadata'.")
    type: str = Field(description="Machine-readable error type, e.g. 'unsupported_category'.")
    message: str = Field(description="What is wrong.")
    hint: str | None = Field(default=None, description="How to fix it, when known.")


class ErrorBody(BaseModel):
    code: str = Field(description="Error class, e.g. 'validation_error' or 'kafka_unavailable'.")
    message: str
    details: list[ErrorDetail] = Field(default_factory=list)
    event_uid: UUID | None = Field(
        default=None,
        description="Set when publishing failed: retry with this event_uid so a duplicate "
        "can be recognised if the first attempt was in fact stored.",
    )
    retryable: bool | None = Field(
        default=None, description="Set when publishing failed: whether a retry may succeed."
    )


class ErrorResponse(BaseModel):
    status: Literal["rejected", "error"]
    error: ErrorBody


_ERROR_CODES = {
    400: "bad_request",
    404: "not_found",
    405: "method_not_allowed",
    413: "payload_too_large",
    415: "unsupported_media_type",
    422: "validation_error",
}

_WINDOWS_ID_FIELDS = frozenset(
    {"eventid", "windowseventid", "recordid", "eventrecordid", "windowsrecordid"}
)
_UID_FIELDS = frozenset({"id", "uid", "uuid", "guid", "eventuuid", "eventguid"})
_WINDOWS_ID_HINT = (
    "Windows Event IDs are not unique identifiers. Send the Event ID as "
    "metadata.windows_event_id and the EventRecordID as metadata.windows_record_id; "
    "event_uid is the unique ADIS identifier."
)
_UID_HINT = (
    "Use 'event_uid' (a UUID) for the unique event identifier, or omit it and the gateway "
    "will assign one."
)
_BODY_TYPE_ERRORS = frozenset({"model_type", "model_attributes_type", "dict_type"})

_PUBLISH_STATUS = {
    PublishFailure.UNAVAILABLE: 503,
    PublishFailure.TOPIC_MISSING: 503,
    PublishFailure.TIMEOUT: 504,
    PublishFailure.REJECTED: 502,
}
_RETRY_AFTER_SECONDS = "5"


def error_response(
    status_code: int,
    code: str,
    message: str,
    details: list[ErrorDetail] | None = None,
    headers: dict[str, str] | None = None,
    *,
    event_uid: UUID | None = None,
    retryable: bool | None = None,
) -> JSONResponse:
    body = ErrorResponse(
        status="error" if status_code >= 500 else "rejected",
        error=ErrorBody(
            code=code,
            message=message,
            details=details or [],
            event_uid=event_uid,
            retryable=retryable,
        ),
    )
    return JSONResponse(
        status_code=status_code,
        content=body.model_dump(mode="json", exclude_none=True),
        headers=headers,
    )


def _field_path(loc: tuple[Any, ...]) -> str:
    parts = loc[1:] if loc and loc[0] == "body" else loc
    path = ""
    for part in parts:
        path += f"[{part}]" if isinstance(part, int) else (f".{part}" if path else str(part))
    return path or "body"


def _detail_from_pydantic(error: dict[str, Any]) -> ErrorDetail:
    loc = tuple(error.get("loc", ()))
    field = _field_path(loc)
    error_type = str(error.get("type", "invalid"))
    message = str(error.get("msg", "Invalid value."))
    hint = None

    if error_type == "missing":
        message = (
            "A JSON request body is required." if field == "body" else f"'{field}' is required."
        )
    elif error_type == "extra_forbidden":
        name = str(loc[-1])[:64]
        message = f"Unknown field '{name}'."
        if compact_key(name) in _WINDOWS_ID_FIELDS:
            hint = _WINDOWS_ID_HINT
        elif compact_key(name) in _UID_FIELDS:
            hint = _UID_HINT
        else:
            allowed = ", ".join(SecurityEvent.model_fields)
            hint = f"Allowed fields: {allowed}. Put source-specific details in 'metadata'."
    elif error_type in _BODY_TYPE_ERRORS:
        message = (
            "The request body must be a JSON object describing one security event."
            if field == "body"
            else f"'{field}' must be a JSON object."
        )
    return ErrorDetail(field=field, type=error_type, message=message, hint=hint)


def validation_details(errors: list[Any]) -> list[ErrorDetail]:
    """ErrorDetails for Pydantic validation errors (never containing submitted values)."""
    return [_detail_from_pydantic(dict(error)) for error in errors]


def policy_details(exc: EventPolicyError) -> list[ErrorDetail]:
    return [
        ErrorDetail(field=violation.field, type=violation.type, message=violation.message)
        for violation in exc.violations
    ]


def publish_status(exc: PublishError) -> tuple[int, bool]:
    """HTTP status that a publish failure maps to, and whether a retry may succeed."""
    status_code = _PUBLISH_STATUS[exc.failure]
    return status_code, status_code in (503, 504)


def _log_rejection(request: Request, error_types: list[str]) -> None:
    logger.warning(
        "rejected %s %s (%s)",
        request.method,
        request.url.path,
        ", ".join(sorted(set(error_types))),
    )


def _validation_failed(details: list[ErrorDetail]) -> JSONResponse:
    count = len(details)
    problems = "problem" if count == 1 else "problems"
    return error_response(
        422, "validation_error", f"The event failed validation ({count} {problems}).", details
    )


async def _handle_request_validation(request: Request, exc: RequestValidationError) -> JSONResponse:
    errors = list(exc.errors())
    for error in errors:
        if error.get("type") == "json_invalid":
            reason = (error.get("ctx") or {}).get("error", "invalid JSON")
            loc = error.get("loc", ())
            where = f" at character {loc[-1]}" if len(loc) > 1 and isinstance(loc[-1], int) else ""
            _log_rejection(request, ["json_invalid"])
            return error_response(
                400,
                "malformed_json",
                "The request body is not valid JSON.",
                [ErrorDetail(field="body", type="json_invalid", message=f"{reason}{where}.")],
            )

    details = [_detail_from_pydantic(error) for error in errors]
    _log_rejection(request, [detail.type for detail in details])
    return _validation_failed(details)


async def _handle_policy_error(request: Request, exc: EventPolicyError) -> JSONResponse:
    details = policy_details(exc)
    _log_rejection(request, [detail.type for detail in details])
    return _validation_failed(details)


async def _handle_publish_error(request: Request, exc: PublishError) -> JSONResponse:
    status_code, retryable = publish_status(exc)
    logger.error("Kafka publish failed for event_uid=%s: %s", exc.event_uid, exc.message)
    return error_response(
        status_code,
        exc.failure.value,
        exc.message,
        headers={"Retry-After": _RETRY_AFTER_SECONDS} if retryable else None,
        event_uid=exc.event_uid,
        retryable=retryable,
    )


async def _handle_http_exception(request: Request, exc: StarletteHTTPException) -> JSONResponse:
    code = _ERROR_CODES.get(exc.status_code, "http_error")
    detail = exc.detail if isinstance(exc.detail, str) and exc.detail else None
    message = detail or HTTPStatus(exc.status_code).phrase
    return error_response(exc.status_code, code, message, headers=exc.headers)


async def _handle_unexpected(request: Request, exc: Exception) -> JSONResponse:
    logger.exception("unhandled error on %s %s", request.method, request.url.path)
    return error_response(500, "internal_error", "Internal server error.")


def register_exception_handlers(app: FastAPI) -> None:
    app.add_exception_handler(RequestValidationError, _handle_request_validation)
    app.add_exception_handler(EventPolicyError, _handle_policy_error)
    app.add_exception_handler(PublishError, _handle_publish_error)
    app.add_exception_handler(StarletteHTTPException, _handle_http_exception)
    app.add_exception_handler(Exception, _handle_unexpected)
