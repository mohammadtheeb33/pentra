"""Ingestion routes.

POST /api/security-event validates, normalizes and publishes one security event.
POST /api/security-events/batch does the same for many events per request (the flow collector
sends flows this way); every event gets its own result.
"""

import asyncio
import json
import logging
from collections import Counter
from typing import Annotated, Any

from fastapi import APIRouter, Body, Depends, HTTPException, Response
from pydantic import ValidationError

from adis.common.normalize import EventPolicyError, normalize_event
from adis.common.schema import NormalizedSecurityEvent, SecurityEvent
from adis.gateway.dependencies import PublisherDep, SettingsDep, require_json_content_type
from adis.gateway.errors import (
    ErrorBody,
    ErrorDetail,
    ErrorResponse,
    policy_details,
    publish_status,
    validation_details,
)
from adis.gateway.examples import openapi_examples
from adis.gateway.models import (
    BatchItemResult,
    BatchResponse,
    KafkaDelivery,
    SecurityEventBatch,
    SecurityEventResponse,
)
from adis.kafka.publisher import PublishError

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/api", tags=["ingestion"])

_ERROR_RESPONSES: dict[int | str, dict[str, Any]] = {
    400: {"model": ErrorResponse, "description": "The body is not valid JSON."},
    413: {"model": ErrorResponse, "description": "The body is larger than ADIS_MAX_BODY_BYTES."},
    415: {"model": ErrorResponse, "description": "Content-Type is not application/json."},
    422: {"model": ErrorResponse, "description": "The event failed validation."},
    502: {"model": ErrorResponse, "description": "Kafka rejected the event."},
    503: {
        "model": ErrorResponse,
        "description": "Kafka is unreachable or a topic is missing. Retry later.",
    },
    504: {
        "model": ErrorResponse,
        "description": "Kafka did not acknowledge in time; the event may or may not be stored. "
        "Retry with the same event_uid.",
    },
}


@router.post(
    "/security-event",
    response_model=SecurityEventResponse,
    summary="Validate, normalize and publish one security event",
    description=(
        "Validates the event, converts it to the normalized ADIS structure and publishes it "
        "to the Kafka topic for its category. A 200 response with `\"status\": \"published\"` "
        "is returned only after Kafka has acknowledged the record. If Kafka publishing is "
        "disabled (`ADIS_KAFKA_ENABLED=false`) the response is `\"status\": \"validated_only\"` "
        "and nothing is stored."
    ),
    dependencies=[Depends(require_json_content_type)],
    responses=_ERROR_RESPONSES,
)
async def receive_security_event(
    event: Annotated[SecurityEvent, Body(openapi_examples=openapi_examples())],
    settings: SettingsDep,
    publisher: PublisherDep,
) -> SecurityEventResponse:
    normalized = normalize_event(event, settings)
    if publisher is None:
        logger.info(
            "validated_only event_uid=%s category=%s event_type=%s source=%s hostname=%s",
            normalized.event_uid,
            normalized.category.value,
            normalized.event_type,
            normalized.source,
            normalized.hostname,
        )
        return SecurityEventResponse.validated_only(normalized)

    receipt = await publisher.publish(normalized)
    logger.info(
        "published event_uid=%s category=%s topic=%s partition=%s offset=%s",
        normalized.event_uid,
        normalized.category.value,
        receipt.topic,
        receipt.partition,
        receipt.offset,
    )
    return SecurityEventResponse.published_to_kafka(normalized, receipt)


_BATCH_RESPONSES: dict[int | str, dict[str, Any]] = {
    400: {"model": ErrorResponse, "description": "The body is not valid JSON."},
    413: {
        "model": ErrorResponse,
        "description": "The body is larger than ADIS_MAX_BATCH_BODY_BYTES, or it has more than "
        "ADIS_MAX_BATCH_EVENTS events. Split it.",
    },
    415: {"model": ErrorResponse, "description": "Content-Type is not application/json."},
    422: {"model": ErrorResponse, "description": "The body is not {\"events\": [...]}."},
}


def _rejected(index: int, details: list[ErrorDetail]) -> BatchItemResult:
    count = len(details)
    return BatchItemResult(
        index=index,
        status="rejected",
        error=ErrorBody(
            code="validation_error",
            message=f"The event failed validation ({count} problem{'s' if count != 1 else ''}).",
            details=details,
        ),
    )


def _validate_item(
    index: int, item: Any, settings: Any
) -> NormalizedSecurityEvent | BatchItemResult:
    if not isinstance(item, dict):
        not_object = ErrorDetail(
            field="body", type="model_type", message="Each event must be a JSON object."
        )
        return _rejected(index, [not_object])
    try:
        # Validated from JSON, exactly like the single-event endpoint.
        event = SecurityEvent.model_validate_json(json.dumps(item))
        return normalize_event(event, settings)
    except ValidationError as exc:
        return _rejected(index, validation_details(exc.errors(include_input=False)))
    except EventPolicyError as exc:
        return _rejected(index, policy_details(exc))


@router.post(
    "/security-events/batch",
    response_model=BatchResponse,
    response_model_exclude_none=True,
    summary="Validate, normalize and publish many security events",
    description=(
        "Same rules as POST /api/security-event, for up to ADIS_MAX_BATCH_EVENTS events per "
        "request. Every event is validated and published on its own and gets its own entry in "
        "`results`, in request order: `published` only after Kafka acknowledged that event "
        "(acks=all), `rejected` when it is invalid (do not resend), `failed` when Kafka did not "
        "acknowledge it (resend it with the same event_uid if `error.retryable`), or "
        "`validated_only` when publishing is disabled. The HTTP status is 200 whenever the "
        "request itself was well-formed; check each result."
    ),
    dependencies=[Depends(require_json_content_type)],
    responses=_BATCH_RESPONSES,
)
async def receive_security_event_batch(
    batch: SecurityEventBatch,
    settings: SettingsDep,
    publisher: PublisherDep,
    response: Response,
) -> BatchResponse:
    if len(batch.events) > settings.max_batch_events:
        raise HTTPException(
            status_code=413,
            detail=f"The batch has {len(batch.events)} events; the limit is "
            f"{settings.max_batch_events} (ADIS_MAX_BATCH_EVENTS). Split it.",
        )

    results: list[BatchItemResult | None] = [None] * len(batch.events)
    valid: list[tuple[int, NormalizedSecurityEvent]] = []
    for index, item in enumerate(batch.events):
        outcome = _validate_item(index, item, settings)
        if isinstance(outcome, BatchItemResult):
            results[index] = outcome
        else:
            valid.append((index, outcome))

    if publisher is None:
        for index, event in valid:
            results[index] = BatchItemResult(
                index=index, status="validated_only", event_uid=event.event_uid
            )
    else:
        receipts = await asyncio.gather(
            *(publisher.publish(event) for _, event in valid), return_exceptions=True
        )
        for (index, event), receipt in zip(valid, receipts, strict=True):
            if isinstance(receipt, PublishError):
                status_code, retryable = publish_status(receipt)
                results[index] = BatchItemResult(
                    index=index,
                    status="failed",
                    event_uid=event.event_uid,
                    error=ErrorBody(
                        code=receipt.failure.value,
                        message=receipt.message,
                        event_uid=event.event_uid,
                        retryable=retryable,
                    ),
                )
            elif isinstance(receipt, BaseException):
                raise receipt
            else:
                results[index] = BatchItemResult(
                    index=index,
                    status="published",
                    event_uid=event.event_uid,
                    kafka=KafkaDelivery(
                        topic=receipt.topic,
                        partition=receipt.partition,
                        offset=receipt.offset,
                        timestamp=receipt.timestamp,
                    ),
                )

    final = [result for result in results if result is not None]
    counts = Counter(result.status for result in final)
    body = BatchResponse(
        received=len(final),
        published=counts["published"],
        validated_only=counts["validated_only"],
        rejected=counts["rejected"],
        failed=counts["failed"],
        results=final,
    )
    if body.failed:
        response.headers["Retry-After"] = "5"
    rejected_types = Counter(
        detail.type for result in final if result.error for detail in result.error.details
    )
    log = logger.warning if body.rejected or body.failed else logger.info
    log(
        "batch received=%d published=%d validated_only=%d rejected=%d failed=%d%s",
        body.received,
        body.published,
        body.validated_only,
        body.rejected,
        body.failed,
        f" rejected_types={dict(rejected_types)}" if rejected_types else "",
    )
    return body
