"""Request and response models for the ingestion gateway."""

from datetime import datetime
from typing import Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, JsonValue

from adis.common.schema import NormalizedSecurityEvent
from adis.gateway.errors import ErrorBody
from adis.kafka.publisher import DeliveryReceipt

VALIDATED_ONLY_MESSAGE = (
    "Event validated and normalized only. It was NOT published to Kafka: publishing is "
    "disabled (ADIS_KAFKA_ENABLED=false)."
)


class KafkaDelivery(BaseModel):
    """Where Kafka stored the event, taken from the broker's acknowledgement."""

    topic: str
    partition: int
    offset: int
    timestamp: datetime | None = Field(description="Record timestamp reported by Kafka (UTC).")


class SecurityEventResponse(BaseModel):
    status: Literal["published", "validated_only"] = Field(
        description="'published': Kafka acknowledged the event. 'validated_only': Kafka "
        "publishing is disabled, so the event was checked but not stored anywhere."
    )
    published: bool
    message: str
    event: NormalizedSecurityEvent
    kafka: KafkaDelivery | None = Field(
        default=None, description="Present only when the event was published."
    )

    @classmethod
    def validated_only(cls, event: NormalizedSecurityEvent) -> "SecurityEventResponse":
        return cls(
            status="validated_only", published=False, message=VALIDATED_ONLY_MESSAGE, event=event
        )

    @classmethod
    def published_to_kafka(
        cls, event: NormalizedSecurityEvent, receipt: DeliveryReceipt
    ) -> "SecurityEventResponse":
        return cls(
            status="published",
            published=True,
            message=(
                f"Kafka acknowledged the event (acks=all) on topic '{receipt.topic}', "
                f"partition {receipt.partition}, offset {receipt.offset}."
            ),
            event=event,
            kafka=KafkaDelivery(
                topic=receipt.topic,
                partition=receipt.partition,
                offset=receipt.offset,
                timestamp=receipt.timestamp,
            ),
        )


class SecurityEventBatch(BaseModel):
    """Body of POST /api/security-events/batch."""

    model_config = ConfigDict(extra="forbid")

    events: list[JsonValue] = Field(
        min_length=1,
        description=(
            "Security events, each in the same format as POST /api/security-event. Each event "
            "is validated and published on its own: an invalid event does not stop the others. "
            "At most ADIS_MAX_BATCH_EVENTS events per request."
        ),
    )


class BatchItemResult(BaseModel):
    index: int = Field(description="Position of the event in the request's 'events' list.")
    status: Literal["published", "validated_only", "rejected", "failed"] = Field(
        description="'published': Kafka acknowledged it. 'validated_only': Kafka publishing is "
        "disabled. 'rejected': the event is invalid; sending it again will not help. 'failed': "
        "Kafka did not acknowledge it; see error.retryable."
    )
    event_uid: UUID | None = Field(
        default=None, description="Set once the event passed validation."
    )
    kafka: KafkaDelivery | None = None
    error: ErrorBody | None = None


class BatchResponse(BaseModel):
    status: Literal["processed"] = "processed"
    received: int
    published: int
    validated_only: int
    rejected: int
    failed: int
    results: list[BatchItemResult]


class HealthResponse(BaseModel):
    status: Literal["ok"] = "ok"
    service: str
    version: str
    environment: str
    timestamp: datetime


class ComponentStatus(BaseModel):
    status: Literal["ok", "disabled", "error"]
    detail: str | None = None


class ReadinessResponse(BaseModel):
    ready: bool
    components: dict[str, ComponentStatus]
