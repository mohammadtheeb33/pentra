"""Operator notification providers.

Every notification is first recorded in ``adis.operator_notifications`` (the internal
inbox), then handed to the configured provider. A provider that reaches outside ADIS
(``external``: email, chat, paging) is never called while dry-run applies; the
notification is recorded as ``simulated`` instead (``packages.execution.safety``). Phase 4
ships only the ``log`` provider, which writes one structured log line and needs no
credential; later providers implement the same protocol and get the deterministic
notification id as their idempotency key, because a retry after a failed commit
delivers again.
"""

import logging
from dataclasses import dataclass
from typing import Final, Protocol
from uuid import UUID

from packages.observability import redact_text

logger = logging.getLogger("adis.response_engine.notifications")

MAX_SUBJECT: Final = 200
MAX_BODY: Final = 2_000


@dataclass(frozen=True, slots=True)
class OutgoingNotification:
    """What a provider delivers (already bounded and free of secrets)."""

    notification_id: UUID
    response_id: UUID
    kind: str
    subject: str
    body: str
    trace_id: str
    host_id: str


@dataclass(frozen=True, slots=True)
class DeliveryReceipt:
    """A provider's acknowledgement."""

    delivered: bool
    external_reference: str | None = None


class NotificationProvider(Protocol):
    """Delivers operator notifications (see the module documentation)."""

    @property
    def name(self) -> str:
        """The provider's name (stored with every notification)."""

    @property
    def external(self) -> bool:
        """Whether delivery reaches outside ADIS (then dry-run suppresses it)."""

    async def deliver(self, notification: OutgoingNotification) -> DeliveryReceipt:
        """Deliver once; raise ``TransientInfrastructureError`` when it may work later."""


def bounded(text: str, limit: int) -> str:
    """``text`` scrubbed of recognizable secrets and cut to ``limit`` characters."""
    cleaned = redact_text(text)
    return cleaned if len(cleaned) <= limit else cleaned[: limit - 1] + "…"


class LogNotificationProvider:
    """Writes each notification as one structured log line (internal, no credential)."""

    @property
    def name(self) -> str:
        """``log``."""
        return "log"

    @property
    def external(self) -> bool:
        """``False``: the log stays inside ADIS's own operations."""
        return False

    async def deliver(self, notification: OutgoingNotification) -> DeliveryReceipt:
        """Log the notification."""
        logger.warning(
            "operator notification",
            extra={
                "action": "operator_notification",
                "notification_id": str(notification.notification_id),
                "response_id": str(notification.response_id),
                "kind": notification.kind,
                "subject": notification.subject,
                "trace_id": notification.trace_id,
                "host_id": notification.host_id,
            },
        )
        return DeliveryReceipt(delivered=True)
