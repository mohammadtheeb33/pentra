"""Sends events to the ADIS ingestion gateway.

``GatewayClient.send`` posts one event (POST /api/security-event); ``send_batch`` posts many
(POST /api/security-events/batch) and returns one result per event.
"""

import http.client
import json
import urllib.error
import urllib.request
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from enum import StrEnum
from typing import Any

from adis import __version__

# 4xx answers that mean "try again later" rather than "this event is invalid".
_RETRYABLE_CLIENT_ERRORS = frozenset({408, 425, 429})


class Delivery(StrEnum):
    DELIVERED = "delivered"  # the gateway accepted the event (published to Kafka)
    REJECTED = "rejected"  # the gateway refused this event; sending it again will not help
    RETRY = "retry"  # gateway or Kafka unavailable; send the same event again later


@dataclass(frozen=True)
class DeliveryResult:
    outcome: Delivery
    detail: str
    http_status: int | None = None
    kafka: dict[str, Any] | None = None


@dataclass(frozen=True)
class BatchDelivery:
    """One result per event, in request order. ``too_large``: split the batch and resend."""

    results: list[DeliveryResult]
    too_large: bool = False


def batch_url_for(gateway_url: str) -> str:
    """The batch endpoint next to a POST /api/security-event URL."""
    base = gateway_url.rstrip("/")
    if base.endswith("/api/security-events/batch"):
        return base
    if base.endswith("/api/security-event"):
        return base[: -len("/api/security-event")] + "/api/security-events/batch"
    raise ValueError(
        "gateway_url must end with /api/security-event (the batch endpoint is derived from it)"
    )


class GatewayClient:
    """Posts one event per request and classifies the gateway's answer.

    With ``require_published`` (the default) an event only counts as delivered when the
    gateway reports that Kafka acknowledged it. A gateway running with Kafka disabled
    answers "validated_only", which is then treated as "retry later", not as success.
    """

    def __init__(
        self,
        url: str,
        *,
        timeout_seconds: float,
        require_published: bool = True,
        opener: Callable[..., Any] | None = None,
    ) -> None:
        self.url = url
        self.timeout_seconds = timeout_seconds
        self.require_published = require_published
        # No proxy handler: events go straight to the gateway, never through a system proxy.
        self._open = opener or urllib.request.build_opener(urllib.request.ProxyHandler({})).open

    def send(self, payload: dict[str, Any]) -> DeliveryResult:
        request = urllib.request.Request(
            self.url,
            data=json.dumps(payload).encode("utf-8"),
            method="POST",
            headers={
                "Content-Type": "application/json",
                "Accept": "application/json",
                "User-Agent": f"adis-windows-eventlog/{__version__}",
            },
        )
        try:
            with self._open(request, timeout=self.timeout_seconds) as response:
                status = response.status
                body = _json_object(response.read())
        except urllib.error.HTTPError as exc:
            return _error_result(exc.code, _json_object(exc.read()))
        except (urllib.error.URLError, http.client.HTTPException, OSError) as exc:
            reason = getattr(exc, "reason", exc)
            return DeliveryResult(Delivery.RETRY, f"gateway unreachable at {self.url}: {reason}")

        state = body.get("status")
        if state == "published":
            kafka = body.get("kafka") if isinstance(body.get("kafka"), dict) else None
            return DeliveryResult(Delivery.DELIVERED, "published to Kafka", status, kafka)
        if state == "validated_only":
            if self.require_published:
                return DeliveryResult(
                    Delivery.RETRY,
                    "the gateway only validated the event (ADIS_KAFKA_ENABLED=false), so it "
                    "is not in Kafka",
                    status,
                )
            return DeliveryResult(Delivery.DELIVERED, "validated only, not published", status)
        return DeliveryResult(Delivery.RETRY, f"unexpected gateway answer (HTTP {status})", status)

    def send_batch(
        self, payloads: Sequence[dict[str, Any]], *, batch_url: str | None = None
    ) -> BatchDelivery:
        """Post ``payloads`` to the batch endpoint; one DeliveryResult per payload."""
        url = batch_url or batch_url_for(self.url)
        request = urllib.request.Request(
            url,
            data=json.dumps({"events": list(payloads)}).encode("utf-8"),
            method="POST",
            headers={
                "Content-Type": "application/json",
                "Accept": "application/json",
                "User-Agent": f"adis-flow-collector/{__version__}",
            },
        )
        try:
            with self._open(request, timeout=self.timeout_seconds) as response:
                status = response.status
                body = _json_object(response.read())
        except urllib.error.HTTPError as exc:
            whole = _error_result(exc.code, _json_object(exc.read()))
            if exc.code == 413 and len(payloads) > 1:
                # Too big as a batch: the caller splits it. A single event that is too big
                # stays rejected, since resending it can never succeed.
                whole = DeliveryResult(Delivery.RETRY, whole.detail, exc.code)
            return BatchDelivery([whole] * len(payloads), too_large=exc.code == 413)
        except (urllib.error.URLError, http.client.HTTPException, OSError) as exc:
            reason = getattr(exc, "reason", exc)
            unreachable = DeliveryResult(Delivery.RETRY, f"gateway unreachable at {url}: {reason}")
            return BatchDelivery([unreachable] * len(payloads))

        missing = DeliveryResult(Delivery.RETRY, "no result for this event in the answer", status)
        results = [missing] * len(payloads)
        for item in body.get("results") or []:
            index = item.get("index") if isinstance(item, dict) else None
            if isinstance(index, int) and 0 <= index < len(payloads):
                results[index] = self._item_result(item, status)
        return BatchDelivery(results)

    def _item_result(self, item: dict[str, Any], status: int) -> DeliveryResult:
        state = item.get("status")
        error = item.get("error") if isinstance(item.get("error"), dict) else {}
        if state == "published":
            kafka = item.get("kafka") if isinstance(item.get("kafka"), dict) else None
            return DeliveryResult(Delivery.DELIVERED, "published to Kafka", status, kafka)
        if state == "validated_only":
            if self.require_published:
                return DeliveryResult(
                    Delivery.RETRY,
                    "the gateway only validated the event (ADIS_KAFKA_ENABLED=false)",
                    status,
                )
            return DeliveryResult(Delivery.DELIVERED, "validated only, not published", status)
        detail = f"{error.get('code', state)}: {error.get('message', '')}".strip()
        if state == "rejected":
            types = [
                str(d.get("type")) for d in error.get("details") or [] if isinstance(d, dict)
            ]
            if types:
                detail += f" ({', '.join(types)})"
            return DeliveryResult(Delivery.REJECTED, detail, status)
        if state == "failed" and error.get("retryable") is False:
            return DeliveryResult(Delivery.REJECTED, detail, status)
        return DeliveryResult(Delivery.RETRY, detail, status)


def _json_object(raw: bytes) -> dict[str, Any]:
    try:
        value = json.loads(raw)
    except (ValueError, TypeError):
        return {}
    return value if isinstance(value, dict) else {}


def _error_result(status: int, body: dict[str, Any]) -> DeliveryResult:
    error = body.get("error") if isinstance(body.get("error"), dict) else {}
    code = error.get("code") or "http_error"
    detail = f"HTTP {status} {code}"
    if error.get("message"):
        detail += f": {error['message']}"
    if 400 <= status < 500 and status not in _RETRYABLE_CLIENT_ERRORS:
        types = [
            str(item.get("type"))
            for item in error.get("details") or []
            if isinstance(item, dict) and item.get("type")
        ]
        if types:
            detail += f" ({', '.join(types)})"
        return DeliveryResult(Delivery.REJECTED, detail, status)
    return DeliveryResult(Delivery.RETRY, detail, status)
