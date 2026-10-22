"""GatewayClient answer classification, with a fake HTTP opener (no network)."""

import io
import json
import urllib.error

import pytest

from adis.collectors.gateway_client import Delivery, GatewayClient

URL = "http://127.0.0.1:8010/api/security-event"
PAYLOAD = {"event_uid": "6f1c2a52-9a8e-4c1b-8a4e-2f0d8b7e5c31", "category": "system_logs"}


class FakeResponse:
    def __init__(self, status: int, body: dict) -> None:
        self.status = status
        self._body = json.dumps(body).encode()

    def read(self) -> bytes:
        return self._body

    def __enter__(self):
        return self

    def __exit__(self, *exc) -> None:
        return None


class FakeOpener:
    def __init__(self, answer) -> None:
        self.answer = answer
        self.requests = []

    def __call__(self, request, timeout):
        self.requests.append((request, timeout))
        if isinstance(self.answer, BaseException):
            raise self.answer
        return self.answer


def http_error(status: int, body: dict | str) -> urllib.error.HTTPError:
    raw = body.encode() if isinstance(body, str) else json.dumps(body).encode()
    return urllib.error.HTTPError(URL, status, "error", {}, io.BytesIO(raw))


def client(answer, **options) -> tuple[GatewayClient, FakeOpener]:
    opener = FakeOpener(answer)
    return GatewayClient(URL, timeout_seconds=15, opener=opener, **options), opener


def test_event_is_posted_as_json():
    gateway, opener = client(FakeResponse(200, {"status": "published", "kafka": {}}))

    gateway.send(PAYLOAD)

    request, timeout = opener.requests[0]
    assert request.get_method() == "POST"
    assert request.full_url == URL
    assert request.get_header("Content-type") == "application/json"
    assert json.loads(request.data) == PAYLOAD
    assert timeout == 15


def test_published_event_is_delivered():
    kafka = {"topic": "system_logs", "partition": 1, "offset": 7}
    gateway, _ = client(FakeResponse(200, {"status": "published", "kafka": kafka}))

    result = gateway.send(PAYLOAD)

    assert result.outcome is Delivery.DELIVERED
    assert result.kafka == kafka


def test_validated_only_is_not_counted_as_delivered_by_default():
    gateway, _ = client(FakeResponse(200, {"status": "validated_only"}))

    result = gateway.send(PAYLOAD)

    assert result.outcome is Delivery.RETRY
    assert "not in Kafka" in result.detail


def test_validated_only_can_be_accepted_for_testing():
    gateway, _ = client(FakeResponse(200, {"status": "validated_only"}), require_published=False)

    assert gateway.send(PAYLOAD).outcome is Delivery.DELIVERED


@pytest.mark.parametrize(
    ("status", "outcome"),
    [(400, Delivery.REJECTED), (413, Delivery.REJECTED), (415, Delivery.REJECTED),
     (422, Delivery.REJECTED), (429, Delivery.RETRY), (500, Delivery.RETRY),
     (502, Delivery.RETRY), (503, Delivery.RETRY), (504, Delivery.RETRY)],
)
def test_http_errors_are_classified(status, outcome):
    body = {"status": "rejected", "error": {"code": "some_code", "message": "Some message."}}
    gateway, _ = client(http_error(status, body))

    result = gateway.send(PAYLOAD)

    assert result.outcome is outcome
    assert result.http_status == status
    assert result.detail.startswith(f"HTTP {status} some_code: Some message.")


def test_rejection_detail_lists_the_validation_problems():
    body = {"error": {"code": "validation_error", "message": "The event failed validation.",
                      "details": [{"type": "hostname_format"}, {"type": "unsupported_category"}]}}
    gateway, _ = client(http_error(422, body))

    result = gateway.send(PAYLOAD)

    assert result.detail.endswith("(hostname_format, unsupported_category)")


def test_non_json_error_body_is_handled():
    gateway, _ = client(http_error(502, "<html>bad gateway</html>"))

    result = gateway.send(PAYLOAD)

    assert result.outcome is Delivery.RETRY
    assert result.detail == "HTTP 502 http_error"


@pytest.mark.parametrize(
    "error",
    [urllib.error.URLError(ConnectionRefusedError(10061, "refused")), TimeoutError("timed out"),
     ConnectionResetError("reset")],
)
def test_unreachable_gateway_means_retry(error):
    gateway, _ = client(error)

    result = gateway.send(PAYLOAD)

    assert result.outcome is Delivery.RETRY
    assert result.detail.startswith(f"gateway unreachable at {URL}")
