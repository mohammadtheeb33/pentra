"""POST /api/security-events/batch and GatewayClient.send_batch."""

from aiokafka.errors import KafkaConnectionError
from fastapi.testclient import TestClient

from adis.collectors.gateway_client import Delivery, GatewayClient
from adis.common.config import Settings
from adis.gateway.examples import load_examples
from adis.gateway.main import create_app
from conftest import InProcessGatewayOpener

BATCH = "/api/security-events/batch"
VALID = load_examples("valid")


def three_events() -> list[dict]:
    return [
        VALID["system_logs_service_installed"],
        VALID["auth_events_failed_logon"],
        VALID["network_flows_tcp_flow"],
    ]


def test_every_event_is_published_and_acknowledged(client, fake_kafka):
    response = client.post(BATCH, json={"events": three_events()})

    body = response.json()
    assert response.status_code == 200
    assert (body["received"], body["published"], body["rejected"], body["failed"]) == (3, 3, 0, 0)
    assert [r["status"] for r in body["results"]] == ["published"] * 3
    assert [r["kafka"]["topic"] for r in body["results"]] == [
        "system_logs", "auth_events", "network_flows",
    ]  # fmt: skip
    assert len(fake_kafka.records) == 3


def test_an_invalid_event_does_not_stop_the_others(client, fake_kafka):
    events = three_events()
    events.insert(1, {**VALID["auth_events_failed_logon"], "metadata": {"password": "hunter2"}})
    events.insert(2, "not an object")

    response = client.post(BATCH, json={"events": events})

    body = response.json()
    assert (body["published"], body["rejected"]) == (3, 2)
    assert [r["index"] for r in body["results"] if r["status"] == "rejected"] == [1, 2]
    assert body["results"][1]["error"]["details"][0]["type"] == "sensitive_metadata"
    assert "hunter2" not in response.text
    assert len(fake_kafka.records) == 3


def test_kafka_unavailable_marks_events_failed_and_retryable(make_client, fake_kafka):
    fake_kafka.start_errors = [KafkaConnectionError("down")] * 10
    client = make_client(kafka_reconnect_backoff_seconds=0)

    response = client.post(BATCH, json={"events": three_events()})

    body = response.json()
    assert response.status_code == 200
    assert body["failed"] == 3
    assert {r["error"]["retryable"] for r in body["results"]} == {True}
    assert response.headers["Retry-After"] == "5"
    assert fake_kafka.records == []


def test_without_kafka_events_are_only_validated():
    app = create_app(Settings(_env_file=None, kafka_enabled=False))
    with TestClient(app) as client:
        body = client.post(BATCH, json={"events": three_events()}).json()

    assert body["validated_only"] == 3 and body["published"] == 0


def test_too_many_events_is_refused(make_client):
    client = make_client(max_batch_events=2)

    response = client.post(BATCH, json={"events": three_events()})

    assert response.status_code == 413
    assert "ADIS_MAX_BATCH_EVENTS" in response.json()["error"]["message"]


def test_batch_has_its_own_body_limit(make_client):
    client = make_client(max_body_bytes=1024, max_batch_body_bytes=4096)
    big = {"events": three_events() * 20}

    response = client.post(BATCH, json=big)
    single = client.post("/api/security-event", json=VALID["auth_events_failed_logon"])

    assert response.status_code == 413
    assert "ADIS_MAX_BATCH_BODY_BYTES" in response.json()["error"]["message"]
    assert single.status_code == 200


def test_empty_or_malformed_batch_is_422(client):
    assert client.post(BATCH, json={"events": []}).status_code == 422
    assert client.post(BATCH, json={"items": []}).status_code == 422


def test_gateway_client_returns_one_result_per_event(client, fake_kafka):
    events = three_events()
    events.insert(1, {**VALID["auth_events_failed_logon"], "category": "authentication"})
    sender = GatewayClient(
        "http://127.0.0.1:8010/api/security-event",
        timeout_seconds=5,
        opener=InProcessGatewayOpener(client),
    )

    delivery = sender.send_batch(events)

    assert [r.outcome for r in delivery.results] == [
        Delivery.DELIVERED, Delivery.REJECTED, Delivery.DELIVERED, Delivery.DELIVERED,
    ]  # fmt: skip
    assert "unsupported_category" in delivery.results[1].detail
    assert delivery.results[0].kafka["topic"] == "system_logs"


def test_gateway_client_flags_oversized_batches(make_client):
    client = make_client(max_batch_events=1)
    sender = GatewayClient(
        "http://127.0.0.1:8010/api/security-event",
        timeout_seconds=5,
        opener=InProcessGatewayOpener(client),
    )

    delivery = sender.send_batch(three_events())

    assert delivery.too_large
    assert {r.outcome for r in delivery.results} == {Delivery.RETRY}


def test_unreachable_gateway_means_retry_for_every_event():
    sender = GatewayClient("http://127.0.0.1:1/api/security-event", timeout_seconds=1)

    delivery = sender.send_batch(three_events())

    assert [r.outcome for r in delivery.results] == [Delivery.RETRY] * 3
    assert not delivery.too_large
