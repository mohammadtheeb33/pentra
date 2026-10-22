from fastapi.testclient import TestClient

from adis import __version__
from adis.common.config import Settings
from adis.gateway.main import create_app


def test_liveness_reports_ok(client: TestClient) -> None:
    response = client.get("/health")

    assert response.status_code == 200
    body = response.json()
    assert body["status"] == "ok"
    assert body["version"] == __version__
    assert body["service"] == "ADIS Ingestion Gateway"
    assert body["environment"] == "development"
    assert body["timestamp"].endswith("Z")


def test_readiness_reports_kafka_ok_when_broker_and_topics_exist(client: TestClient) -> None:
    response = client.get("/health/ready")

    assert response.status_code == 200
    body = response.json()
    assert body["ready"] is True
    assert body["components"]["event_validation"]["status"] == "ok"
    assert body["components"]["kafka"]["status"] == "ok"


def test_readiness_reports_kafka_as_disabled_in_validation_only_mode(settings) -> None:
    with TestClient(create_app(settings)) as client:
        body = client.get("/health/ready").json()

    assert body["ready"] is True
    assert body["components"]["kafka"]["status"] == "disabled"


def test_swagger_ui_and_openapi_are_served(client: TestClient) -> None:
    assert client.get("/docs").status_code == 200
    paths = client.get("/openapi.json").json()["paths"]
    assert {"/api/security-event", "/health", "/health/ready"} <= set(paths)


def test_docs_can_be_disabled() -> None:
    with TestClient(create_app(Settings(_env_file=None, docs_enabled=False))) as client:
        assert client.get("/docs").status_code == 404
        assert client.get("/openapi.json").status_code == 404
        assert client.get("/health").status_code == 200
