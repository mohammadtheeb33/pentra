import pytest
from fastapi.testclient import TestClient
from pydantic import ValidationError

from adis.common.config import Settings
from adis.gateway.main import create_app


def test_defaults_bind_to_localhost() -> None:
    settings = Settings(_env_file=None)

    assert settings.host == "127.0.0.1"
    assert settings.port == 8000
    assert settings.max_body_bytes == 64 * 1024


def test_environment_variables_override_defaults(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("ADIS_PORT", "9001")
    monkeypatch.setenv("ADIS_ENVIRONMENT", "lab")
    monkeypatch.setenv("ADIS_MAX_BODY_BYTES", "2048")

    settings = Settings(_env_file=None)

    assert settings.port == 9001
    assert settings.environment == "lab"
    assert settings.max_body_bytes == 2048


def test_invalid_setting_is_rejected(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("ADIS_PORT", "70000")

    with pytest.raises(ValidationError):
        Settings(_env_file=None)


def test_app_uses_the_configured_body_limit(valid_event: dict) -> None:
    app = create_app(Settings(_env_file=None, max_body_bytes=2048))
    valid_event["metadata"]["notes"] = "x" * 3000

    with TestClient(app) as client:
        response = client.post("/api/security-event", json=valid_event)

    assert response.status_code == 413
    assert response.json()["error"]["code"] == "payload_too_large"
