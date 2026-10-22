"""Operator JWT and HTTP authorization boundaries."""

import json
from datetime import UTC, datetime, timedelta
from uuid import uuid4

import httpx
import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from jwt.algorithms import RSAAlgorithm
from pydantic import SecretStr, ValidationError
from starlette.testclient import TestClient
from starlette.websockets import WebSocketDisconnect

from apps.operator_api.app import create_app
from apps.operator_api.auth import AuthenticationError, OperatorAuthenticator
from apps.operator_api.settings import OperatorApiSettings
from packages.config import Environment
from packages.database import Database

ISSUER = "https://auth.example/auth/v1"
AUDIENCE = "authenticated"


def _settings(subject: str) -> OperatorApiSettings:
    return OperatorApiSettings(
        app_env=Environment.TEST,
        supabase_db_url=SecretStr("postgresql+asyncpg://test:test@127.0.0.1:55432/adis_test"),
        jwt_issuer=ISSUER,
        jwt_audience=AUDIENCE,
        response_operators={subject: "viewer"},
    )


def _token(private: rsa.RSAPrivateKey, subject: str, **overrides: object) -> str:
    now = datetime.now(UTC)
    claims: dict[str, object] = {
        "sub": subject,
        "iss": ISSUER,
        "aud": AUDIENCE,
        "iat": now,
        "exp": now + timedelta(minutes=5),
        "role": "admin",  # forged JWT role never grants ADIS permissions
    }
    claims.update(overrides)
    return jwt.encode(claims, private, algorithm="RS256", headers={"kid": "test-key"})


def _jwks_client(private: rsa.RSAPrivateKey) -> httpx.AsyncClient:
    public = json.loads(RSAAlgorithm.to_jwk(private.public_key()))
    public.update({"kid": "test-key", "alg": "RS256", "use": "sig"})
    return httpx.AsyncClient(
        transport=httpx.MockTransport(lambda _request: httpx.Response(200, json={"keys": [public]}))
    )


@pytest.mark.parametrize(
    "origin", ["http://localhost:3000/path", "http://user@localhost:3000", "https://*.example"]
)
def test_cors_origin_must_be_exact(origin: str) -> None:
    with pytest.raises(ValidationError):
        OperatorApiSettings.model_validate(
            {**_settings(str(uuid4())).model_dump(), "operator_cors_origins": origin}
        )


@pytest.mark.asyncio
async def test_verified_subject_gets_only_server_provisioned_viewer_role() -> None:
    """A forged admin claim cannot raise the operator's configured role."""
    subject = str(uuid4())
    private = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    async with _jwks_client(private) as client:
        auth = OperatorAuthenticator(_settings(subject), client)
        principal = await auth.authenticate(_token(private, subject))
    assert principal.actor_id == subject
    assert principal.role == "viewer"
    assert not principal.can("responses:approve")


@pytest.mark.asyncio
@pytest.mark.parametrize("change", ["issuer", "audience", "expired", "unknown", "signature"])
async def test_invalid_or_unprovisioned_tokens_are_refused(change: str) -> None:
    """Issuer, audience, expiry, subject and signature are independently checked."""
    subject = str(uuid4())
    private = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    other = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    overrides: dict[str, object] = {}
    token_subject = subject
    signing_key = private
    if change == "issuer":
        overrides["iss"] = "https://other.example/auth/v1"
    elif change == "audience":
        overrides["aud"] = "service_role"
    elif change == "expired":
        overrides["exp"] = datetime.now(UTC) - timedelta(minutes=5)
    elif change == "unknown":
        token_subject = str(uuid4())
    else:
        signing_key = other
    async with _jwks_client(private) as client:
        auth = OperatorAuthenticator(_settings(subject), client)
        with pytest.raises(AuthenticationError):
            await auth.authenticate(_token(signing_key, token_subject, **overrides))


@pytest.mark.asyncio
async def test_http_routes_require_jwt_and_bind_role() -> None:
    """A direct API request needs a verified token; an ingestion token does not work."""
    subject = str(uuid4())
    private = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    settings = _settings(subject)
    database = Database.from_settings(settings)
    async with _jwks_client(private) as jwks_client:
        app = create_app(settings, database=database, client=jwks_client)
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://test"
        ) as client:
            assert (await client.get("/api/v1/operator/me")).status_code == 401
            assert (
                await client.get(
                    "/api/v1/operator/me", headers={"Authorization": "Bearer ingest-token"}
                )
            ).status_code == 401
            valid = await client.get(
                "/api/v1/operator/me",
                headers={"Authorization": f"Bearer {_token(private, subject)}"},
            )
            assert valid.status_code == 200
            assert valid.json()["role"] == "viewer"
            assert "responses:approve" not in valid.json()["permissions"]
            assert (
                await client.post(
                    f"/api/v1/operator/responses/{uuid4()}/approve",
                    headers={"Authorization": "Bearer ingest-token"},
                    json={"reason": "A valid operational reason"},
                )
            ).status_code == 401
    await database.dispose()


@pytest.mark.asyncio
async def test_unknown_key_refresh_is_bounded() -> None:
    """Untrusted kid values cannot force an unlimited JWKS fetch per request."""
    subject = str(uuid4())
    private = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    public = json.loads(RSAAlgorithm.to_jwk(private.public_key()))
    public.update({"kid": "test-key", "alg": "RS256", "use": "sig"})
    requests = 0

    def jwks(_request: httpx.Request) -> httpx.Response:
        nonlocal requests
        requests += 1
        return httpx.Response(200, json={"keys": [public]})

    async with httpx.AsyncClient(transport=httpx.MockTransport(jwks)) as client:
        auth = OperatorAuthenticator(_settings(subject), client)
        for kid in ("missing-1", "missing-2", "missing-3"):
            token = jwt.encode(
                {
                    "sub": subject,
                    "iss": ISSUER,
                    "aud": AUDIENCE,
                    "iat": datetime.now(UTC),
                    "exp": datetime.now(UTC) + timedelta(minutes=5),
                },
                private,
                algorithm="RS256",
                headers={"kid": kid},
            )
            with pytest.raises(AuthenticationError):
                await auth.authenticate(token)
    assert requests == 2  # initial cache fill and one forced rotation check


@pytest.mark.asyncio
async def test_invalid_jwks_is_authentication_failure() -> None:
    """A malformed issuer key cannot become a 500 on an operator request."""
    subject = str(uuid4())
    private = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    async with httpx.AsyncClient(
        transport=httpx.MockTransport(
            lambda _request: httpx.Response(
                200, json={"keys": [{"kid": "test-key", "alg": "RS256", "kty": "bad"}]}
            )
        )
    ) as client:
        auth = OperatorAuthenticator(_settings(subject), client)
        with pytest.raises(AuthenticationError, match="signing keys unavailable"):
            await auth.authenticate(_token(private, subject))


def test_websocket_rejects_untrusted_origin_and_missing_token() -> None:
    """Socket messages require an allowed origin and a verified access token."""
    subject = str(uuid4())
    settings = _settings(subject)
    database = Database.from_settings(settings)
    app = create_app(settings, database=database)
    with TestClient(app) as client:
        with (
            pytest.raises(WebSocketDisconnect) as wrong_origin,
            client.websocket_connect(
                "/api/v1/operator/live/events", headers={"origin": "https://attacker.example"}
            ),
        ):
            pass
        assert wrong_origin.value.code == 4403
        with client.websocket_connect(
            "/api/v1/operator/live/events", headers={"origin": "http://localhost:3000"}
        ) as websocket:
            websocket.send_json({"type": "auth", "token": "ingest-token"})
            with pytest.raises(WebSocketDisconnect) as missing_token:
                websocket.receive_json()
        assert missing_token.value.code == 4401
