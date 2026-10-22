"""Phase 7.5 authentication matrix: every forged or malformed token is refused.

Complements test_auth.py (issuer, audience, expiry, unknown subject, foreign signature)
with algorithm confusion, missing claims, future tokens, malformed subjects, unknown key
ids, oversized tokens, credentials outside the Authorization header, and the WebSocket
first message.
"""

import hashlib
import hmac
import json
from datetime import UTC, datetime, timedelta
from uuid import uuid4

import httpx
import jwt
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from jwt.algorithms import RSAAlgorithm
from pydantic import SecretStr
from starlette.testclient import TestClient
from starlette.websockets import WebSocketDisconnect

from apps.operator_api.app import create_app
from apps.operator_api.auth import AuthenticationError, OperatorAuthenticator
from apps.operator_api.settings import OperatorApiSettings
from packages.config import Environment
from packages.database import Database

ISSUER = "https://auth.example/auth/v1"
AUDIENCE = "authenticated"
SUBJECT = str(uuid4())
PRIVATE = rsa.generate_private_key(public_exponent=65537, key_size=2048)


def settings() -> OperatorApiSettings:
    return OperatorApiSettings(
        app_env=Environment.TEST,
        supabase_db_url=SecretStr("postgresql+asyncpg://test:test@127.0.0.1:1/unused"),
        jwt_issuer=ISSUER,
        jwt_audience=AUDIENCE,
        response_operators={SUBJECT: "analyst"},
    )


def jwks() -> httpx.AsyncClient:
    public = json.loads(RSAAlgorithm.to_jwk(PRIVATE.public_key()))
    public.update({"kid": "k1", "alg": "RS256", "use": "sig"})
    return httpx.AsyncClient(
        transport=httpx.MockTransport(lambda _request: httpx.Response(200, json={"keys": [public]}))
    )


def claims(**changes: object) -> dict[str, object]:
    now = datetime.now(UTC)
    values: dict[str, object] = {
        "sub": SUBJECT,
        "iss": ISSUER,
        "aud": AUDIENCE,
        "iat": now,
        "exp": now + timedelta(minutes=5),
    }
    values.update(changes)
    return {key: value for key, value in values.items() if value is not None}


def rs256(**changes: object) -> str:
    return jwt.encode(claims(**changes), PRIVATE, algorithm="RS256", headers={"kid": "k1"})


def public_pem() -> bytes:
    return PRIVATE.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    )


def forged(kind: str) -> str:
    """Tokens an attacker could build without the private key, or malformed ones."""
    if kind == "alg-none":
        header = {"alg": "none", "kid": "k1", "typ": "JWT"}
        encode = jwt.utils.base64url_encode
        return (
            encode(json.dumps(header).encode()).decode()
            + "."
            + encode(json.dumps(claims(iat=1, exp=4_102_444_800)).encode()).decode()
            + "."
        )
    if kind == "hs256-with-public-key":
        # Algorithm confusion: the server's public key used as an HMAC secret.
        encode = jwt.utils.base64url_encode
        signing_input = (
            encode(json.dumps({"alg": "HS256", "kid": "k1", "typ": "JWT"}).encode())
            + b"."
            + encode(json.dumps(claims(iat=1, exp=4_102_444_800)).encode())
        )
        signature = hmac.new(public_pem(), signing_input, hashlib.sha256).digest()
        return (signing_input + b"." + encode(signature)).decode()
    if kind == "missing-exp":
        return rs256(exp=None)
    if kind == "missing-iat":
        return rs256(iat=None)
    if kind == "missing-sub":
        return rs256(sub=None)
    if kind == "not-yet-valid":
        return rs256(nbf=datetime.now(UTC) + timedelta(hours=1))
    if kind == "issued-in-the-future":
        return rs256(iat=datetime.now(UTC) + timedelta(hours=1))
    if kind == "subject-not-uuid":
        return rs256(sub="admin")
    if kind == "unknown-kid":
        return jwt.encode(claims(), PRIVATE, algorithm="RS256", headers={"kid": "k2"})
    if kind == "no-kid":
        return jwt.encode(claims(), PRIVATE, algorithm="RS256")
    if kind == "oversized":
        return rs256(padding="p" * 9000)
    if kind == "garbage":
        return "not.a.jwt"
    raise AssertionError(kind)


KINDS = (
    "alg-none",
    "hs256-with-public-key",
    "missing-exp",
    "missing-iat",
    "missing-sub",
    "not-yet-valid",
    "issued-in-the-future",
    "subject-not-uuid",
    "unknown-kid",
    "no-kid",
    "oversized",
    "garbage",
)


@pytest.mark.asyncio
@pytest.mark.parametrize("kind", KINDS)
async def test_forged_and_malformed_tokens_are_refused(kind: str) -> None:
    async with jwks() as client:
        authenticator = OperatorAuthenticator(settings(), client)
        assert (await authenticator.authenticate(rs256())).role == "analyst"
        with pytest.raises(AuthenticationError):
            await authenticator.authenticate(forged(kind))


@pytest.mark.asyncio
async def test_credentials_are_accepted_only_as_a_bearer_header() -> None:
    database = Database.from_settings(settings())
    async with jwks() as client:
        app = create_app(settings(), database=database, client=client)
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://test"
        ) as http:
            token = rs256()
            assert (
                await http.get("/api/v1/operator/me", headers={"Authorization": f"Bearer {token}"})
            ).status_code == 200
            for headers, url in (
                ({}, f"/api/v1/operator/me?access_token={token}"),
                ({"Cookie": f"sb-access-token={token}"}, "/api/v1/operator/me"),
                ({"Authorization": f"Basic {token}"}, "/api/v1/operator/me"),
                ({"Authorization": token}, "/api/v1/operator/me"),
            ):
                assert (await http.get(url, headers=headers)).status_code == 401
    await database.dispose()


@pytest.mark.parametrize("kind", ["alg-none", "unknown-kid", "subject-not-uuid"])
def test_websocket_refuses_forged_first_message(kind: str) -> None:
    database = Database.from_settings(settings())
    app = create_app(settings(), database=database, client=jwks())
    with (
        TestClient(app) as client,
        client.websocket_connect(
            "/api/v1/operator/live/events", headers={"origin": "http://localhost:3000"}
        ) as socket,
    ):
        socket.send_json({"type": "auth", "token": forged(kind)})
        with pytest.raises(WebSocketDisconnect) as closed:
            socket.receive_json()
    assert closed.value.code == 4401
