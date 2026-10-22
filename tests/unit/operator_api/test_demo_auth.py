"""The local demo identity fixture issues signed viewer tokens only after login."""

import hashlib
import json
from datetime import UTC, datetime
from pathlib import Path
from uuid import uuid4

import httpx
import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat

from apps.demo_auth import create_app


@pytest.mark.asyncio
async def test_demo_login_rejects_bad_password_and_signs_local_token(tmp_path: Path) -> None:
    private = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    salt = b"0123456789abcdef"
    subject = str(uuid4())
    config = tmp_path / "auth.json"
    config.write_text(
        json.dumps(
            {
                "subject": subject,
                "email": "demo.viewer@adis.invalid",
                "password_salt": salt.hex(),
                "password_hash": hashlib.pbkdf2_hmac(
                    "sha256", b"correct-password", salt, 600_000
                ).hex(),
                "private_key_pem": private.private_bytes(
                    Encoding.PEM, PrivateFormat.PKCS8, NoEncryption()
                ).decode(),
                "kid": "test-kid",
            }
        ),
        encoding="utf-8",
    )
    app = create_app(config)
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://test"
    ) as client:
        invalid = await client.post(
            "/auth/v1/token?grant_type=password",
            json={"email": "demo.viewer@adis.invalid", "password": "wrong"},
        )
        assert invalid.status_code == 400
        valid = await client.post(
            "/auth/v1/token?grant_type=password",
            json={"email": "demo.viewer@adis.invalid", "password": "correct-password"},
        )
        assert valid.status_code == 200
        body = valid.json()
        assert body["user"]["id"] == subject
        jwks = (await client.get("/auth/v1/.well-known/jwks.json")).json()["keys"]
        assert "d" not in jwks[0]
        claims = jwt.decode(
            body["access_token"],
            jwt.PyJWK.from_dict(jwks[0]).key,
            algorithms=["RS256"],
            issuer="http://127.0.0.1:54321/auth/v1",
            audience="authenticated",
        )
        assert claims["sub"] == subject
        assert datetime.fromtimestamp(claims["exp"], UTC) > datetime.now(UTC)
        refreshed = await client.post(
            "/auth/v1/token?grant_type=refresh_token",
            json={"refresh_token": body["refresh_token"]},
        )
        assert refreshed.status_code == 200
        assert refreshed.json()["refresh_token"] != body["refresh_token"]
        replay = await client.post(
            "/auth/v1/token?grant_type=refresh_token",
            json={"refresh_token": body["refresh_token"]},
        )
        assert replay.status_code == 401


@pytest.mark.asyncio
async def test_several_accounts_each_sign_their_own_subject(tmp_path: Path) -> None:
    private = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    accounts = []
    for name in ("viewer", "analyst"):
        salt = name.encode().ljust(16, b"0")
        accounts.append(
            {
                "subject": str(uuid4()),
                "email": f"{name}@adis.invalid",
                "password_salt": salt.hex(),
                "password_hash": hashlib.pbkdf2_hmac(
                    "sha256", f"{name}-password".encode(), salt, 600_000
                ).hex(),
            }
        )
    config = tmp_path / "auth.json"
    config.write_text(
        json.dumps(
            {
                "accounts": accounts,
                "private_key_pem": private.private_bytes(
                    Encoding.PEM, PrivateFormat.PKCS8, NoEncryption()
                ).decode(),
                "kid": "test-kid",
            }
        ),
        encoding="utf-8",
    )
    app = create_app(config, port=54329, origins=("http://127.0.0.1:3100",))
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://test"
    ) as client:
        crossed = await client.post(
            "/auth/v1/token?grant_type=password",
            json={"email": "viewer@adis.invalid", "password": "analyst-password"},
        )
        assert crossed.status_code == 400  # one account's password never opens another
        for account, name in zip(accounts, ("viewer", "analyst"), strict=True):
            body = (
                await client.post(
                    "/auth/v1/token?grant_type=password",
                    json={"email": f"{name}@adis.invalid", "password": f"{name}-password"},
                )
            ).json()
            claims = jwt.decode(
                body["access_token"],
                private.public_key(),
                algorithms=["RS256"],
                issuer="http://127.0.0.1:54329/auth/v1",
                audience="authenticated",
            )
            assert claims["sub"] == account["subject"]
            me = await client.get(
                "/auth/v1/user", headers={"Authorization": f"Bearer {body['access_token']}"}
            )
            assert me.json()["email"] == f"{name}@adis.invalid"
            refreshed = await client.post(
                "/auth/v1/token?grant_type=refresh_token",
                json={"refresh_token": body["refresh_token"]},
            )
            assert refreshed.json()["user"]["id"] == account["subject"]
