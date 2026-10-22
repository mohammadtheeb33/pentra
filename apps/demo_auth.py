"""Loopback-only development Auth fixture for the operator console.

This emulates the small Supabase Auth surface used by the browser. It never
creates a hosted Supabase user and must never be used outside a local demo or
the browser tests.

The configuration holds one account (``subject``, ``email``, ``password_salt``,
``password_hash``) or several (``accounts``: a list of such objects), and one
RSA signing key (``private_key_pem``, ``kid``). ``ADIS_DEMO_AUTH_PORT`` (default
54321) sets the loopback port, which is part of the token issuer, and
``ADIS_DEMO_AUTH_ORIGINS`` (comma separated) the browser origins allowed by CORS.
"""

import hashlib
import hmac
import json
import logging
import os
import secrets
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, Final
from uuid import UUID

import jwt
import uvicorn
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi import FastAPI, Header, HTTPException, Query, Request
from fastapi.middleware.cors import CORSMiddleware
from jwt.algorithms import RSAAlgorithm

DEFAULT_PORT: Final = 54321
DEFAULT_ORIGINS: Final = ("http://localhost:3000", "http://127.0.0.1:3000")
_LIFETIME = timedelta(hours=1)


def issuer(port: int = DEFAULT_PORT) -> str:
    """The token issuer of the fixture listening on ``port``."""
    return f"http://127.0.0.1:{port}/auth/v1"


@dataclass(frozen=True, slots=True)
class _Account:
    subject: str
    email: str
    salt: bytes
    password_hash: bytes


def _accounts(config: dict[str, Any]) -> tuple[_Account, ...]:
    entries = config.get("accounts", [config])
    accounts = tuple(
        _Account(
            subject=str(UUID(entry["subject"])),
            email=str(entry["email"]),
            salt=bytes.fromhex(entry["password_salt"]),
            password_hash=bytes.fromhex(entry["password_hash"]),
        )
        for entry in entries
    )
    if not accounts or len({a.email.lower() for a in accounts}) != len(accounts):
        raise ValueError("local Auth needs at least one account and unique emails")
    return accounts


def create_app(
    config_path: Path, *, port: int = DEFAULT_PORT, origins: Sequence[str] = DEFAULT_ORIGINS
) -> FastAPI:
    """Load the generated local accounts and expose a minimal Auth test fixture."""
    config: dict[str, Any] = json.loads(config_path.read_text(encoding="utf-8"))
    accounts = _accounts(config)
    by_subject = {account.subject: account for account in accounts}
    token_issuer = issuer(port)
    private_key = serialization.load_pem_private_key(
        config["private_key_pem"].encode(), password=None
    )
    if not isinstance(private_key, rsa.RSAPrivateKey):
        raise ValueError("local demo signing key must be RSA")
    public_jwk: dict[str, Any] = json.loads(RSAAlgorithm.to_jwk(private_key.public_key()))
    public_jwk.update({"kid": config["kid"], "alg": "RS256", "use": "sig"})
    refreshes: dict[str, tuple[str, datetime]] = {}

    app = FastAPI(title="ADIS local demo Auth", docs_url=None, redoc_url=None)
    app.add_middleware(
        CORSMiddleware,
        allow_origins=list(origins),
        allow_methods=["GET", "POST"],
        allow_headers=["*"],
    )

    def user(account: _Account) -> dict[str, Any]:
        now = datetime.now(UTC).isoformat()
        return {
            "id": account.subject,
            "aud": "authenticated",
            "role": "authenticated",
            "email": account.email,
            "email_confirmed_at": now,
            "phone": "",
            "app_metadata": {"provider": "email", "providers": ["email"]},
            "user_metadata": {},
            "identities": [],
            "created_at": now,
            "updated_at": now,
        }

    def session(account: _Account) -> dict[str, Any]:
        now = datetime.now(UTC)
        refresh = secrets.token_urlsafe(32)
        refreshes[refresh] = (account.subject, now + timedelta(days=1))
        token = jwt.encode(
            {
                "sub": account.subject,
                "iss": token_issuer,
                "aud": "authenticated",
                "iat": now,
                "exp": now + _LIFETIME,
                "email": account.email,
                "role": "authenticated",
            },
            private_key,
            algorithm="RS256",
            headers={"kid": config["kid"]},
        )
        return {
            "access_token": token,
            "token_type": "bearer",
            "expires_in": int(_LIFETIME.total_seconds()),
            "expires_at": int((now + _LIFETIME).timestamp()),
            "refresh_token": refresh,
            "user": user(account),
        }

    def authenticate(email: str, password: str) -> _Account | None:
        found: _Account | None = None
        for account in accounts:  # every account is checked: no early exit on a match
            candidate = hashlib.pbkdf2_hmac("sha256", password.encode(), account.salt, 600_000)
            email_matches = hmac.compare_digest(email.lower(), account.email.lower())
            if email_matches and hmac.compare_digest(candidate, account.password_hash):
                found = account
        return found

    @app.get("/health")
    async def health() -> dict[str, str]:
        return {"status": "ok"}

    @app.get("/auth/v1/.well-known/jwks.json")
    async def jwks() -> dict[str, list[dict[str, Any]]]:
        return {"keys": [public_jwk]}

    @app.post("/auth/v1/token")
    async def token(
        request: Request, grant_type: str = Query(default="password")
    ) -> dict[str, Any]:
        try:
            body: Any = await request.json()
        except ValueError as error:
            raise HTTPException(status_code=400, detail="Invalid request") from error
        if not isinstance(body, dict):
            raise HTTPException(status_code=400, detail="Invalid request")
        if grant_type == "password":
            email = body.get("email")
            password = body.get("password")
            if not isinstance(email, str) or not isinstance(password, str):
                raise HTTPException(status_code=400, detail="Invalid login credentials")
            account = authenticate(email, password)
            if account is None:
                raise HTTPException(status_code=400, detail="Invalid login credentials")
            return session(account)
        if grant_type == "refresh_token":
            supplied = body.get("refresh_token")
            if not isinstance(supplied, str):
                raise HTTPException(status_code=401, detail="Session expired")
            subject, expires = refreshes.pop(supplied, ("", datetime.min.replace(tzinfo=UTC)))
            if expires < datetime.now(UTC) or subject not in by_subject:
                raise HTTPException(status_code=401, detail="Session expired")
            return session(by_subject[subject])
        raise HTTPException(status_code=400, detail="Unsupported grant type")

    @app.get("/auth/v1/user")
    async def current_user(authorization: str = Header(default="")) -> dict[str, Any]:
        if not authorization.startswith("Bearer "):
            raise HTTPException(status_code=401, detail="Not authenticated")
        try:
            claims = jwt.decode(
                authorization[7:],
                private_key.public_key(),
                algorithms=["RS256"],
                issuer=token_issuer,
                audience="authenticated",
            )
        except jwt.PyJWTError as error:
            raise HTTPException(status_code=401, detail="Invalid session") from error
        account = by_subject.get(str(claims.get("sub")))
        if account is None:
            raise HTTPException(status_code=401, detail="Invalid session")
        return user(account)

    @app.post("/auth/v1/logout", status_code=204)
    async def logout() -> None:
        return None

    return app


def main() -> None:
    """Run only on loopback in a development or test environment."""
    if os.environ.get("APP_ENV", "development") not in {"development", "test"}:
        raise SystemExit("local demo Auth is disabled outside development/test")
    config_path = Path(os.environ.get("ADIS_DEMO_AUTH_CONFIG", ".verification/demo/auth.json"))
    if not config_path.is_file():
        raise SystemExit("run scripts/setup_local_demo.py first")
    port = int(os.environ.get("ADIS_DEMO_AUTH_PORT", str(DEFAULT_PORT)))
    raw_origins = os.environ.get("ADIS_DEMO_AUTH_ORIGINS", "")
    origins = tuple(o.strip() for o in raw_origins.split(",") if o.strip()) or DEFAULT_ORIGINS
    logging.basicConfig(level=logging.INFO)
    uvicorn.run(
        create_app(config_path, port=port, origins=origins),
        host="127.0.0.1",
        port=port,
        access_log=False,
    )


if __name__ == "__main__":
    main()
