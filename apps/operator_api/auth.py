"""Verify Supabase asymmetric access JWTs and bind subjects to ADIS roles.

Supabase projects using legacy HS256 tokens need an asymmetric signing key before
this API can authenticate them. The browser's anon key is never used to validate
tokens; untrusted JWT role claims never grant ADIS permissions.
"""

import asyncio
import time
from typing import Any
from uuid import UUID

import httpx
import jwt
from jwt import InvalidTokenError, PyJWK

from apps.operator_api.settings import OperatorApiSettings
from packages.security.authorization import Principal, operator_principal

_ALGORITHMS = frozenset({"RS256", "ES256", "EdDSA"})


class AuthenticationError(Exception):
    """An access token could not be trusted or does not name a provisioned operator."""


class OperatorAuthenticator:
    """Caches issuer JWKS and verifies every bearer token locally."""

    def __init__(self, settings: OperatorApiSettings, client: httpx.AsyncClient) -> None:
        self._issuer = settings.jwt_issuer.rstrip("/")
        self._audience = settings.jwt_audience
        self._roles = dict(settings.response_operators)
        self._client = client
        self._cache_seconds = settings.operator_jwks_cache_seconds
        self._keys: dict[str, PyJWK] = {}
        self._expires_at = 0.0
        self._next_forced_refresh_at = 0.0
        self._lock = asyncio.Lock()

    async def _refresh(self, *, force: bool = False) -> None:
        async with self._lock:
            now = time.monotonic()
            if force:
                if now < self._next_forced_refresh_at:
                    return
                self._next_forced_refresh_at = now + 30
            elif now < self._expires_at:
                return
            try:
                response = await self._client.get(
                    f"{self._issuer}/.well-known/jwks.json", timeout=5.0
                )
                response.raise_for_status()
                document = response.json()
                keys = document.get("keys") if isinstance(document, dict) else None
                if not isinstance(keys, list) or len(keys) > 32:
                    raise ValueError("invalid JWKS")
                parsed: dict[str, PyJWK] = {}
                for raw in keys:
                    if not isinstance(raw, dict):
                        continue
                    kid = raw.get("kid")
                    alg = raw.get("alg")
                    if not isinstance(kid, str) or not 1 <= len(kid) <= 128:
                        continue
                    if alg not in _ALGORITHMS or raw.get("use", "sig") != "sig":
                        continue
                    parsed[kid] = PyJWK.from_dict(raw, algorithm=alg)
                if not parsed:
                    raise ValueError("no supported signing keys")
            except (httpx.HTTPError, jwt.PyJWTError, ValueError, TypeError, KeyError) as error:
                raise AuthenticationError("signing keys unavailable") from error
            self._keys = parsed
            self._expires_at = time.monotonic() + self._cache_seconds

    async def authenticate(self, token: str) -> Principal:
        """Return the server-provisioned principal, or refuse the token."""
        if not token or len(token) > 8192:
            raise AuthenticationError("invalid access token")
        try:
            header: dict[str, Any] = jwt.get_unverified_header(token)
            kid = header.get("kid")
            algorithm = header.get("alg")
            if not isinstance(kid, str) or algorithm not in _ALGORITHMS:
                raise AuthenticationError("unsupported signing key")
            await self._refresh()
            key = self._keys.get(kid)
            if key is None:
                await self._refresh(force=True)
                key = self._keys.get(kid)
            if key is None or key.algorithm_name != algorithm:
                raise AuthenticationError("unknown signing key")
            claims = jwt.decode(
                token,
                key=key.key,
                algorithms=[algorithm],
                audience=self._audience,
                issuer=self._issuer,
                leeway=30,
                options={"require": ["exp", "iat", "iss", "aud", "sub"]},
            )
            subject = str(UUID(claims["sub"]))
        except (InvalidTokenError, ValueError, TypeError, KeyError) as error:
            raise AuthenticationError("invalid access token") from error
        principal = operator_principal(subject, self._roles)
        if principal.role is None:
            raise AuthenticationError("operator is not provisioned")
        return principal
