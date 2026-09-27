"""Private Supabase Storage adapter for immutable, generic versioned artifact objects."""

import asyncio
import re
from types import TracebackType
from typing import Protocol, Self
from urllib.parse import urlsplit

import httpx2
from pydantic import SecretStr

from packages.model_registry.errors import ArtifactExistsError, ArtifactNotFoundError, StorageError

MAX_OBJECT_BYTES = 128 * 1024 * 1024
_PATH = re.compile(
    r"[a-z][a-z0-9_]{0,63}/[A-Za-z0-9][A-Za-z0-9_-]{0,63}/[A-Za-z0-9][A-Za-z0-9_-]{0,63}/artifact\.bin\Z"
)
_BUCKET = re.compile(r"[a-z0-9][a-z0-9._-]{1,61}[a-z0-9]\Z")


class ModelArtifactStorage(Protocol):
    """Opaque object storage, independent of model families or serializer implementations."""

    @property
    def bucket(self) -> str:
        """The configured private bucket identity, recorded in the registry."""
        ...

    async def read(self, path: str) -> bytes:
        """Read a bounded object or raise an explicit storage error."""
        ...

    async def write(self, path: str, data: bytes) -> None:
        """Create one object exclusively; never overwrite an existing artifact."""
        ...


def validate_artifact_path(path: str) -> None:
    """Accept only ADIS's deterministic paths; URLs, traversal and arbitrary files fail."""
    if not _PATH.fullmatch(path):
        raise StorageError("invalid model artifact path")


class SupabaseArtifactStorage:
    """Use authenticated REST requests only, with bounded bodies and no redirects.

    No bucket is silently created or made public. Bucket privacy is checked on each
    operation. This client owns its HTTP pool; the service owner closes it at shutdown.
    """

    def __init__(
        self,
        *,
        url: str,
        service_role_key: SecretStr,
        bucket: str,
        timeout_seconds: float = 60,
        transport: httpx2.AsyncBaseTransport | None = None,
    ) -> None:
        parsed = urlsplit(url)
        if (
            parsed.scheme not in ("http", "https")
            or not parsed.hostname
            or parsed.username is not None
            or parsed.password is not None
            or parsed.query
            or parsed.fragment
            or parsed.path not in ("", "/")
            or (
                parsed.scheme == "http" and parsed.hostname not in ("127.0.0.1", "localhost", "::1")
            )
        ):
            raise StorageError("Storage requires a project HTTPS origin (loopback HTTP for tests)")
        if not _BUCKET.fullmatch(bucket) or not 0 < timeout_seconds <= 300:
            raise StorageError("invalid Storage configuration")
        secret = service_role_key.get_secret_value()
        if not secret.strip():
            raise StorageError("Storage backend credential is required")
        headers = {"apikey": secret}
        # Opaque secret keys are interpreted by Supabase's API gateway, not as JWTs.
        if not secret.startswith("sb_secret_"):
            headers["Authorization"] = f"Bearer {secret}"
        self._bucket = bucket
        self._timeout = timeout_seconds
        self._client = httpx2.AsyncClient(
            base_url=url.rstrip("/") + "/storage/v1/",
            headers=headers,
            timeout=timeout_seconds,
            follow_redirects=False,
            transport=transport,
        )

    @property
    def bucket(self) -> str:
        """The private bucket configured for this service."""
        return self._bucket

    async def _request(
        self,
        method: str,
        endpoint: str,
        *,
        content: bytes | None = None,
        headers: dict[str, str] | None = None,
        limit: int = MAX_OBJECT_BYTES,
    ) -> tuple[int, bytes]:
        try:
            async with (
                asyncio.timeout(self._timeout),
                self._client.stream(
                    method,
                    endpoint,
                    content=content,
                    headers=headers,
                ) as response,
            ):
                data = bytearray()
                bound = limit if response.is_success else min(limit, 64 * 1024)
                async for chunk in response.aiter_bytes():
                    if len(data) + len(chunk) > bound:
                        raise StorageError("Storage response exceeded its size limit")
                    data.extend(chunk)
                return response.status_code, bytes(data)
        except (httpx2.HTTPError, TimeoutError, OSError):
            raise StorageError("Storage request failed") from None

    async def _private_bucket(self) -> None:
        import json

        status, data = await self._request("GET", f"bucket/{self._bucket}", limit=64 * 1024)
        try:
            document = json.loads(data)
            valid = (
                status == 200
                and isinstance(document, dict)
                and document.get("id") == self._bucket
                and document.get("public") is False
            )
        except (ValueError, TypeError):
            valid = False
        if not valid:
            raise StorageError("private model bucket is missing, inaccessible or public")

    async def read(self, path: str) -> bytes:
        """Fetch an authenticated private object, refusing missing/oversized responses."""
        validate_artifact_path(path)
        await self._private_bucket()
        status, data = await self._request("GET", f"object/authenticated/{self._bucket}/{path}")
        if status == 404 or self._error_code(data, status) in ("NoSuchKey", "not_found", "404"):
            raise ArtifactNotFoundError("registered model artifact is missing")
        if status != 200:
            raise StorageError("Storage could not read the model artifact")
        if not data:
            raise StorageError("Storage returned an empty model artifact")
        return data

    async def write(self, path: str, data: bytes) -> None:
        """Upload without upsert; an existing object is never replaced, even on a retry."""
        validate_artifact_path(path)
        if not data or len(data) > MAX_OBJECT_BYTES:
            raise StorageError("empty or oversized model artifact")
        await self._private_bucket()
        status, body = await self._request(
            "POST",
            f"object/{self._bucket}/{path}",
            content=data,
            headers={"Content-Type": "application/octet-stream", "x-upsert": "false"},
            limit=64 * 1024,
        )
        if status in (409, 400) and self._error_code(body, status) in (
            "Duplicate",
            "ResourceAlreadyExists",
            "KeyAlreadyExists",
            "409",
        ):
            raise ArtifactExistsError("model artifact already exists")
        if status not in (200, 201):
            raise StorageError("Storage could not create the model artifact")

    @staticmethod
    def _error_code(data: bytes, status: int) -> str:
        import json

        if status < 400:
            return ""
        try:
            payload = json.loads(data)
            if isinstance(payload, dict):
                return str(payload.get("code", payload.get("error", payload.get("statusCode", ""))))
        except (ValueError, TypeError):
            pass
        return ""

    async def close(self) -> None:
        """Close the owned connection pool."""
        await self._client.aclose()

    async def __aenter__(self) -> Self:
        return self

    async def __aexit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        traceback: TracebackType | None,
    ) -> None:
        await self.close()
