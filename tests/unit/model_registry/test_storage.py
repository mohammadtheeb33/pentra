"""Private authenticated storage, deterministic paths and sanitized failures."""

import json

import httpx2
import pytest
from pydantic import SecretStr, ValidationError

from packages.model_registry.domain import AuditContext, ModelKey, checked_json
from packages.model_registry.errors import ArtifactExistsError, ArtifactNotFoundError, StorageError
from packages.model_registry.storage import SupabaseArtifactStorage

PATH = "isolation_forest/network/v1/artifact.bin"
SECRET = "test-backend-credential"  # noqa: S105 -- fake credential for MockTransport only


@pytest.mark.parametrize("value", ["../v1", "/x", "x.y", "x%2Fy", "x\\y", "a" * 65, ""])
def test_invalid_version_cannot_become_a_storage_path(value: str) -> None:
    with pytest.raises(ValidationError):
        ModelKey(model_type="isolation_forest", model_name="network", version=value)


def test_json_is_bounded_finite_and_detached() -> None:
    original = {"nested": [1, 2]}
    copied = checked_json(original)  # type: ignore[arg-type]
    original["nested"].append(3)
    assert copied == {"nested": [1, 2]}
    for invalid in ({"value": float("nan")}, {"value": "x" * (256 * 1024)}):
        with pytest.raises(ValueError, match="registry metadata"):
            checked_json(invalid)  # type: ignore[arg-type]
    with pytest.raises(ValidationError):
        AuditContext(actor="operator", reason="  ")


async def test_private_authenticated_create_only_roundtrip() -> None:
    requests: list[httpx2.Request] = []

    def handler(request: httpx2.Request) -> httpx2.Response:
        requests.append(request)
        assert request.headers["apikey"] == SECRET
        assert request.headers["authorization"] == f"Bearer {SECRET}"
        if "/bucket/" in request.url.path:
            return httpx2.Response(200, json={"id": "adis-models", "public": False})
        if request.method == "POST":
            assert request.headers["x-upsert"] == "false"
            assert request.headers["content-type"] == "application/octet-stream"
            assert request.content == b"artifact"
            return httpx2.Response(200, json={"Key": PATH})
        assert request.url.path == f"/storage/v1/object/authenticated/adis-models/{PATH}"
        return httpx2.Response(200, content=b"artifact")

    async with SupabaseArtifactStorage(
        url="https://test.example",
        bucket="adis-models",
        service_role_key=SecretStr(SECRET),
        transport=httpx2.MockTransport(handler),
    ) as storage:
        await storage.write(PATH, b"artifact")
        assert await storage.read(PATH) == b"artifact"
    assert len(requests) == 4


@pytest.mark.parametrize(
    ("status", "body"),
    [
        (200, {"id": "adis-models", "public": True}),
        (403, {"message": SECRET}),
        (200, []),
        (200, {"public": False}),
    ],
)
async def test_bucket_must_be_known_and_private(status: int, body: object) -> None:
    async with SupabaseArtifactStorage(
        url="https://test.example",
        bucket="adis-models",
        service_role_key=SecretStr(SECRET),
        transport=httpx2.MockTransport(
            lambda request: httpx2.Response(status, content=json.dumps(body).encode())
        ),
    ) as storage:
        with pytest.raises(StorageError) as error:
            await storage.read(PATH)
        assert SECRET not in str(error.value)


@pytest.mark.parametrize(
    ("status", "code", "expected"),
    [
        (404, "NoSuchKey", ArtifactNotFoundError),
        (400, "NoSuchKey", ArtifactNotFoundError),
        (500, "internal", StorageError),
        (302, "redirect", StorageError),
        (401, "invalid_token", StorageError),
    ],
)
async def test_object_read_failures(status: int, code: str, expected: type[Exception]) -> None:
    def handler(request: httpx2.Request) -> httpx2.Response:
        if "/bucket/" in request.url.path:
            return httpx2.Response(200, json={"id": "adis-models", "public": False})
        return httpx2.Response(status, json={"code": code, "message": SECRET})

    async with SupabaseArtifactStorage(
        url="https://test.example",
        bucket="adis-models",
        service_role_key=SecretStr(SECRET),
        transport=httpx2.MockTransport(handler),
    ) as storage:
        with pytest.raises(expected) as error:
            await storage.read(PATH)
        assert SECRET not in str(error.value)


@pytest.mark.parametrize("code", ["Duplicate", "ResourceAlreadyExists", "KeyAlreadyExists"])
async def test_duplicate_upload_is_explicit_and_never_retried_as_upsert(code: str) -> None:
    writes = 0

    def handler(request: httpx2.Request) -> httpx2.Response:
        nonlocal writes
        if "/bucket/" in request.url.path:
            return httpx2.Response(200, json={"id": "adis-models", "public": False})
        writes += 1
        return httpx2.Response(400, json={"code": code})

    async with SupabaseArtifactStorage(
        url="https://test.example",
        bucket="adis-models",
        service_role_key=SecretStr(SECRET),
        transport=httpx2.MockTransport(handler),
    ) as storage:
        with pytest.raises(ArtifactExistsError):
            await storage.write(PATH, b"artifact")
    assert writes == 1


@pytest.mark.parametrize(
    "origin",
    [
        "http://remote.example",
        "https://a:b@test.example",
        "https://test.example/elsewhere",
        "https://test.example?key=secret",
    ],
)
def test_unsafe_origins_are_rejected(origin: str) -> None:
    with pytest.raises(StorageError):
        SupabaseArtifactStorage(
            url=origin, bucket="adis-models", service_role_key=SecretStr(SECRET)
        )


async def test_transport_errors_and_path_injection_do_not_leak_credentials() -> None:
    def handler(request: httpx2.Request) -> httpx2.Response:
        raise httpx2.ConnectError(SECRET, request=request)

    async with SupabaseArtifactStorage(
        url="https://test.example",
        bucket="adis-models",
        service_role_key=SecretStr(SECRET),
        transport=httpx2.MockTransport(handler),
    ) as storage:
        for path in (PATH, "../other", "https://other.example/a"):
            with pytest.raises(StorageError) as error:
                await storage.read(path)
            assert SECRET not in str(error.value)
