"""Real authenticated Storage round trips, restrictive policies and registry inference."""

import asyncio
import json
import sys
from pathlib import Path
from uuid import uuid4

import httpx2
import pytest
from sqlalchemy import text

from apps.detector.runtime import RuntimeDetector
from ml.datasets.features import DatabaseFeatureSource
from ml.training.registered import train_registered
from packages.database import Database
from packages.detection.model import ForestParameters
from packages.model_registry.bootstrap import create_registry
from packages.model_registry.domain import AuditContext, ModelKey
from packages.model_registry.errors import ArtifactExistsError, ArtifactNotFoundError
from packages.model_registry.storage import SupabaseArtifactStorage
from tests.integration.database.test_feature_training import store_training_history
from tests.services import require_variable
from tests.unit.detection.samples import PLAN

pytestmark = [pytest.mark.integration, pytest.mark.storage]


async def test_real_private_object_roundtrip_and_create_only(
    storage: SupabaseArtifactStorage,
) -> None:
    path = f"isolation_forest/storage-test/{uuid4().hex}/artifact.bin"
    await storage.write(path, b"integrity-test-object")
    assert await storage.read(path) == b"integrity-test-object"
    with pytest.raises(ArtifactExistsError):
        await storage.write(path, b"replacement must not overwrite")
    assert await storage.read(path) == b"integrity-test-object"
    with pytest.raises(ArtifactNotFoundError):
        await storage.read(f"isolation_forest/storage-test/{uuid4().hex}/artifact.bin")


@pytest.mark.parametrize("role", ["anon", "authenticated", "anonymous"])
async def test_bucket_and_objects_are_inaccessible_to_clients(
    storage: SupabaseArtifactStorage,
    role: str,
) -> None:
    path = f"isolation_forest/storage-test/{uuid4().hex}/artifact.bin"
    await storage.write(path, b"private-model-bytes")
    headers = {}
    if role != "anonymous":
        variable = "TEST_STORAGE_ANON_KEY" if role == "anon" else "TEST_STORAGE_AUTHENTICATED_KEY"
        token = require_variable(variable)
        headers = {"apikey": token, "Authorization": f"Bearer {token}"}
    async with httpx2.AsyncClient(
        base_url=require_variable("TEST_SUPABASE_STORAGE_URL"), headers=headers
    ) as client:
        for endpoint in (
            f"object/authenticated/adis-models/{path}",
            f"object/public/adis-models/{path}",
            "bucket/adis-models",
        ):
            response = await client.get("/storage/v1/" + endpoint)
            assert response.status_code >= 400
            assert b"private-model-bytes" not in response.content
        response = await client.post(
            f"/storage/v1/object/adis-models/{path}",
            content=b"overwrite",
            headers={"x-upsert": "true"},
        )
        assert response.status_code >= 400
    assert await storage.read(path) == b"private-model-bytes"


async def test_storage_policies_are_restrictive_for_both_client_roles(database: Database) -> None:
    async with database.session() as session:
        rows = (
            await session.execute(
                text(
                    "SELECT tablename, permissive, roles FROM pg_policies "
                    "WHERE schemaname='storage' AND policyname LIKE 'adis_models_backend_%'"
                )
            )
        ).all()
        public = await session.scalar(
            text("SELECT public FROM storage.buckets WHERE id='adis-models'")
        )
    assert public is False
    assert {row.tablename for row in rows} == {"objects", "buckets"}
    assert all(row.permissive == "RESTRICTIVE" for row in rows)
    assert all(set(row.roles) == {"anon", "authenticated"} for row in rows)


async def test_stored_features_to_training_to_private_artifact_to_active_runtime(
    migrated_database: Database,
    storage: SupabaseArtifactStorage,
) -> None:
    vectors = await store_training_history(migrated_database)
    registry = create_registry(migrated_database, storage)
    key = ModelKey(
        model_type="isolation_forest", model_name="storage-roundtrip", version=uuid4().hex
    )
    audit = AuditContext(actor="test-operator", reason="real private Storage verification")
    trained, entry = await train_registered(
        DatabaseFeatureSource(migrated_database),
        registry,
        key=key,
        plan=PLAN,
        parameters=ForestParameters(n_estimators=8),
        audit=audit,
    )
    assert not entry.is_active
    assert entry.artifact_bucket == "adis-models"
    await registry.activate_version(key, audit=audit)
    runtime = await RuntimeDetector.load_active(registry, model_name=key.model_name)
    score = runtime.detect(vectors[-1])
    assert score.registry_version_id == entry.id
    assert score.anomaly_score == trained.model.score(vectors[-1].to_vector()).anomaly_score


async def test_default_training_and_administration_clis_use_registry(
    migrated_database: Database,
    storage: SupabaseArtifactStorage,
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    await store_training_history(migrated_database)
    monkeypatch.setenv("SUPABASE_URL", require_variable("TEST_SUPABASE_STORAGE_URL"))
    monkeypatch.setenv(
        "SUPABASE_SERVICE_ROLE_KEY", require_variable("TEST_STORAGE_SERVICE_ROLE_KEY")
    )
    split = tmp_path / "split.json"
    report = tmp_path / "report.json"
    split.write_text(PLAN.model_dump_json(), encoding="utf-8")
    version = uuid4().hex

    async def command(*arguments: str) -> None:
        process = await asyncio.create_subprocess_exec(
            sys.executable,
            "-m",
            *arguments,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        try:
            await asyncio.wait_for(process.communicate(), timeout=60)
        finally:
            if process.returncode is None:
                process.kill()
                await process.wait()
        assert process.returncode == 0

    await command(
        "ml.training",
        "--split-plan",
        str(split),
        "--model-version",
        version,
        "--report",
        str(report),
    )
    result = json.loads(report.read_text(encoding="utf-8"))
    assert result["registry"]["status"] == "candidate"
    assert result["registry"]["is_active"] is False
    await command(
        "packages.model_registry",
        "activate",
        "--version",
        version,
        "--actor",
        "cli-test",
        "--reason",
        "reviewed CLI training report",
    )
    registry = create_registry(migrated_database, storage)
    assert (await registry.get_active_version("isolation_forest")).version == version
    # Import the same valid Step 2.3 bundle under a different named identity.
    resolved = await registry.resolve_active_artifact("isolation_forest")
    local = tmp_path / "legacy.adis"
    local.write_bytes(resolved.data)
    await command(
        "packages.model_registry",
        "import-local",
        "--artifact",
        str(local),
        "--model-name",
        "imported",
        "--version",
        version,
        "--actor",
        "cli-test",
        "--reason",
        "preserve an existing local artifact",
    )
    imported = await registry.get_version(
        ModelKey(model_type="isolation_forest", model_name="imported", version=version)
    )
    assert imported.status == "candidate"
    assert imported.artifact_checksum == resolved.entry.artifact_checksum
    assert (await registry.get_active_version("isolation_forest")).id == resolved.entry.id
