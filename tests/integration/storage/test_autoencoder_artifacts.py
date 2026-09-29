"""Actual private Supabase tensor artifacts and the AE CLI lifecycle; no public model URLs."""

import asyncio
import json
import sys
from pathlib import Path
from uuid import uuid4

import pytest

from apps.detector.autoencoder import AutoencoderRuntime
from packages.autoencoder.metadata import AEParameters, NormalDataPolicy
from packages.database import Database
from packages.model_registry.bootstrap import create_registry
from packages.model_registry.domain import ModelKey
from packages.model_registry.storage import SupabaseArtifactStorage
from tests.integration.database.test_feature_training import store_training_history
from tests.services import require_variable
from tests.unit.detection.samples import PLAN

pytestmark = [pytest.mark.integration, pytest.mark.storage]


async def test_ae_cli_candidate_private_artifact_activation_and_runtime(
    migrated_database: Database,
    storage: SupabaseArtifactStorage,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    vectors = await store_training_history(migrated_database)
    monkeypatch.setenv("SUPABASE_URL", require_variable("TEST_SUPABASE_STORAGE_URL"))
    monkeypatch.setenv(
        "SUPABASE_SERVICE_ROLE_KEY", require_variable("TEST_STORAGE_SERVICE_ROLE_KEY")
    )
    monkeypatch.setenv("MODEL_LOCAL_CACHE", str(tmp_path / "models"))
    split, policy, params, report = [
        tmp_path / f"{name}.json" for name in ("split", "policy", "params", "report")
    ]
    split.write_text(PLAN.model_dump_json(), encoding="utf-8")
    policy.write_text(
        NormalDataPolicy(
            mode="reviewed_normal",
            reason="Synthetic extracted fixture only",
            host_ids=("training-host",),
        ).model_dump_json(),
        encoding="utf-8",
    )
    params.write_text(
        AEParameters(hidden_dims=(8, 4), latent_dim=2, epochs=2).model_dump_json(), encoding="utf-8"
    )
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
            await asyncio.wait_for(process.communicate(), timeout=90)
        finally:
            if process.returncode is None:
                process.kill()
                await process.wait()
        assert process.returncode == 0

    await command(
        "ml.training.autoencoder_cli",
        "--split-plan",
        str(split),
        "--normal-policy",
        str(policy),
        "--parameters",
        str(params),
        "--model-version",
        version,
        "--report",
        str(report),
    )
    document = json.loads(report.read_text(encoding="utf-8"))
    assert document["registry"]["status"] == "candidate"
    assert document["registry"]["is_active"] is False
    assert document["registry"]["artifact_bucket"] == "adis-models"
    assert document["metadata"]["preprocessing"]["fitted_count"] == 90
    # ADIS-P2-011: 40 normal validation rows; the later half calibrates the threshold.
    assert document["metadata"]["training"]["normal_validation_count"] == 40
    assert document["metadata"]["training"]["calibration_count"] == 20
    assert document["metadata"]["calibration"]["sample_count"] == 20
    assert document["test"]["labeled"] is None
    assert (tmp_path / "models" / "autoencoder" / "autoencoder" / version / "best.pt").is_file()
    await command(
        "packages.model_registry",
        "activate",
        "--model-type",
        "autoencoder",
        "--model-name",
        "autoencoder",
        "--version",
        version,
        "--actor",
        "ae-cli-test",
        "--reason",
        "Reviewed synthetic AE report",
    )
    registry = create_registry(migrated_database, storage)
    key = ModelKey(model_type="autoencoder", model_name="autoencoder", version=version)
    active = await registry.get_active_version("autoencoder", model_name="autoencoder")
    artifact = await storage.read(key.artifact_path)
    assert len(artifact) > 1000
    runtime = await AutoencoderRuntime.load_active(registry, model_name="autoencoder")
    score = await runtime.detect_async(vectors[-1])
    assert score.registry_version_id == active.id
    assert 0 <= score.autoencoder_anomaly_score <= 1
