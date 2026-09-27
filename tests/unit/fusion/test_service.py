"""Real composition factory with mocked model boundaries: availability versus corruption."""

from unittest.mock import Mock, patch

import pytest

from apps.detector.fusion import FusionRuntime
from apps.detector.fusion_service import fusion_service
from apps.detector.settings import FusionServiceSettings
from packages.config import Environment
from packages.database import Database
from packages.model_registry.errors import (
    ArtifactNotFoundError,
    CompatibilityError,
    IntegrityError,
    NoActiveModelError,
)
from packages.model_registry.service import ModelRegistry
from tests.unit.fusion.helpers import StubDetector, results


def settings(**values: object) -> FusionServiceSettings:
    """Explicit test settings without a developer file or live Storage dependency."""
    return FusionServiceSettings.model_validate(
        {
            "app_env": Environment.TEST,
            "supabase_db_url": "postgresql://user:test-only@127.0.0.1:55432/test",
            "supabase_service_role_key": "test-only",
            "fusion_health_port": 0,
            **values,
        }
    )


@pytest.mark.parametrize("degraded", [False, True])
async def test_missing_ae_artifact_obeys_explicit_startup_policy(degraded: bool) -> None:
    configuration = settings(fusion_mode="degraded" if degraded else "strict")
    service = fusion_service(configuration, Mock(spec=ModelRegistry), Mock(spec=Database))
    with (
        patch(
            "apps.detector.fusion_service.RuntimeDetector.load_active",
            return_value=StubDetector(results()["isolation_forest"]),
        ),
        patch(
            "apps.detector.fusion_service.AutoencoderRuntime.load_active",
            side_effect=ArtifactNotFoundError("missing"),
        ),
    ):
        assert service._loader is not None
        if degraded:
            assert isinstance(await service._loader(), FusionRuntime)
        else:
            with pytest.raises(ArtifactNotFoundError):
                await service._loader()


@pytest.mark.parametrize(
    "error",
    [IntegrityError("corrupt"), CompatibilityError("schema"), NoActiveModelError("pin mismatch")],
)
async def test_corruption_schema_and_version_pin_cannot_be_degraded(error: Exception) -> None:
    service = fusion_service(
        settings(fusion_mode="degraded", detector_model_version="pinned-v1"),
        Mock(spec=ModelRegistry),
        Mock(spec=Database),
    )
    assert service._loader is not None
    with (
        patch("apps.detector.fusion_service.RuntimeDetector.load_active", side_effect=error),
        pytest.raises(type(error)),
    ):
        await service._loader()


@pytest.mark.parametrize(
    "group", ["adis-detector", "adis-autoencoder-detector", "adis-statistical-detector"]
)
def test_fusion_group_cannot_compete_with_independent_components(group: str) -> None:
    with pytest.raises(ValueError, match="FUSION_CONSUMER_GROUP"):
        settings(fusion_consumer_group=group)
