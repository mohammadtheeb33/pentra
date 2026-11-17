"""Service wiring for the shared registry, without connections or global mutable state."""

from typing import Protocol

from pydantic import HttpUrl, SecretStr

from packages.config import (
    AppSettings,
    DatabaseSettings,
    ModelStorageSettings,
    SupabaseStorageSettings,
)
from packages.database import Database
from packages.model_registry.autoencoder import AutoencoderValidator
from packages.model_registry.detection_artifacts import (
    FusionCalibrationValidator,
    KnownThreatValidator,
    NoveltyBaselineValidator,
)
from packages.model_registry.dqn import DQNValidator
from packages.model_registry.isolation_forest import IsolationForestValidator
from packages.model_registry.service import ModelRegistry
from packages.model_registry.storage import SupabaseArtifactStorage


class RegistrySettings(
    AppSettings, DatabaseSettings, ModelStorageSettings, SupabaseStorageSettings
):
    """Backend credentials required for the authoritative registry and private artifacts."""


class StorageConfiguration(Protocol):
    """Minimal structural configuration shared by CLI and worker compositions."""

    @property
    def supabase_url(self) -> HttpUrl:
        """Supabase project origin."""
        ...

    @property
    def supabase_service_role_key(self) -> SecretStr:
        """Backend credential, never rendered."""
        ...

    @property
    def model_storage_bucket(self) -> str:
        """Private artifact bucket."""
        ...

    @property
    def model_storage_timeout_seconds(self) -> float:
        """Bounded request timeout."""
        ...


def create_storage(settings: StorageConfiguration) -> SupabaseArtifactStorage:
    """Build the owned HTTP adapter from centralized configuration."""
    return SupabaseArtifactStorage(
        url=str(settings.supabase_url),
        service_role_key=settings.supabase_service_role_key,
        bucket=settings.model_storage_bucket,
        timeout_seconds=settings.model_storage_timeout_seconds,
    )


def create_registry(database: Database, storage: SupabaseArtifactStorage) -> ModelRegistry:
    """Install current runtime validators; future families add adapters, never registries."""
    return ModelRegistry(
        database,
        storage,
        validators={
            "isolation_forest": IsolationForestValidator(),
            "autoencoder": AutoencoderValidator(),
            "dqn": DQNValidator(),
            "novelty_baseline": NoveltyBaselineValidator(),
            "fusion_calibration": FusionCalibrationValidator(),
            "known_threat": KnownThreatValidator(),
        },
    )
