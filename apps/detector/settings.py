"""Compose only the configuration sections required by each independent detector mode."""

from typing import Self

from pydantic import model_validator

from packages.config import (
    AppSettings,
    AutoencoderSettings,
    DatabaseSettings,
    DetectorSettings,
    FusionSettings,
    KafkaSettings,
    ModelStorageSettings,
    StatisticalGroupSettings,
    StatisticalSettings,
    SupabaseStorageSettings,
)


class DetectorWorkerSettings(AppSettings, KafkaSettings, DetectorSettings):
    """Shared Kafka, publication and health settings, independent of model artifacts."""


class DetectorServiceSettings(DetectorWorkerSettings, ModelStorageSettings):
    """Settings loaded once at startup and injected into the worker."""


class StatisticalServiceSettings(DetectorWorkerSettings, DatabaseSettings, StatisticalSettings):
    """Statistical worker: PostgreSQL history, no model artifact, Redis or Storage key."""

    @model_validator(mode="after")
    def _independent_group(self) -> Self:
        if self.statistical_consumer_group == self.detector_consumer_group:
            raise ValueError("STATISTICAL_CONSUMER_GROUP must differ from DETECTOR_CONSUMER_GROUP")
        return self


class AutoencoderServiceSettings(
    DetectorServiceSettings,
    DatabaseSettings,
    SupabaseStorageSettings,
    AutoencoderSettings,
    StatisticalGroupSettings,
):
    """Registry-backed AE worker with a distinct group from both existing detectors."""

    @model_validator(mode="after")
    def _independent_group(self) -> Self:
        if self.autoencoder_consumer_group in (
            self.detector_consumer_group,
            self.statistical_consumer_group,
        ):
            raise ValueError("AUTOENCODER_CONSUMER_GROUP must differ from both existing detectors")
        return self


class FusionServiceSettings(
    DetectorServiceSettings,
    DatabaseSettings,
    SupabaseStorageSettings,
    AutoencoderSettings,
    StatisticalSettings,
    FusionSettings,
):
    """Authoritative fusion worker; standalone component groups remain independent."""

    @model_validator(mode="after")
    def _fusion_independent_group(self) -> Self:
        if self.fusion_consumer_group in (
            self.detector_consumer_group,
            self.autoencoder_consumer_group,
            self.statistical_consumer_group,
        ):
            raise ValueError(
                "FUSION_CONSUMER_GROUP must differ from each independent detector group"
            )
        return self
