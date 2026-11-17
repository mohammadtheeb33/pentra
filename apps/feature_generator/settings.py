"""Configuration of the feature generator service."""

from packages.config import (
    AppSettings,
    DatabaseSettings,
    DetectionScopeSettings,
    FeatureGeneratorSettings,
    KafkaSettings,
)


class FeatureGeneratorServiceSettings(
    AppSettings, KafkaSettings, DatabaseSettings, FeatureGeneratorSettings, DetectionScopeSettings
):
    """Settings the feature generator loads: application, Kafka, database and its own.

    It needs no Supabase API keys or Redis: it reads history and writes vectors through
    the database connection, and keeps its rolling state in process.
    """
