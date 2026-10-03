"""Immune engine configuration sections."""

from packages.config import (
    AppSettings,
    ClusteringSettings,
    DatabaseSettings,
    ImmuneMemorySettings,
    ImmuneSettings,
    KafkaSettings,
    ResponseEngineSettings,
    ResponsePolicySettings,
)


class ClusteringServiceSettings(AppSettings, DatabaseSettings, ClusteringSettings):
    """Threat clustering needs the database only: no Kafka, no response settings."""


class ImmuneServiceSettings(
    AppSettings,
    KafkaSettings,
    DatabaseSettings,
    ResponsePolicySettings,
    ImmuneSettings,
    ImmuneMemorySettings,
):
    """The Phase 3 worker: final anomalies in, threats and recommendations persisted.

    Model-registry and Storage settings are loaded separately, and only when
    ``IMMUNE_DQN_ENABLED`` asks for shadow DQN recommendations, so a rule-only
    deployment holds no Storage credential. Redis settings are loaded only when
    ``IMMUNE_MEMORY_CACHE_ENABLED`` puts the Redis cache in front of immune memory.
    """


class MemoryCommandSettings(
    AppSettings, DatabaseSettings, ImmuneMemorySettings, ResponseEngineSettings
):
    """The immune memory commands (learn, rebuild, show): the database, optionally Redis.

    ``RESPONSE_OPERATORS`` names who may correct memory (``rebuild --apply``: admins).
    """
