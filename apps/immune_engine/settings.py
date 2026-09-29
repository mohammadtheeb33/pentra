"""Immune engine configuration sections."""

from packages.config import (
    AppSettings,
    ClusteringSettings,
    DatabaseSettings,
    ImmuneSettings,
    KafkaSettings,
    ResponsePolicySettings,
)


class ClusteringServiceSettings(AppSettings, DatabaseSettings, ClusteringSettings):
    """Threat clustering needs the database only: no Kafka, no response settings."""


class ImmuneServiceSettings(
    AppSettings, KafkaSettings, DatabaseSettings, ResponsePolicySettings, ImmuneSettings
):
    """The Phase 3 worker: final anomalies in, threats and recommendations persisted.

    Model-registry and Storage settings are loaded separately, and only when
    ``IMMUNE_DQN_ENABLED`` asks for shadow DQN recommendations, so a rule-only
    deployment holds no Storage credential.
    """
