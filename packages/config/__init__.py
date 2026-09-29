"""Centralized, validated environment configuration for every ADIS service.

Each service composes the sections it needs and loads them once at start-up::

    from packages.config import AppSettings, KafkaSettings, load_settings


    class DetectorSettings(AppSettings, KafkaSettings):
        \"\"\"Configuration for the detector service.\"\"\"


    settings = load_settings(DetectorSettings)
"""

from packages.config.base import DEV_DEFAULT, ADISSettings, DevelopmentDefault, Environment
from packages.config.loader import ConfigurationError, ConfigurationIssue, load_settings
from packages.config.sections import (
    SETTINGS_SECTIONS,
    AgentSettings,
    ApiSettings,
    AppSettings,
    AssetCriticalityLevel,
    AuthSettings,
    AutoencoderSettings,
    ClusteringSettings,
    DatabaseSettings,
    DatabaseSslMode,
    DetectorSettings,
    FeatureGeneratorSettings,
    FusionSettings,
    ImmuneSettings,
    KafkaSaslMechanism,
    KafkaSecurityProtocol,
    KafkaSettings,
    LogLevel,
    ModelStorageSettings,
    NormalizerSettings,
    RateLimitBackend,
    RedisSettings,
    ResponsePolicySettings,
    StatisticalGroupSettings,
    StatisticalSettings,
    SupabaseSettings,
    SupabaseStorageSettings,
    parse_ingest_tokens,
)

__all__ = [
    "DEV_DEFAULT",
    "SETTINGS_SECTIONS",
    "ADISSettings",
    "AgentSettings",
    "ApiSettings",
    "AppSettings",
    "AssetCriticalityLevel",
    "AuthSettings",
    "AutoencoderSettings",
    "ClusteringSettings",
    "ConfigurationError",
    "ConfigurationIssue",
    "DatabaseSettings",
    "DatabaseSslMode",
    "DetectorSettings",
    "DevelopmentDefault",
    "Environment",
    "FeatureGeneratorSettings",
    "FusionSettings",
    "ImmuneSettings",
    "KafkaSaslMechanism",
    "KafkaSecurityProtocol",
    "KafkaSettings",
    "LogLevel",
    "ModelStorageSettings",
    "NormalizerSettings",
    "RateLimitBackend",
    "RedisSettings",
    "ResponsePolicySettings",
    "StatisticalGroupSettings",
    "StatisticalSettings",
    "SupabaseSettings",
    "SupabaseStorageSettings",
    "load_settings",
    "parse_ingest_tokens",
]
