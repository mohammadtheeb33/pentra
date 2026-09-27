"""Configuration sections; each service composes the sections it needs."""

import base64
import binascii
import math
import re
import socket
from collections.abc import Callable
from enum import StrEnum
from ipaddress import ip_address
from pathlib import Path
from typing import Annotated, Final, Literal
from urllib.parse import urlsplit

from pydantic import (
    AfterValidator,
    ConfigDict,
    Field,
    HttpUrl,
    RedisDsn,
    SecretStr,
    TypeAdapter,
    UrlConstraints,
    ValidationError,
    ValidationInfo,
    field_validator,
)
from pydantic_core import PydanticCustomError, Url

from packages.config.base import DEV_DEFAULT, ADISSettings, Environment

_IDENTIFIER_PATTERN: Final = r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$"
_BUCKET_PATTERN: Final = r"^[a-z0-9][a-z0-9._-]{1,61}[a-z0-9]$"
_BOOTSTRAP_HOST: Final = re.compile(r"^(\[[0-9A-Fa-f:.]+\]|[A-Za-z0-9][A-Za-z0-9._-]*)$")
_MAX_PORT: Final = 65_535

_HIDDEN_INPUT: Final = ConfigDict(hide_input_in_errors=True)

# Single-host only: SQLAlchemy URLs cannot express multi-host DSNs.
_ASYNC_POSTGRES_DSN: Final[TypeAdapter[Url]] = TypeAdapter(
    Annotated[
        Url,
        UrlConstraints(
            host_required=True,
            allowed_schemes=["postgres", "postgresql", "postgresql+asyncpg"],
        ),
    ],
    config=_HIDDEN_INPUT,
)
_REDIS_DSN: Final = TypeAdapter(RedisDsn, config=_HIDDEN_INPUT)
_HTTP_URL: Final = TypeAdapter(HttpUrl, config=_HIDDEN_INPUT)


class LogLevel(StrEnum):
    """Log verbosity, selected by ``LOG_LEVEL``."""

    DEBUG = "DEBUG"
    INFO = "INFO"
    WARNING = "WARNING"
    ERROR = "ERROR"
    CRITICAL = "CRITICAL"


class KafkaSecurityProtocol(StrEnum):
    """Kafka client security protocols supported by aiokafka."""

    PLAINTEXT = "PLAINTEXT"
    SSL = "SSL"
    SASL_PLAINTEXT = "SASL_PLAINTEXT"
    SASL_SSL = "SASL_SSL"


class KafkaSaslMechanism(StrEnum):
    """SASL mechanisms for ``SASL_SSL``/``SASL_PLAINTEXT`` (username and password)."""

    PLAIN = "PLAIN"
    SCRAM_SHA_256 = "SCRAM-SHA-256"
    SCRAM_SHA_512 = "SCRAM-SHA-512"


class RateLimitBackend(StrEnum):
    """Where the ingestion API keeps rate-limit budgets."""

    MEMORY = "memory"
    REDIS = "redis"


class DatabaseSslMode(StrEnum):
    """PostgreSQL SSL modes, with libpq semantics as implemented by asyncpg."""

    DISABLE = "disable"
    PREFER = "prefer"
    REQUIRE = "require"
    VERIFY_CA = "verify-ca"
    VERIFY_FULL = "verify-full"


def _non_blank_secret(value: SecretStr) -> SecretStr:
    if not value.get_secret_value().strip():
        raise PydanticCustomError("blank_secret", "must not be blank")
    return value


def _secret_url(adapter: TypeAdapter[object], expected: str) -> Callable[[SecretStr], SecretStr]:
    """Build a validator that checks a secret URL's format without exposing its value."""

    def validate(value: SecretStr) -> SecretStr:
        try:
            adapter.validate_python(value.get_secret_value())
        except ValidationError:
            raise PydanticCustomError("invalid_secret_url", f"must be {expected}") from None
        return value

    return validate


def _encoded_credentials(value: SecretStr) -> SecretStr:
    """Reject a URL whose user name or password contains a raw ``@``.

    URL parsers disagree on where such an address ends (SQLAlchemy splits at the first
    ``@``), so part of the password would silently become the host name and fail as a
    DNS error. The message names the fix, never the value.
    """
    if urlsplit(value.get_secret_value()).netloc.count("@") > 1:
        raise PydanticCustomError(
            "unencoded_credentials",
            "the user name or password contains '@': percent-encode it as %40",
        )
    return value


def _http_url_string(value: str) -> str:
    """Validate an http(s) URL while keeping the exact string (JWT issuers compare verbatim)."""
    try:
        _HTTP_URL.validate_python(value)
    except ValidationError:
        raise PydanticCustomError("invalid_url", "must be an http(s) URL") from None
    return value


def _upper_if_str(value: object) -> object:
    return value.strip().upper() if isinstance(value, str) else value


def _production(info: ValidationInfo) -> bool:
    return info.data.get("app_env") is Environment.PRODUCTION


_SECURE_DATABASE_SSL_MODES: Final = frozenset({"require", "verify-ca", "verify-full"})
_KEY_PREFIX_PATTERN: Final = r"^[a-z][a-z0-9_-]{0,31}$"
_SPOOL_KEY_BYTES: Final = 32


NonBlankSecret = Annotated[SecretStr, AfterValidator(_non_blank_secret)]
AsyncPostgresDsnSecret = Annotated[
    SecretStr,
    AfterValidator(_non_blank_secret),
    AfterValidator(_encoded_credentials),
    AfterValidator(
        _secret_url(
            _ASYNC_POSTGRES_DSN,
            "a PostgreSQL DSN using postgresql://, postgres:// or postgresql+asyncpg://",
        )
    ),
]
RedisDsnSecret = Annotated[
    SecretStr,
    AfterValidator(_non_blank_secret),
    AfterValidator(_secret_url(_REDIS_DSN, "a Redis DSN using redis:// or rediss://")),
]


class AppSettings(ADISSettings):
    """Settings every service loads: identity, logging, metrics and the safety switch."""

    app_name: Annotated[str, Field(pattern=_IDENTIFIER_PATTERN)] = "adis"
    log_level: LogLevel = LogLevel.INFO
    dry_run: bool = True
    prometheus_enabled: bool = True
    log_event_lifecycle: bool = True

    @field_validator("log_level", mode="before")
    @classmethod
    def _normalize_log_level(cls, value: object) -> object:
        return _upper_if_str(value)


class SupabaseStorageSettings(ADISSettings):
    """Backend Storage access, without loading an unused frontend/anon credential."""

    supabase_url: Annotated[HttpUrl, DEV_DEFAULT] = HttpUrl("http://127.0.0.1:54321")
    supabase_service_role_key: NonBlankSecret
    model_storage_timeout_seconds: Annotated[float, Field(gt=0, le=300)] = 60.0


class SupabaseSettings(SupabaseStorageSettings):
    """Supabase platform API access (Auth and Storage); existing public section."""

    supabase_anon_key: NonBlankSecret


class DatabaseSettings(ADISSettings):
    """Direct Supabase PostgreSQL access through SQLAlchemy async and asyncpg."""

    supabase_db_url: AsyncPostgresDsnSecret
    db_ssl_mode: Annotated[DatabaseSslMode, DEV_DEFAULT] = DatabaseSslMode.PREFER
    db_transaction_pooler: bool = False
    db_pool_size: Annotated[int, Field(ge=1, le=100)] = 5
    db_max_overflow: Annotated[int, Field(ge=0, le=100)] = 10
    db_pool_timeout_seconds: Annotated[float, Field(gt=0, le=300)] = 30.0
    db_pool_recycle_seconds: Annotated[int, Field(ge=60, le=86_400)] = 1_800
    db_connect_timeout_seconds: Annotated[float, Field(gt=0, le=300)] = 10.0
    db_command_timeout_seconds: Annotated[float, Field(gt=0, le=86_400)] = 60.0
    db_health_check_timeout_seconds: Annotated[float, Field(gt=0, le=60)] = 5.0

    @field_validator("db_ssl_mode", mode="before")
    @classmethod
    def _normalize_ssl_mode(cls, value: object) -> object:
        return value.strip().lower() if isinstance(value, str) else value

    @field_validator("db_ssl_mode")
    @classmethod
    def _database_tls_in_production(
        cls, value: DatabaseSslMode, info: ValidationInfo
    ) -> DatabaseSslMode:
        if _production(info) and value.value not in _SECURE_DATABASE_SSL_MODES:
            raise PydanticCustomError(
                "insecure_ssl_mode",
                "must be require, verify-ca or verify-full in production",
            )
        return value


class RedisSettings(ADISSettings):
    """Redis access for caching and transient state (never a source of truth)."""

    redis_url: RedisDsnSecret
    redis_key_prefix: Annotated[str, Field(pattern=_KEY_PREFIX_PATTERN)] = "adis"
    redis_connect_timeout_seconds: Annotated[float, Field(gt=0, le=60)] = 2.0
    redis_socket_timeout_seconds: Annotated[float, Field(gt=0, le=60)] = 2.0
    redis_health_check_timeout_seconds: Annotated[float, Field(gt=0, le=60)] = 2.0


class KafkaSettings(ADISSettings):
    """Kafka client connection settings."""

    kafka_bootstrap_servers: Annotated[str, DEV_DEFAULT] = "localhost:9092"
    kafka_client_id: Annotated[str, Field(pattern=_IDENTIFIER_PATTERN)] = "adis"
    kafka_security_protocol: Annotated[KafkaSecurityProtocol, DEV_DEFAULT] = (
        KafkaSecurityProtocol.PLAINTEXT
    )
    kafka_topic_partitions: Annotated[int, Field(ge=1, le=1_000)] = 3
    kafka_topic_replication_factor: Annotated[int, Field(ge=1, le=10), DEV_DEFAULT] = 1
    kafka_topic_retention_hours: Annotated[int, Field(ge=1, le=87_600)] = 168
    kafka_deadletter_retention_hours: Annotated[int, Field(ge=1, le=87_600)] = 720
    kafka_retry_max_attempts: Annotated[int, Field(ge=1, le=20)] = 5
    kafka_retry_initial_backoff_ms: Annotated[int, Field(ge=1, le=60_000)] = 100
    kafka_retry_max_backoff_ms: Annotated[int, Field(ge=1, le=300_000)] = 10_000
    kafka_sasl_mechanism: KafkaSaslMechanism | None = Field(default=None, validate_default=True)
    kafka_sasl_username: str | None = Field(default=None, validate_default=True)
    kafka_sasl_password: SecretStr | None = Field(default=None, validate_default=True)

    @field_validator("kafka_security_protocol", "kafka_sasl_mechanism", mode="before")
    @classmethod
    def _normalize_security_protocol(cls, value: object) -> object:
        return _upper_if_str(value)

    @field_validator("kafka_security_protocol")
    @classmethod
    def _kafka_encryption_in_production(
        cls, value: KafkaSecurityProtocol, info: ValidationInfo
    ) -> KafkaSecurityProtocol:
        if _production(info) and value not in {
            KafkaSecurityProtocol.SSL,
            KafkaSecurityProtocol.SASL_SSL,
        }:
            raise PydanticCustomError(
                "insecure_security_protocol", "must be SSL or SASL_SSL in production"
            )
        return value

    @field_validator("kafka_sasl_mechanism", "kafka_sasl_username", "kafka_sasl_password")
    @classmethod
    def _sasl_setting_required(cls, value: object, info: ValidationInfo) -> object:
        protocol = info.data.get("kafka_security_protocol")
        uses_sasl = protocol in {
            KafkaSecurityProtocol.SASL_SSL,
            KafkaSecurityProtocol.SASL_PLAINTEXT,
        }
        blank = value is None or (
            isinstance(value, SecretStr | str)
            and not (value.get_secret_value() if isinstance(value, SecretStr) else value).strip()
        )
        if uses_sasl and blank:
            raise PydanticCustomError(
                "sasl_setting_required",
                "is required when KAFKA_SECURITY_PROTOCOL is SASL_SSL or SASL_PLAINTEXT",
            )
        return None if blank else value

    @field_validator("kafka_retry_max_backoff_ms")
    @classmethod
    def _max_backoff_not_below_initial(cls, value: int, info: ValidationInfo) -> int:
        initial = info.data.get("kafka_retry_initial_backoff_ms")
        if isinstance(initial, int) and value < initial:
            raise PydanticCustomError(
                "backoff_below_initial",
                "must be greater than or equal to KAFKA_RETRY_INITIAL_BACKOFF_MS",
            )
        return value

    @field_validator("kafka_bootstrap_servers")
    @classmethod
    def _normalize_bootstrap_servers(cls, value: str) -> str:
        servers = [entry.strip() for entry in value.split(",")]
        if not all(_is_host_port(entry) for entry in servers):
            raise PydanticCustomError(
                "invalid_bootstrap_servers",
                "must be a comma-separated list of host:port entries",
            )
        return ",".join(servers)


def _is_host_port(entry: str) -> bool:
    host, separator, port = entry.rpartition(":")
    if not separator or not port.isdigit():
        return False
    return bool(_BOOTSTRAP_HOST.match(host)) and 0 < int(port) <= _MAX_PORT


class AuthSettings(ADISSettings):
    """Expected claims of Supabase-issued JWTs."""

    jwt_audience: Annotated[str, Field(min_length=1), DEV_DEFAULT] = "authenticated"
    jwt_issuer: Annotated[str, AfterValidator(_http_url_string), DEV_DEFAULT] = (
        "http://127.0.0.1:54321/auth/v1"
    )


class ModelStorageSettings(ADISSettings):
    """Location of trained model artifacts: remote bucket and local cache directory."""

    model_storage_bucket: Annotated[str, Field(pattern=_BUCKET_PATTERN), DEV_DEFAULT] = (
        "adis-models"
    )
    model_local_cache: Annotated[Path, DEV_DEFAULT] = Path("ml/models")


_HOSTNAME: Final = re.compile(
    r"^(?=.{1,253}$)[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
    r"(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$"
)
_INGEST_TOKEN_ENTRY: Final = re.compile(
    r"^(?P<client>[A-Za-z0-9][A-Za-z0-9._-]{0,63}):(?P<token>[A-Za-z0-9._~+/=-]{32,256})$"
)


def _bind_host(value: str) -> str:
    try:
        ip_address(value)
    except ValueError:
        if not _HOSTNAME.match(value):
            raise PydanticCustomError(
                "invalid_host", "must be an IP address or a hostname"
            ) from None
    return value


def parse_ingest_tokens(raw: str) -> dict[str, str]:
    """Parse ``client:token[,client:token...]`` into ``{client: token}``.

    Raises:
        ValueError: If an entry is malformed or a client or token repeats. The message
            never contains token values.
    """
    credentials: dict[str, str] = {}
    for position, entry in enumerate(raw.split(","), start=1):
        match = _INGEST_TOKEN_ENTRY.match(entry.strip())
        if match is None:
            raise ValueError(
                f"entry {position} must be client:token, with a client id of "
                "[A-Za-z0-9._-] and a token of 32-256 [A-Za-z0-9._~+/=-] characters"
            )
        client, token = match["client"], match["token"]
        if client in credentials or token in credentials.values():
            raise ValueError(f"entry {position} repeats a client id or token")
        credentials[client] = token
    return credentials


def _ingest_tokens(value: SecretStr) -> SecretStr:
    try:
        parse_ingest_tokens(value.get_secret_value())
    except ValueError as error:
        raise PydanticCustomError("invalid_ingest_tokens", str(error)) from None
    return value


IngestTokensSecret = Annotated[
    SecretStr, AfterValidator(_non_blank_secret), AfterValidator(_ingest_tokens)
]


class ApiSettings(ADISSettings):
    """Ingestion API: listener, request limits, rate limit and client credentials."""

    api_host: Annotated[str, AfterValidator(_bind_host), DEV_DEFAULT] = "127.0.0.1"
    api_port: Annotated[int, Field(ge=1, le=65_535)] = 8_000
    api_max_request_bytes: Annotated[int, Field(ge=1_024, le=33_554_432)] = 1_048_576
    api_max_batch_size: Annotated[int, Field(ge=1, le=10_000)] = 500
    api_rate_limit_events: Annotated[int, Field(ge=1, le=10_000_000)] = 6_000
    api_rate_limit_window_seconds: Annotated[int, Field(ge=1, le=3_600)] = 60
    api_publish_timeout_seconds: Annotated[float, Field(gt=0, le=60)] = 5.0
    api_max_concurrent_requests: Annotated[int, Field(ge=1, le=100_000)] = 256
    api_rate_limit_backend: RateLimitBackend = RateLimitBackend.MEMORY
    api_ingest_tokens: IngestTokensSecret

    @field_validator("api_rate_limit_backend", mode="before")
    @classmethod
    def _normalize_rate_limit_backend(cls, value: object) -> object:
        return value.strip().lower() if isinstance(value, str) else value

    @field_validator("api_rate_limit_events")
    @classmethod
    def _batches_fit_the_rate_limit(cls, value: int, info: ValidationInfo) -> int:
        batch = info.data.get("api_max_batch_size")
        if isinstance(batch, int) and value < batch:
            raise PydanticCustomError(
                "rate_limit_below_batch",
                "must be at least API_MAX_BATCH_SIZE, or full batches could never be accepted",
            )
        return value

    def ingest_credentials(self) -> dict[str, str]:
        """``{client_id: token}`` from ``API_INGEST_TOKENS``. Never log the result."""
        return parse_ingest_tokens(self.api_ingest_tokens.get_secret_value())


def _default_agent_name() -> str:
    """The host name, made to fit the identifier pattern."""
    name = re.sub(r"[^A-Za-z0-9._-]", "-", socket.gethostname()).strip("-._")[:64]
    return name if name else "adis-agent"


def _strict_environment(info: ValidationInfo) -> bool:
    environment = info.data.get("app_env")
    return isinstance(environment, Environment) and not environment.allows_development_defaults


class AgentSettings(ADISSettings):
    """Endpoint agent: server, identity, local buffering, retries and collectors."""

    agent_server_url: Annotated[HttpUrl, DEV_DEFAULT] = HttpUrl("http://127.0.0.1:8000")
    agent_token: NonBlankSecret
    agent_name: Annotated[str, Field(pattern=_IDENTIFIER_PATTERN)] = Field(
        default_factory=_default_agent_name
    )
    agent_data_dir: Annotated[Path, DEV_DEFAULT] = Path(".adis-agent")
    agent_flush_interval_seconds: Annotated[float, Field(gt=0, le=3_600)] = 5.0
    agent_batch_size: Annotated[int, Field(ge=1, le=10_000)] = 100
    agent_max_queue_events: Annotated[int, Field(ge=1, le=10_000_000)] = 100_000
    agent_retry_initial_backoff_seconds: Annotated[float, Field(gt=0, le=3_600)] = 1.0
    agent_retry_max_backoff_seconds: Annotated[float, Field(gt=0, le=86_400)] = 300.0
    agent_http_timeout_seconds: Annotated[float, Field(gt=0, le=300)] = 10.0
    agent_log_files: str = ""
    agent_log_poll_interval_seconds: Annotated[float, Field(gt=0, le=3_600)] = 1.0
    agent_log_read_from_start: bool = False
    agent_simulate_auth_per_minute: Annotated[int, Field(ge=0, le=60_000)] = 0
    agent_simulate_flows_per_minute: Annotated[int, Field(ge=0, le=60_000)] = 0
    agent_spool_encryption: bool = True
    agent_spool_key: SecretStr | None = Field(default=None, validate_default=True)

    @field_validator("agent_spool_key")
    @classmethod
    def _spool_key_is_32_bytes(cls, value: SecretStr | None) -> SecretStr | None:
        if value is None:
            return None
        text = value.get_secret_value().strip()
        try:
            key = base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))
        except (binascii.Error, ValueError):
            key = b""
        if len(key) != _SPOOL_KEY_BYTES:
            raise PydanticCustomError("invalid_spool_key", "must be 32 bytes encoded as base64url")
        return value

    @field_validator("agent_server_url")
    @classmethod
    def _https_outside_development(cls, value: HttpUrl, info: ValidationInfo) -> HttpUrl:
        if _strict_environment(info) and value.scheme != "https":
            raise PydanticCustomError(
                "insecure_server_url",
                "must use https in staging and production (the agent token is sent with "
                "every request)",
            )
        return value

    @field_validator("agent_retry_max_backoff_seconds")
    @classmethod
    def _agent_backoff_not_below_initial(cls, value: float, info: ValidationInfo) -> float:
        initial = info.data.get("agent_retry_initial_backoff_seconds")
        if isinstance(initial, float | int) and value < initial:
            raise PydanticCustomError(
                "backoff_below_initial",
                "must be greater than or equal to AGENT_RETRY_INITIAL_BACKOFF_SECONDS",
            )
        return value

    @field_validator("agent_simulate_auth_per_minute", "agent_simulate_flows_per_minute")
    @classmethod
    def _simulation_only_in_development(cls, value: int, info: ValidationInfo) -> int:
        if value and _strict_environment(info):
            raise PydanticCustomError(
                "simulation_not_allowed",
                "synthetic telemetry is only allowed when APP_ENV is development or test",
            )
        return value

    def log_file_paths(self) -> tuple[Path, ...]:
        """Paths from ``AGENT_LOG_FILES`` (comma-separated), without empty entries."""
        return tuple(
            Path(entry.strip()) for entry in self.agent_log_files.split(",") if entry.strip()
        )


class NormalizerSettings(ADISSettings):
    """Normalization pipeline: consumer group, batching, publish bound and retries."""

    normalizer_consumer_group: Annotated[str, Field(pattern=_IDENTIFIER_PATTERN)] = (
        "adis-normalizer"
    )
    normalizer_batch_max_records: Annotated[int, Field(ge=1, le=10_000)] = 500
    normalizer_poll_timeout_ms: Annotated[int, Field(ge=10, le=60_000)] = 1_000
    normalizer_publish_timeout_seconds: Annotated[float, Field(gt=0, le=300)] = 30.0
    normalizer_retry_initial_backoff_seconds: Annotated[float, Field(gt=0, le=3_600)] = 0.5
    normalizer_retry_max_backoff_seconds: Annotated[float, Field(gt=0, le=3_600)] = 30.0
    normalizer_max_attempts: Annotated[int, Field(ge=1, le=20)] = 3
    normalizer_health_host: Annotated[str, AfterValidator(_bind_host), DEV_DEFAULT] = "127.0.0.1"
    normalizer_health_port: Annotated[int, Field(ge=0, le=65_535)] = 9_102
    normalizer_max_future_skew_seconds: Annotated[int, Field(ge=0, le=31_536_000)] = 300

    @field_validator("normalizer_retry_max_backoff_seconds")
    @classmethod
    def _normalizer_backoff_not_below_initial(cls, value: float, info: ValidationInfo) -> float:
        initial = info.data.get("normalizer_retry_initial_backoff_seconds")
        if isinstance(initial, float | int) and value < initial:
            raise PydanticCustomError(
                "backoff_below_initial",
                "must be greater than or equal to NORMALIZER_RETRY_INITIAL_BACKOFF_SECONDS",
            )
        return value


class FeatureGeneratorSettings(ADISSettings):
    """Streaming feature generation: consumer group, batching, watermark and state."""

    feature_generator_consumer_group: Annotated[str, Field(pattern=_IDENTIFIER_PATTERN)] = (
        "adis-feature-generator"
    )
    feature_generator_batch_max_records: Annotated[int, Field(ge=1, le=10_000)] = 500
    feature_generator_poll_timeout_ms: Annotated[int, Field(ge=10, le=60_000)] = 1_000
    feature_generator_allowed_lateness_seconds: Annotated[float, Field(ge=0, le=3_600)] = 5.0
    feature_generator_history_slack_seconds: Annotated[int, Field(ge=0, le=86_400)] = 300
    feature_generator_idle_host_seconds: Annotated[int, Field(ge=60, le=86_400)] = 900
    feature_generator_publish_timeout_seconds: Annotated[float, Field(gt=0, le=300)] = 30.0
    feature_generator_retry_initial_backoff_seconds: Annotated[float, Field(gt=0, le=3_600)] = 0.5
    feature_generator_retry_max_backoff_seconds: Annotated[float, Field(gt=0, le=3_600)] = 30.0
    feature_generator_max_attempts: Annotated[int, Field(ge=1, le=20)] = 3
    feature_generator_health_host: Annotated[str, AfterValidator(_bind_host), DEV_DEFAULT] = (
        "127.0.0.1"
    )
    feature_generator_health_port: Annotated[int, Field(ge=0, le=65_535)] = 9_103

    @field_validator("feature_generator_retry_max_backoff_seconds")
    @classmethod
    def _feature_generator_backoff_not_below_initial(
        cls, value: float, info: ValidationInfo
    ) -> float:
        initial = info.data.get("feature_generator_retry_initial_backoff_seconds")
        if isinstance(initial, float | int) and value < initial:
            raise PydanticCustomError(
                "backoff_below_initial",
                "must be greater than or equal to FEATURE_GENERATOR_RETRY_INITIAL_BACKOFF_SECONDS",
            )
        return value


class DetectorSettings(ADISSettings):
    """Isolation Forest worker: exact model version, Kafka batch and health listener."""

    detector_model_version: (
        Annotated[str, Field(pattern=r"^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$")] | None
    ) = None
    detector_model_name: Annotated[str, Field(pattern=r"^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$")] = (
        "isolation_forest"
    )
    detector_consumer_group: Annotated[str, Field(pattern=_IDENTIFIER_PATTERN)] = "adis-detector"
    detector_batch_max_records: Annotated[int, Field(ge=1, le=1000)] = 100
    detector_poll_timeout_ms: Annotated[int, Field(ge=10, le=60_000)] = 1000
    detector_publish_timeout_seconds: Annotated[float, Field(gt=0, le=300)] = 30.0
    detector_health_host: Annotated[str, AfterValidator(_bind_host), DEV_DEFAULT] = "127.0.0.1"
    detector_health_port: Annotated[int, Field(ge=0, le=65_535)] = 9104


class StatisticalGroupSettings(ADISSettings):
    """Statistical group identity shared only to prevent competing detector consumers."""

    statistical_consumer_group: Annotated[str, Field(pattern=_IDENTIFIER_PATTERN)] = (
        "adis-statistical-detector"
    )


class StatisticalSettings(StatisticalGroupSettings):
    """Host baseline policy and the independent statistical worker's identity."""

    statistical_history_seconds: Annotated[int, Field(ge=600, le=604_800)] = 86_400
    statistical_min_history: Annotated[int, Field(ge=2, le=2048)] = 20
    statistical_max_samples: Annotated[int, Field(ge=2, le=2048)] = 288
    statistical_z_threshold: Annotated[float, Field(ge=0, le=100, allow_inf_nan=False)] = 3.0
    statistical_z_saturation: Annotated[float, Field(gt=0, le=1000, allow_inf_nan=False)] = 10.0
    statistical_min_scale: Annotated[float, Field(gt=0, le=1e12, allow_inf_nan=False)] = 1.0
    statistical_min_byte_scale: Annotated[float, Field(gt=0, le=1e12, allow_inf_nan=False)] = 1024.0
    statistical_relative_scale: Annotated[float, Field(ge=0, le=1, allow_inf_nan=False)] = 0.05
    statistical_top_features: Annotated[int, Field(ge=1, le=12)] = 3
    statistical_health_port: Annotated[int, Field(ge=0, le=65_535)] = 9105

    @field_validator("statistical_max_samples")
    @classmethod
    def _enough_samples(cls, value: int, info: ValidationInfo) -> int:
        minimum = info.data.get("statistical_min_history")
        if isinstance(minimum, int) and value < minimum:
            raise ValueError("must be at least STATISTICAL_MIN_HISTORY")
        return value

    @field_validator("statistical_z_saturation")
    @classmethod
    def _saturation_above_threshold(cls, value: float, info: ValidationInfo) -> float:
        threshold = info.data.get("statistical_z_threshold")
        if isinstance(threshold, float | int) and value <= threshold:
            raise ValueError("must exceed STATISTICAL_Z_THRESHOLD")
        return value


class AutoencoderSettings(ADISSettings):
    """Independent AE runtime identity, explicit device and inference batching."""

    autoencoder_model_name: Annotated[str, Field(pattern=r"^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$")] = (
        "autoencoder"
    )
    autoencoder_model_version: (
        Annotated[str, Field(pattern=r"^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$")] | None
    ) = None
    autoencoder_consumer_group: Annotated[str, Field(pattern=_IDENTIFIER_PATTERN)] = (
        "adis-autoencoder-detector"
    )
    autoencoder_health_port: Annotated[int, Field(ge=0, le=65_535)] = 9106
    autoencoder_device: Annotated[str, Field(pattern=r"^(cpu|cuda(?::[0-9]+)?)$")] = "cpu"
    autoencoder_inference_batch_size: Annotated[int, Field(ge=1, le=4096)] = 256


class FusionSettings(ADISSettings):
    """Versioned fusion policy; strict availability is the safe default."""

    fusion_if_weight: Annotated[float, Field(ge=0, le=1, allow_inf_nan=False)] = 0.4
    fusion_ae_weight: Annotated[float, Field(ge=0, le=1, allow_inf_nan=False)] = 0.4
    fusion_stat_weight: Annotated[float, Field(ge=0, le=1, allow_inf_nan=False)] = 0.2
    fusion_mode: Literal["strict", "degraded"] = "strict"
    fusion_policy_revision: Annotated[str, Field(pattern=_IDENTIFIER_PATTERN)] = "v1"
    fusion_high_score: Annotated[float, Field(gt=0, le=1, allow_inf_nan=False)] = 0.7
    fusion_consumer_group: Annotated[str, Field(pattern=_IDENTIFIER_PATTERN)] = "adis-fusion"
    fusion_health_port: Annotated[int, Field(ge=0, le=65_535)] = 9107

    @field_validator("fusion_if_weight", "fusion_ae_weight", "fusion_stat_weight", mode="before")
    @classmethod
    def _fusion_weights_not_boolean(cls, value: object) -> object:
        if isinstance(value, bool):
            raise ValueError("fusion weights must be numeric, not boolean")
        return value

    @field_validator("fusion_stat_weight")
    @classmethod
    def _fusion_weights_sum_to_one(cls, value: float, info: ValidationInfo) -> float:
        forest, ae = info.data.get("fusion_if_weight"), info.data.get("fusion_ae_weight")
        if (
            isinstance(forest, float)
            and isinstance(ae, float)
            and not math.isclose(math.fsum((forest, ae, value)), 1.0, rel_tol=0, abs_tol=1e-9)
        ):
            raise ValueError("fusion weights must sum to 1.0 (absolute tolerance 1e-9)")
        return value


SETTINGS_SECTIONS: Final[tuple[type[ADISSettings], ...]] = (
    AppSettings,
    SupabaseSettings,
    SupabaseStorageSettings,
    DatabaseSettings,
    RedisSettings,
    KafkaSettings,
    AuthSettings,
    ModelStorageSettings,
    ApiSettings,
    AgentSettings,
    NormalizerSettings,
    FeatureGeneratorSettings,
    DetectorSettings,
    StatisticalSettings,
    AutoencoderSettings,
    FusionSettings,
)
"""Every configuration section, in documentation order."""
