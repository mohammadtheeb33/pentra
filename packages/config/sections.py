"""Configuration sections; each service composes the sections it needs."""

import base64
import binascii
import math
import re
import socket
from collections.abc import Callable
from enum import StrEnum
from ipaddress import IPv4Network, IPv6Network, ip_address, ip_network
from itertools import pairwise
from pathlib import Path
from typing import Annotated, Final, Literal, Self
from urllib.parse import urlsplit
from uuid import UUID

from pydantic import (
    AfterValidator,
    BaseModel,
    BeforeValidator,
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
    model_validator,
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


def _blank_to_none(value: object) -> object:
    """Treat an unset (blank) environment value as ``None`` for an optional field."""
    if isinstance(value, str) and not value.strip():
        return None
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
_CLIENT_ID: Final = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
_HOST_PATTERN: Final = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:@/+=-]{0,254}$")
CalibrationEnvironmentLevel = Literal["lab", "staging", "production"]
"""Where labelled traffic was observed; the immune engine honors one environment's calibrations."""
"""A canonical ``host_id`` (the same pattern as ``packages.events.canonical``)."""
_MAX_HOSTS_PER_CLIENT: Final = 1_000
AGENT_CLIENT_PREFIX: Final = "agent-"
"""Client ids of this form (``agent-<uuid>``) are bound to that agent's events."""


def bound_agent_id(client_id: str) -> UUID | None:
    """The agent a client id is bound to (``agent-<uuid>``), or ``None`` for other clients."""
    if not client_id.startswith(AGENT_CLIENT_PREFIX):
        return None
    try:
        return UUID(client_id.removeprefix(AGENT_CLIENT_PREFIX))
    except ValueError:
        return None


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


def parse_ingest_client_hosts(raw: str) -> dict[str, frozenset[str]]:
    """Parse ``client=host[|host...][,client=host[|host...]...]`` into ``{client: hosts}``.

    A blank value means no client is restricted to hosts.

    Raises:
        ValueError: If an entry is malformed, a client repeats, or a host is not a valid
            ``host_id`` or repeats within its client. The message never contains more than
            the position of the entry.
    """
    if not raw.strip():
        return {}
    hosts_by_client: dict[str, frozenset[str]] = {}
    for position, entry in enumerate(raw.split(","), start=1):
        client, separator, listed = entry.strip().partition("=")
        names = [name.strip() for name in listed.split("|")]
        if (
            not separator
            or _CLIENT_ID.fullmatch(client) is None
            or any(_HOST_PATTERN.fullmatch(name) is None for name in names)
        ):
            raise ValueError(
                f"entry {position} must be client=host[|host...], with a client id of "
                "[A-Za-z0-9._-] and hosts of 1-255 [A-Za-z0-9._:@/+=-] characters"
            )
        if client in hosts_by_client or len(set(names)) != len(names):
            raise ValueError(f"entry {position} repeats a client id or a host")
        if len(names) > _MAX_HOSTS_PER_CLIENT:
            raise ValueError(f"entry {position} lists more than {_MAX_HOSTS_PER_CLIENT} hosts")
        hosts_by_client[client] = frozenset(names)
    return hosts_by_client


def _ingest_client_hosts(value: str) -> str:
    try:
        parse_ingest_client_hosts(value)
    except ValueError as error:
        raise PydanticCustomError("invalid_ingest_client_hosts", str(error)) from None
    return value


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
    api_ingest_client_hosts: Annotated[str, AfterValidator(_ingest_client_hosts)] = ""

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

    def ingest_client_hosts(self) -> dict[str, frozenset[str]]:
        """``{client_id: hosts}`` from ``API_INGEST_CLIENT_HOSTS``; unlisted clients are free."""
        return parse_ingest_client_hosts(self.api_ingest_client_hosts)

    @model_validator(mode="after")
    def _client_hosts_match_the_clients(self) -> Self:
        hosts = self.ingest_client_hosts()
        clients = set(self.ingest_credentials())
        unknown = sorted(set(hosts) - clients)
        if unknown:
            raise ValueError(
                "API_INGEST_CLIENT_HOSTS names clients that are not in API_INGEST_TOKENS: "
                + ", ".join(unknown)
            )
        if not self.app_env.allows_development_defaults:
            unrestricted = sorted(
                client
                for client in clients
                if bound_agent_id(client) is not None and client not in hosts
            )
            if unrestricted:
                raise ValueError(
                    "API_INGEST_CLIENT_HOSTS must list the hosts of every agent-bound client "
                    "in staging and production, or its token could write any host's "
                    "telemetry: " + ", ".join(unrestricted)
                )
        return self


def _default_agent_name() -> str:
    """The host name, made to fit the identifier pattern."""
    name = re.sub(r"[^A-Za-z0-9._-]", "-", socket.gethostname()).strip("-._")[:64]
    return name if name else "adis-agent"


def _strict_environment(info: ValidationInfo) -> bool:
    environment = info.data.get("app_env")
    return isinstance(environment, Environment) and not environment.allows_development_defaults


_WINDOWS_LEVELS: Final = frozenset({"critical", "error", "warning", "information", "verbose"})
_EXPORTER_ID: Final = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9-]{1,63})*$")


def comma_list(raw: str) -> tuple[str, ...]:
    """Non-empty, stripped entries of a comma-separated value."""
    return tuple(entry.strip() for entry in raw.split(",") if entry.strip())


def _int_list(value: str, *, low: int, high: int) -> str:
    for entry in comma_list(value):
        if not entry.isdigit() or not low <= int(entry) <= high:
            raise PydanticCustomError(
                "invalid_number_list",
                "must be comma-separated integers from {low} to {high}",
                {"low": low, "high": high},
            )
    return value


def parse_listen_address(raw: str) -> tuple[str, int]:
    """``host:port`` (``[v6]:port`` for IPv6) into ``(host, port)``."""
    host, separator, port = raw.strip().rpartition(":")
    host = host.strip().removeprefix("[").removesuffix("]")
    if not separator or not port.isdigit() or not 1 <= int(port) <= _MAX_PORT:
        raise ValueError("must be HOST:PORT, e.g. 127.0.0.1:5514")
    address = ip_address(host)
    if address.is_unspecified:
        raise ValueError("must name one interface address, never 0.0.0.0 or ::")
    return str(address), int(port)


def _listen_address(value: str) -> str:
    if value.strip():
        try:
            parse_listen_address(value)
        except ValueError as error:
            raise PydanticCustomError(
                "invalid_listen_address", "{reason}", {"reason": str(error)}
            ) from None
    return value


def parse_networks(raw: str) -> tuple[IPv4Network | IPv6Network, ...]:
    """CIDR networks of a comma-separated value."""
    return tuple(ip_network(entry, strict=False) for entry in comma_list(raw))


def _networks(value: str) -> str:
    try:
        parse_networks(value)
    except ValueError:
        raise PydanticCustomError(
            "invalid_networks", "must be comma-separated CIDR networks, e.g. 192.0.2.0/24"
        ) from None
    return value


def parse_exporters(raw: str) -> dict[str, str]:
    """``id=address[,id=address...]`` into ``{address: id}`` (authorized flow exporters)."""
    exporters: dict[str, str] = {}
    for entry in comma_list(raw):
        exporter_id, separator, address = entry.partition("=")
        exporter_id = exporter_id.strip().lower()
        if not separator or not _EXPORTER_ID.match(exporter_id):
            raise ValueError(f"exporter entry {entry!r} must be NAME=ADDRESS")
        normalized = str(ip_address(address.strip()))
        if normalized in exporters or exporter_id in exporters.values():
            raise ValueError("each exporter name and address may be listed only once")
        exporters[normalized] = exporter_id
    return exporters


def _exporters(value: str) -> str:
    try:
        parse_exporters(value)
    except ValueError as error:
        raise PydanticCustomError("invalid_exporters", "{reason}", {"reason": str(error)}) from None
    return value


def _windows_levels(value: str) -> str:
    unknown = sorted({entry.lower() for entry in comma_list(value)} - _WINDOWS_LEVELS)
    if unknown:
        raise PydanticCustomError(
            "invalid_windows_levels",
            "must be comma-separated levels among critical, error, warning, information, verbose",
        )
    return value


EventIdList = Annotated[str, AfterValidator(lambda v: _int_list(v, low=0, high=65_535))]
LogonTypeList = Annotated[str, AfterValidator(lambda v: _int_list(v, low=0, high=15))]
ListenAddress = Annotated[str, AfterValidator(_listen_address)]
NetworkList = Annotated[str, AfterValidator(_networks)]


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

    # Windows Event Log: System/Application channels (system logs).
    agent_windows_eventlog_channels: str = ""
    agent_windows_eventlog_levels: Annotated[str, AfterValidator(_windows_levels)] = (
        "critical,error,warning"
    )
    agent_windows_eventlog_extra_event_ids: EventIdList = (
        "1,12,13,19,104,1033,1034,1074,6005,6006,7040,7045,11707,11724"
    )
    agent_windows_eventlog_exclude_event_ids: EventIdList = "10016"
    agent_windows_eventlog_backfill_minutes: Annotated[int, Field(ge=0, le=10_080)] = 0
    agent_windows_eventlog_poll_interval_seconds: Annotated[float, Field(gt=0, le=3_600)] = 5.0
    agent_windows_eventlog_include_message: bool = False
    # Windows Security log: logons, logoffs and session vectors (user behavior).
    agent_windows_security_enabled: bool = False
    agent_windows_security_exclude_logon_types: LogonTypeList = "5"
    agent_session_logon_types: LogonTypeList = "2,7,10,11"
    agent_session_failure_window_seconds: Annotated[int, Field(ge=60, le=86_400)] = 3_600
    agent_session_max_open: Annotated[int, Field(ge=10, le=100_000)] = 1_000
    # Network flows built from packets: offline PCAP files and live capture.
    agent_pcap_files: str = ""
    agent_flow_idle_timeout_seconds: Annotated[float, Field(gt=0, le=3_600)] = 30.0
    agent_flow_active_timeout_seconds: Annotated[float, Field(gt=0, le=86_400)] = 120.0
    agent_flow_max_active: Annotated[int, Field(ge=100, le=5_000_000)] = 100_000
    agent_flow_allowed_networks: NetworkList = ""
    agent_live_capture_interface: str = ""
    agent_live_capture_authorized: bool = False
    agent_live_capture_promiscuous: bool = False
    agent_live_capture_snaplen: Annotated[int, Field(ge=96, le=65_535)] = 160
    agent_live_capture_filter: str = ""
    # NetFlow v5/v9 and IPFIX from authorized exporters, decoded by GoFlow2.
    agent_netflow_exporters: Annotated[str, AfterValidator(_exporters)] = ""
    agent_netflow_goflow2_path: str = ""
    agent_netflow_mapping_file: str = "infrastructure/goflow2/adis-mapping.yaml"
    agent_netflow_listen: ListenAddress = "127.0.0.1:2055"
    agent_netflow_allow_non_loopback: bool = False
    agent_netflow_records_file: str = ""
    # Syslog receiver (RFC 3164 and RFC 5424 over UDP and TCP).
    agent_syslog_udp_listen: ListenAddress = ""
    agent_syslog_tcp_listen: ListenAddress = ""
    agent_syslog_allowed_senders: NetworkList = "127.0.0.0/8,::1/128"
    agent_syslog_allow_non_loopback: bool = False
    agent_syslog_max_message_bytes: Annotated[int, Field(ge=480, le=65_536)] = 8_192
    agent_syslog_max_pending_events: Annotated[int, Field(ge=100, le=1_000_000)] = 10_000
    # System calls: auditd log and eBPF tracer output, aggregated into call sequences.
    agent_audit_log_file: str = ""
    agent_ebpf_events_file: str = ""
    agent_syscall_window_seconds: Annotated[float, Field(gt=0, le=3_600)] = 10.0
    agent_syscall_max_sequence: Annotated[int, Field(ge=8, le=4_096)] = 256
    agent_syscall_read_from_start: bool = False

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

    @model_validator(mode="after")
    def _collector_safeguards(self) -> Self:
        if self.agent_live_capture_interface.strip():
            if not self.agent_live_capture_authorized:
                raise ValueError(
                    "AGENT_LIVE_CAPTURE_AUTHORIZED must be true to capture on "
                    "AGENT_LIVE_CAPTURE_INTERFACE: confirm the network is yours or that you "
                    "are authorized to monitor it"
                )
            if self.agent_live_capture_promiscuous and not self.agent_flow_allowed_networks:
                raise ValueError(
                    "AGENT_LIVE_CAPTURE_PROMISCUOUS needs AGENT_FLOW_ALLOWED_NETWORKS, the lab "
                    "networks you are authorized to monitor"
                )
        flows_enabled = self.agent_netflow_goflow2_path or self.agent_netflow_records_file
        if flows_enabled and not self.agent_netflow_exporters:
            raise ValueError("NetFlow/IPFIX collection needs AGENT_NETFLOW_EXPORTERS")
        netflow_allowed = self.agent_netflow_allow_non_loopback
        syslog_allowed = self.agent_syslog_allow_non_loopback
        for name, raw, allowed in (
            ("AGENT_NETFLOW_LISTEN", self.agent_netflow_listen, netflow_allowed),
            ("AGENT_SYSLOG_UDP_LISTEN", self.agent_syslog_udp_listen, syslog_allowed),
            ("AGENT_SYSLOG_TCP_LISTEN", self.agent_syslog_tcp_listen, syslog_allowed),
        ):
            if not raw.strip() or allowed:
                continue
            if not ip_address(parse_listen_address(raw)[0]).is_loopback:
                raise ValueError(
                    f"{name} is not a loopback address; allow it explicitly only for an "
                    "approved collection interface"
                )
        if self.agent_flow_active_timeout_seconds < self.agent_flow_idle_timeout_seconds:
            raise ValueError(
                "AGENT_FLOW_ACTIVE_TIMEOUT_SECONDS must not be shorter than "
                "AGENT_FLOW_IDLE_TIMEOUT_SECONDS"
            )
        return self

    def log_file_paths(self) -> tuple[Path, ...]:
        """Paths from ``AGENT_LOG_FILES`` (comma-separated), without empty entries."""
        return tuple(
            Path(entry.strip()) for entry in self.agent_log_files.split(",") if entry.strip()
        )

    def windows_eventlog_channels(self) -> tuple[str, ...]:
        """Channels from ``AGENT_WINDOWS_EVENTLOG_CHANNELS``."""
        return comma_list(self.agent_windows_eventlog_channels)

    def pcap_file_paths(self) -> tuple[Path, ...]:
        """Capture files from ``AGENT_PCAP_FILES``."""
        return tuple(Path(entry) for entry in comma_list(self.agent_pcap_files))

    @staticmethod
    def int_set(raw: str) -> frozenset[int]:
        """The integers of a validated comma-separated setting."""
        return frozenset(int(entry) for entry in comma_list(raw))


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
    feature_generator_feature_set: Literal["1.0", "2.0", "3.0"] = "1.0"
    """Feature set of the vectors produced; the active models must be trained on it."""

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
    # How long a standalone worker waits for a published vector to become visible in the
    # database before quarantining it (statistical history needs the stored vector).
    detector_source_commit_timeout_seconds: Annotated[
        float, Field(gt=0, le=86_400, allow_inf_nan=False)
    ] = 300.0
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


DetectionLevelName = Literal["low", "medium", "high", "critical"]
"""A detection level at or above which something happens (``none`` is never a minimum)."""

LevelStart = Annotated[float, Field(gt=0, lt=1, allow_inf_nan=False)]
LevelFraction = Annotated[float, Field(ge=0, le=0.5, allow_inf_nan=False)]


class DetectionLevelSettings(ADISSettings):
    """Dynamic detection levels (pentra.pdf §3 step 4), shared by fusion and the immune engine.

    The base starts are the specification's bands; adaptation shifts them per host by a
    bounded offset learned from the host's own earlier final scores (docs/FUSION.md).
    """

    detection_level_low: LevelStart = 0.3
    detection_level_medium: LevelStart = 0.5
    detection_level_high: LevelStart = 0.7
    detection_level_critical: LevelStart = 0.9
    detection_level_adaptive: bool = True
    detection_level_host_hour_days: Annotated[int, Field(ge=1, le=90)] = 7
    detection_level_host_hours: Annotated[int, Field(ge=1, le=720)] = 24
    detection_level_min_host_hour_samples: Annotated[int, Field(ge=1, le=100_000)] = 30
    detection_level_min_host_samples: Annotated[int, Field(ge=1, le=100_000)] = 50
    detection_level_quantile: Annotated[float, Field(ge=0.5, lt=1, allow_inf_nan=False)] = 0.95
    detection_level_margin: LevelFraction = 0.05
    detection_level_max_raise: LevelFraction = 0.15
    detection_level_max_lower: LevelFraction = 0.05
    detection_level_max_samples: Annotated[int, Field(ge=10, le=10_000)] = 2_000

    @field_validator(
        "detection_level_low",
        "detection_level_medium",
        "detection_level_high",
        "detection_level_critical",
        "detection_level_quantile",
        "detection_level_margin",
        "detection_level_max_raise",
        "detection_level_max_lower",
        mode="before",
    )
    @classmethod
    def _levels_not_boolean(cls, value: object) -> object:
        if isinstance(value, bool):
            raise ValueError("detection level values must be numeric, not boolean")
        return value

    @model_validator(mode="after")
    def _levels_ordered(self) -> Self:
        starts = (
            self.detection_level_low,
            self.detection_level_medium,
            self.detection_level_high,
            self.detection_level_critical,
        )
        if any(lower >= upper for lower, upper in pairwise(starts)):
            raise ValueError(
                "DETECTION_LEVEL_* starts must strictly increase: low < medium < high < critical"
            )
        if self.detection_level_max_lower >= self.detection_level_low:
            raise ValueError("DETECTION_LEVEL_MAX_LOWER must be below DETECTION_LEVEL_LOW")
        if self.detection_level_max_raise >= 1 - self.detection_level_low:
            raise ValueError("DETECTION_LEVEL_MAX_RAISE must be below 1 - DETECTION_LEVEL_LOW")
        if self.detection_level_max_samples < 2 * (self.detection_level_host_hour_days + 1):
            raise ValueError(
                "DETECTION_LEVEL_MAX_SAMPLES must be at least "
                "2 * (DETECTION_LEVEL_HOST_HOUR_DAYS + 1)"
            )
        return self


DangerSignal = Literal[
    "PORT_SCAN",
    "HOST_SWEEP",
    "INBOUND_SCAN",
    "BRUTE_FORCE",
    "PASSWORD_SPRAY",
    "EXFILTRATION",
    "CONNECTION_FLOOD",
]


class DangerRuleSettings(BaseModel):
    """One explicit attack pattern over a host feature (pentra.pdf "Danger Theory").

    A value at ``medium``/``high``/``critical`` gives that level's base start as the
    danger score (linear in between, approaching 1 above ``critical``; 0 below
    ``medium``). ``max_mean_connection_bytes`` additionally requires the host's average
    bytes per connection (sent + received, 5 minutes) to be at most that value: scans
    and sweeps open many nearly empty connections, ordinary browsing does not.
    """

    model_config = ConfigDict(frozen=True, extra="forbid")
    signal: DangerSignal
    feature: Annotated[str, Field(pattern=r"^[a-z][a-z0-9_]{0,63}$")]
    medium: Annotated[float, Field(gt=0, allow_inf_nan=False)]
    high: Annotated[float, Field(gt=0, allow_inf_nan=False)]
    critical: Annotated[float, Field(gt=0, allow_inf_nan=False)]
    max_mean_connection_bytes: Annotated[float, Field(gt=0, allow_inf_nan=False)] | None = None

    @model_validator(mode="after")
    def _ordered(self) -> Self:
        if not self.medium < self.high < self.critical:
            raise ValueError("danger rule values must increase: medium < high < critical")
        return self


DEFAULT_DANGER_RULES: Final[tuple[DangerRuleSettings, ...]] = (
    DangerRuleSettings(
        signal="PORT_SCAN",
        feature="unique_destination_ports_5m",
        medium=50,
        high=150,
        critical=500,
        max_mean_connection_bytes=1_000,
    ),
    DangerRuleSettings(
        signal="HOST_SWEEP",
        feature="unique_destination_ips_5m",
        medium=50,
        high=150,
        critical=400,
        max_mean_connection_bytes=1_000,
    ),
    # Unconditional tiers: a scan or sweep mixed into heavy ordinary traffic dilutes the
    # average connection size, so very high counts fire on their own (about 1.5x the
    # highest benign counts measured: 79 ports, 101 addresses in 5 minutes).
    DangerRuleSettings(
        signal="PORT_SCAN",
        feature="unique_destination_ports_5m",
        medium=120,
        high=300,
        critical=1_000,
    ),
    DangerRuleSettings(
        signal="HOST_SWEEP", feature="unique_destination_ips_5m", medium=150, high=300, critical=600
    ),
    DangerRuleSettings(
        signal="INBOUND_SCAN",
        feature="external_inbound_ports_5m",
        medium=30,
        high=100,
        critical=300,
        max_mean_connection_bytes=1_000,
    ),
    DangerRuleSettings(
        signal="BRUTE_FORCE", feature="failed_logins_1m", medium=5, high=15, critical=60
    ),
    DangerRuleSettings(
        signal="PASSWORD_SPRAY", feature="failed_login_usernames_5m", medium=6, high=12, critical=40
    ),
    DangerRuleSettings(
        signal="EXFILTRATION",
        feature="external_bytes_sent_5m",
        medium=100_000_000,
        high=300_000_000,
        critical=1_000_000_000,
    ),
    DangerRuleSettings(
        signal="CONNECTION_FLOOD",
        feature="connection_count_1m",
        medium=1_000,
        high=5_000,
        critical=20_000,
    ),
)
"""Defaults chosen above benign maxima of the synthetic lab and the owner's real capture
(docs/PHASE2_REMEDIATION_20261027_AR.md); brute force follows pentra.pdf ("detect after
5 attempts"). Rules whose feature the vector's feature set lacks are skipped."""


class FusionSettings(DetectionLevelSettings):
    """Versioned fusion policy; strict availability is the safe default.

    ``weighted-mean-v4`` (default) is the ``v3`` score and level plus danger escalation:
    the final score is ``max(S, danger)`` with ``S = 0.4·IF + 0.4·AE + 0.2·Stat`` unchanged
    and ``danger`` from ``fusion_danger_rules``. ``weighted-mean-v3`` adds the detection
    level under dynamic thresholds; ``weighted-mean-v2`` is the same score without a level
    (its version is unchanged, so stored v2 results, calibrations and recorded
    evaluations keep matching).
    """

    fusion_algorithm: Literal[
        "weighted-mean-v2", "weighted-mean-v3", "weighted-mean-v4", "weighted-mean-v5"
    ] = "weighted-mean-v4"
    fusion_danger_rules: tuple[DangerRuleSettings, ...] = DEFAULT_DANGER_RULES
    fusion_novelty_baseline_path: Annotated[Path, BeforeValidator(_blank_to_none)] | None = None
    """``weighted-mean-v5`` only: the clean baseline JSON (``ml/training/novelty_baseline``)."""
    fusion_novelty_baseline_sha256: (
        Annotated[str, Field(pattern=r"^[a-f0-9]{64}$"), BeforeValidator(_blank_to_none)] | None
    ) = None
    """``weighted-mean-v5`` only: the baseline's SHA-256 the operator approved; a file with
    any other content refuses to start, so replacing the file never changes behavior."""

    fusion_if_weight: Annotated[float, Field(ge=0, le=1, allow_inf_nan=False)] = 0.4
    fusion_ae_weight: Annotated[float, Field(ge=0, le=1, allow_inf_nan=False)] = 0.4
    fusion_stat_weight: Annotated[float, Field(ge=0, le=1, allow_inf_nan=False)] = 0.2
    fusion_mode: Literal["strict", "degraded"] = "strict"
    fusion_policy_revision: Annotated[str, Field(pattern=_IDENTIFIER_PATTERN)] = "v1"
    fusion_high_score: Annotated[float, Field(gt=0, le=1, allow_inf_nan=False)] = 0.7
    fusion_consumer_group: Annotated[str, Field(pattern=_IDENTIFIER_PATTERN)] = "adis-fusion"
    fusion_health_port: Annotated[int, Field(ge=0, le=65_535)] = 9107
    fusion_max_transient_attempts: Annotated[int, Field(ge=1, le=10_000)] = 30
    fusion_source_commit_timeout_seconds: Annotated[
        float, Field(gt=0, le=86_400, allow_inf_nan=False)
    ] = 300.0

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

    @model_validator(mode="after")
    def _novelty_baseline_only_for_v5(self) -> Self:
        pinned = (self.fusion_novelty_baseline_path, self.fusion_novelty_baseline_sha256)
        if self.fusion_algorithm == "weighted-mean-v5":
            if None in pinned:
                raise ValueError(
                    "weighted-mean-v5 needs FUSION_NOVELTY_BASELINE_PATH and "
                    "FUSION_NOVELTY_BASELINE_SHA256"
                )
        elif pinned != (None, None):
            raise ValueError("a novelty baseline is only used by weighted-mean-v5")
        return self


AssetCriticalityLevel = Literal["low", "medium", "high", "critical"]
"""Ordinal asset criticality, least to most critical."""

ResponseThreshold = Annotated[float, Field(gt=0, le=1, allow_inf_nan=False)]
ResponseConfidence = Annotated[float, Field(ge=0, le=1, allow_inf_nan=False)]


class ResponsePolicySettings(DetectionLevelSettings):
    """Thresholds of the deterministic baseline response policy (recommendations only).

    ``baseline-rules-v2`` (default) starts from the anomaly's detection level, one action
    per level as in pentra.pdf §3 step 4; ``baseline-rules-v1`` starts from the score
    thresholds below, which start the monitor, alert, rate-limit, block and isolate
    bands and must strictly increase. Confidence gates for rate limiting (and any
    containment), blocking and isolation must not decrease. Criticality settings are
    ordinal levels.
    """

    response_policy_algorithm: Literal["baseline-rules-v1", "baseline-rules-v2"] = (
        "baseline-rules-v2"
    )
    response_policy_revision: Annotated[str, Field(pattern=_IDENTIFIER_PATTERN)] = "v1"
    response_policy_monitor_score: ResponseThreshold = 0.3
    response_policy_alert_score: ResponseThreshold = 0.5
    response_policy_rate_limit_score: ResponseThreshold = 0.7
    response_policy_block_score: ResponseThreshold = 0.8
    response_policy_isolate_score: ResponseThreshold = 0.9
    response_policy_containment_min_confidence: ResponseConfidence = 0.5
    response_policy_block_min_confidence: ResponseConfidence = 0.7
    response_policy_isolate_min_confidence: ResponseConfidence = 0.85
    response_policy_repeat_alert_count: Annotated[int, Field(ge=1, le=1_000_000)] = 3
    response_policy_isolate_min_recent_alerts: Annotated[int, Field(ge=1, le=1_000_000)] = 5
    response_policy_escalate_min_criticality: AssetCriticalityLevel = "high"
    response_policy_isolate_max_criticality: AssetCriticalityLevel = "high"
    response_policy_honeypot_enabled: bool = False
    response_policy_honeypot_max_criticality: AssetCriticalityLevel = "low"
    response_policy_honeypot_min_confidence: ResponseConfidence = 0.7

    @field_validator(
        "response_policy_monitor_score",
        "response_policy_alert_score",
        "response_policy_rate_limit_score",
        "response_policy_block_score",
        "response_policy_isolate_score",
        "response_policy_containment_min_confidence",
        "response_policy_block_min_confidence",
        "response_policy_isolate_min_confidence",
        "response_policy_honeypot_min_confidence",
        mode="before",
    )
    @classmethod
    def _response_thresholds_not_boolean(cls, value: object) -> object:
        if isinstance(value, bool):
            raise ValueError("response policy thresholds must be numeric, not boolean")
        return value

    @model_validator(mode="after")
    def _response_thresholds_ordered(self) -> "ResponsePolicySettings":
        scores = (
            self.response_policy_monitor_score,
            self.response_policy_alert_score,
            self.response_policy_rate_limit_score,
            self.response_policy_block_score,
            self.response_policy_isolate_score,
        )
        if any(lower >= upper for lower, upper in pairwise(scores)):
            raise ValueError(
                "RESPONSE_POLICY_*_SCORE thresholds must strictly increase: "
                "monitor < alert < rate_limit < block < isolate"
            )
        confidences = (
            self.response_policy_containment_min_confidence,
            self.response_policy_block_min_confidence,
            self.response_policy_isolate_min_confidence,
        )
        if any(lower > upper for lower, upper in pairwise(confidences)):
            raise ValueError(
                "RESPONSE_POLICY_*_MIN_CONFIDENCE gates must not decrease: "
                "containment <= block <= isolate"
            )
        return self


class ClusteringSettings(ADISSettings):
    """DBSCAN threat clustering over final anomaly results (derived telemetry only).

    ``cluster_eps`` is a Euclidean distance in the ``cluster-features-v1`` space, whose
    axes are ``log10(1 + value)`` of the 12 windowed behavioral features: 1.0 means
    about one order of magnitude overall. The default sits in the middle of the range
    (0.75-2.0) that recovered synthetic campaigns exactly; tune it on real data.
    """

    cluster_eps: Annotated[float, Field(gt=0, le=10, allow_inf_nan=False)] = 1.0
    cluster_min_samples: Annotated[int, Field(ge=2, le=1_000)] = 3
    cluster_min_anomaly_score: Annotated[float, Field(ge=0, le=1, allow_inf_nan=False)] = 0.7
    cluster_window_hours: Annotated[int, Field(ge=1, le=720)] = 24
    cluster_max_items: Annotated[int, Field(ge=10, le=200_000)] = 20_000
    cluster_stability_rounds: Annotated[int, Field(ge=0, le=100)] = 10
    cluster_stability_fraction: Annotated[float, Field(ge=0.5, le=0.95, allow_inf_nan=False)] = 0.8
    cluster_min_stability: Annotated[float, Field(ge=0, le=1, allow_inf_nan=False)] = 0.6
    cluster_silhouette_sample_size: Annotated[int, Field(ge=100, le=50_000)] = 5_000
    cluster_explanation_features: Annotated[int, Field(ge=1, le=12)] = 3
    cluster_seed: Annotated[int, Field(ge=0, le=2**32 - 1)] = 42
    cluster_assign_threats: bool = True

    @field_validator(
        "cluster_eps",
        "cluster_min_anomaly_score",
        "cluster_stability_fraction",
        "cluster_min_stability",
        mode="before",
    )
    @classmethod
    def _cluster_thresholds_not_boolean(cls, value: object) -> object:
        if isinstance(value, bool):
            raise ValueError("clustering thresholds must be numeric, not boolean")
        return value


class ImmuneSettings(ADISSettings):
    """The Phase 3 immune engine: final anomalies to threats and recommendations.

    Every policy input has an explicit source (docs/IMMUNE_ENGINE.md). Asset criticality
    comes from ``immune_asset_criticality`` (a JSON object of host id to level); a host
    not listed gets ``immune_default_asset_criticality``, and each decision records which
    source applied. Recommendations are never executed.
    """

    immune_consumer_group: Annotated[str, Field(pattern=_IDENTIFIER_PATTERN)] = "adis-immune-engine"
    immune_health_host: str = "127.0.0.1"
    immune_health_port: Annotated[int, Field(ge=0, le=65_535)] = 9108
    immune_poll_timeout_ms: Annotated[int, Field(ge=0, le=60_000)] = 1_000
    immune_batch_max_records: Annotated[int, Field(ge=1, le=10_000)] = 100
    immune_threat_min_score: Annotated[float, Field(gt=0, le=1, allow_inf_nan=False)] = 0.5
    immune_threat_min_level: DetectionLevelName = "medium"
    immune_threat_join_window_seconds: Annotated[int, Field(ge=1, le=30 * 86_400)] = 3_600
    immune_threat_type: Annotated[str, Field(pattern=r"^[a-z][a-z0-9_.-]{0,63}$")] = "anomaly"
    immune_recent_alert_window_seconds: Annotated[int, Field(ge=1, le=30 * 86_400)] = 3_600
    immune_asset_criticality: dict[str, AssetCriticalityLevel] = Field(default_factory=dict)
    immune_default_asset_criticality: AssetCriticalityLevel = "medium"
    immune_dqn_enabled: bool = False
    immune_dqn_model_name: Annotated[str, Field(pattern=_IDENTIFIER_PATTERN)] = "dqn"
    immune_dqn_model_version: Annotated[str, Field(pattern=_IDENTIFIER_PATTERN)] | None = None
    immune_dqn_history_window_seconds: Annotated[int, Field(ge=1, le=30 * 86_400)] = 3_600
    immune_max_transient_attempts: Annotated[int, Field(ge=1, le=1_000)] = 30
    immune_operation_timeout_seconds: Annotated[float, Field(gt=0, le=600)] = 30.0
    immune_calibration_environment: Annotated[CalibrationEnvironmentLevel, DEV_DEFAULT] = "lab"
    immune_action_trusted_clients: str = ""
    immune_calibration_cache_seconds: Annotated[float, Field(ge=0, le=3_600)] = 30.0

    @field_validator("immune_action_trusted_clients")
    @classmethod
    def _trusted_clients_are_client_ids(cls, value: str) -> str:
        clients = [entry.strip() for entry in value.split(",")] if value.strip() else []
        if any(_CLIENT_ID.fullmatch(client) is None for client in clients):
            raise PydanticCustomError(
                "invalid_trusted_clients",
                "must be comma-separated client ids of [A-Za-z0-9._-]",
            )
        if len(set(clients)) != len(clients):
            raise PydanticCustomError("invalid_trusted_clients", "repeats a client id")
        return value

    def action_trusted_clients(self) -> frozenset[str]:
        """Multi-host clients whose events count as trusted evidence for actions."""
        value = self.immune_action_trusted_clients
        if not value.strip():
            return frozenset()
        return frozenset(entry.strip() for entry in value.split(","))

    @field_validator("immune_threat_min_score", mode="before")
    @classmethod
    def _threshold_not_boolean(cls, value: object) -> object:
        if isinstance(value, bool):
            raise ValueError("the threat threshold must be numeric, not boolean")
        return value

    @field_validator("immune_asset_criticality")
    @classmethod
    def _known_hosts(
        cls, value: dict[str, AssetCriticalityLevel]
    ) -> dict[str, AssetCriticalityLevel]:
        if len(value) > 100_000:
            raise ValueError("at most 100000 hosts may be listed")
        if any(not _HOST_PATTERN.fullmatch(host) for host in value):
            raise ValueError("asset criticality keys must be host identifiers")
        return value

    def asset_criticality_of(self, host_id: str) -> tuple[AssetCriticalityLevel, str]:
        """The host's criticality and its source (``configured_host`` or ``configured_default``)."""
        level = self.immune_asset_criticality.get(host_id)
        if level is None:
            return self.immune_default_asset_criticality, "configured_default"
        return level, "configured_host"


class ImmuneMemorySettings(ADISSettings):
    """Phase 5 immune memory: lookup, recognition thresholds, learning and the Redis cache.

    Recognition thresholds are read at lookup time and stored with each decision, so a
    change applies at once and needs no rebuild. What memory *stores* (fingerprints, the
    outcome rule, the best-action rule) is a versioned code contract, not configuration
    (docs/IMMUNE_MEMORY.md). Redis (``REDIS_*``) is loaded only when the cache is enabled.
    """

    immune_memory_enabled: bool = True
    immune_memory_cache_enabled: bool = False
    immune_memory_cache_ttl_seconds: Annotated[float, Field(gt=0, le=86_400)] = 300.0
    immune_memory_cache_retry_seconds: Annotated[float, Field(ge=0, le=300)] = 30.0
    immune_memory_learn_interval_seconds: Annotated[float, Field(ge=0, le=86_400)] = 60.0
    immune_memory_learn_batch_size: Annotated[int, Field(ge=1, le=10_000)] = 100
    immune_memory_settle_seconds: Annotated[int, Field(ge=0, le=30 * 86_400)] = 300
    immune_memory_known_min_verified: Annotated[int, Field(ge=1, le=1_000_000)] = 2
    immune_memory_max_false_positive_ratio: Annotated[
        float, Field(gt=0, le=1, allow_inf_nan=False)
    ] = 0.5
    immune_memory_recognition_max_age_days: Annotated[int, Field(ge=1, le=3_650)] = 365

    @field_validator(
        "immune_memory_known_min_verified",
        "immune_memory_max_false_positive_ratio",
        "immune_memory_recognition_max_age_days",
        "immune_memory_cache_ttl_seconds",
        "immune_memory_cache_retry_seconds",
        mode="before",
    )
    @classmethod
    def _numeric_not_boolean(cls, value: object) -> object:
        if isinstance(value, bool):
            raise ValueError("must be a number, not a boolean")
        return value


ResponseActionName = Literal[
    "monitor", "alert", "rate_limit", "deploy_honeypot", "block", "isolate"
]
"""Phase 3 decisions a response can be made of (``packages.execution.ActionType``)."""
_RESPONSE_ACTIONS: Final[tuple[ResponseActionName, ...]] = (
    "monitor",
    "alert",
    "rate_limit",
    "deploy_honeypot",
    "block",
    "isolate",
)
_NEVER_AUTOMATIC: Final = frozenset({"block", "isolate", "deploy_honeypot"})
_SAFE_ACTIONS: Final = frozenset({"monitor", "alert"})
_LAB_CALLS_PER_STEP: Final = 4
"""Lab calls one execution or rollback step may make (apply or remove, find, describe), plus
one of margin: the execution timeout must outlast them all."""
OperatorRole = Literal["viewer", "analyst", "admin"]
"""Roles of response operators (``packages.security.Role``)."""
HoneypotTemplateName = Literal["ssh-decoy", "http-decoy"]
_OPERATOR_ID: Final = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._@-]{0,127}$")
_WILDCARD: Final = re.compile(r"[*?\[\]]")
_MAX_LAB_TARGETS: Final = 1_000


def _action_list(value: str) -> tuple[str, ...]:
    """Parse a comma-separated action list; ``none`` is the empty list."""
    if value.strip().lower() == "none":
        return ()
    return tuple(entry.strip() for entry in value.split(","))


def _known_actions(value: str) -> str:
    actions = _action_list(value)
    if any(action not in _RESPONSE_ACTIONS for action in actions):
        raise PydanticCustomError(
            "unknown_response_action",
            "must be 'none' or comma-separated actions among monitor, alert, rate_limit, "
            "deploy_honeypot, block, isolate",
        )
    if len(set(actions)) != len(actions):
        raise PydanticCustomError("unknown_response_action", "repeats an action")
    return value


def _lab_target_list(value: str) -> str:
    targets = [entry.strip() for entry in value.split(",")] if value.strip() else []
    for target in targets:
        if _WILDCARD.search(target) or "/" in target:
            raise PydanticCustomError(
                "invalid_lab_target",
                "lab targets are exact host ids: no wildcard, pattern or subnet",
            )
        if _HOST_PATTERN.fullmatch(target) is None:
            raise PydanticCustomError("invalid_lab_target", "lab targets must be host ids")
    if len(set(targets)) != len(targets):
        raise PydanticCustomError("invalid_lab_target", "repeats a lab target")
    if len(targets) > _MAX_LAB_TARGETS:
        raise PydanticCustomError(
            "invalid_lab_target", f"at most {_MAX_LAB_TARGETS} lab targets may be listed"
        )
    return value


class ResponseEngineSettings(ADISSettings):
    """The Phase 4 response engine: intake, safety gates, lab controls and operators.

    Safe defaults: with ``DRY_RUN`` (``AppSettings``) true, lab mode off, an empty lab
    allowlist, only ``monitor`` and ``alert`` enabled and no operator, nothing outside
    ADIS's own database can change (docs/RESPONSE_ENGINE.md §5).
    """

    response_engine_health_host: str = "127.0.0.1"
    response_engine_health_port: Annotated[int, Field(ge=0, le=65_535)] = 9109
    response_engine_poll_interval_seconds: Annotated[float, Field(gt=0, le=60)] = 1.0
    response_engine_batch_size: Annotated[int, Field(ge=1, le=1_000)] = 50
    response_engine_max_transient_attempts: Annotated[int, Field(ge=1, le=1_000)] = 30
    response_lab_mode: bool = False
    response_lab_targets: Annotated[str, AfterValidator(_lab_target_list)] = ""
    response_lab_state_path: Path | None = None
    response_enabled_actions: Annotated[str, AfterValidator(_known_actions)] = "monitor,alert"
    response_automatic_actions: Annotated[str, AfterValidator(_known_actions)] = "monitor,alert"
    response_operators: dict[str, OperatorRole] = Field(default_factory=dict)
    response_approval_ttl_seconds: Annotated[int, Field(ge=60, le=7 * 86_400)] = 3_600
    response_decision_max_age_seconds: Annotated[int, Field(ge=10, le=7 * 86_400)] = 900
    response_execution_timeout_seconds: Annotated[float, Field(ge=1, le=3_600)] = 60.0
    response_max_attempts: Annotated[int, Field(ge=1, le=20)] = 3
    response_adapter_timeout_seconds: Annotated[float, Field(gt=0, le=300)] = 10.0
    response_rate_limit_per_minute: Annotated[int, Field(ge=1, le=1_000_000)] = 60
    response_block_duration_seconds: Annotated[int, Field(ge=60, le=86_400)] = 3_600
    response_monitoring_duration_seconds: Annotated[int, Field(ge=60, le=30 * 86_400)] = 3_600
    response_honeypot_template: HoneypotTemplateName = "ssh-decoy"
    response_audit_retention_days: Annotated[int, Field(ge=1, le=36_500)] = 365

    @field_validator("response_operators")
    @classmethod
    def _operators_are_ids(cls, value: dict[str, OperatorRole]) -> dict[str, OperatorRole]:
        if len(value) > 1_000:
            raise ValueError("at most 1000 operators may be listed")
        if any(_OPERATOR_ID.fullmatch(actor) is None for actor in value):
            raise ValueError("operator ids must be 1-128 characters of [A-Za-z0-9._@-]")
        return value

    @model_validator(mode="after")
    def _safe_combination(self) -> Self:
        enabled = set(_action_list(self.response_enabled_actions))
        automatic = set(_action_list(self.response_automatic_actions))
        if automatic - enabled:
            raise ValueError("RESPONSE_AUTOMATIC_ACTIONS may only list enabled actions")
        if automatic & _NEVER_AUTOMATIC:
            raise ValueError(
                "block, isolate and deploy_honeypot always need a human approval and "
                "cannot be listed in RESPONSE_AUTOMATIC_ACTIONS"
            )
        if (enabled - automatic) & _SAFE_ACTIONS:
            raise ValueError(
                "monitor and alert only write ADIS's own records and never wait for a human: "
                "list every enabled one in RESPONSE_AUTOMATIC_ACTIONS, or disable it"
            )
        if (
            self.response_execution_timeout_seconds
            < _LAB_CALLS_PER_STEP * self.response_adapter_timeout_seconds
        ):
            raise ValueError(
                "RESPONSE_EXECUTION_TIMEOUT_SECONDS must be at least "
                f"{_LAB_CALLS_PER_STEP} times RESPONSE_ADAPTER_TIMEOUT_SECONDS, so that "
                "reconciliation never takes over a response whose lab calls are still running"
            )
        if self.response_lab_mode and self.app_env is Environment.PRODUCTION:
            raise ValueError("RESPONSE_LAB_MODE is refused in production: the lab is isolated")
        if self.response_lab_mode and self.response_lab_state_path is None:
            raise ValueError("RESPONSE_LAB_MODE needs RESPONSE_LAB_STATE_PATH (the lab's state)")
        return self

    def lab_targets(self) -> frozenset[str]:
        """The allowlisted lab targets (exact host ids)."""
        value = self.response_lab_targets
        if not value.strip():
            return frozenset()
        return frozenset(entry.strip() for entry in value.split(","))

    def enabled_actions(self) -> frozenset[str]:
        """The actions that may run at all."""
        return frozenset(_action_list(self.response_enabled_actions))

    def automatic_actions(self) -> frozenset[str]:
        """The enabled actions that run without a human approval."""
        return frozenset(_action_list(self.response_automatic_actions))

    def approval_mode_of(self, action: str) -> Literal["automatic", "human_required", "disabled"]:
        """``disabled`` unless enabled; ``human_required`` unless listed as automatic."""
        if action not in self.enabled_actions():
            return "disabled"
        return "automatic" if action in self.automatic_actions() else "human_required"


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
    DetectionLevelSettings,
    FusionSettings,
    ResponsePolicySettings,
    ClusteringSettings,
    ImmuneSettings,
    ImmuneMemorySettings,
    ResponseEngineSettings,
)
"""Every configuration section, in documentation order."""
