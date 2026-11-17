# `packages/config/sections.py`

ملف Python: 835 سطراً. الوحدة: `packages.config.sections`.

وصف المصدر الأصلي:

> Validated settings for Phase 1 collection and ingestion only.

## التعريفات

| التعريف | النوع | السطر | الطرق |
|---|---|---:|---|
| `LogLevel` | ClassDef | 60 | — |
| `KafkaSecurityProtocol` | ClassDef | 70 | — |
| `KafkaSaslMechanism` | ClassDef | 79 | — |
| `RateLimitBackend` | ClassDef | 87 | — |
| `DatabaseSslMode` | ClassDef | 94 | — |
| `_non_blank_secret` | FunctionDef | 104 | — |
| `_secret_url` | FunctionDef | 110 | `validate:113` |
| `_encoded_credentials` | FunctionDef | 123 | — |
| `_upper_if_str` | FunctionDef | 138 | — |
| `_production` | FunctionDef | 142 | — |
| `AppSettings` | ClassDef | 178 | `_normalize_log_level:189` |
| `DatabaseSettings` | ClassDef | 193 | `_normalize_ssl_mode:209`, `_database_tls_in_production:214` |
| `RedisSettings` | ClassDef | 225 | — |
| `KafkaSettings` | ClassDef | 235 | `_normalize_security_protocol:256`, `_kafka_encryption_in_production:261`, `_sasl_setting_required:275`, `_max_backoff_not_below_initial:294`, `_normalize_bootstrap_servers:305` |
| `_is_host_port` | FunctionDef | 315 | — |
| `bound_agent_id` | FunctionDef | 345 | — |
| `_bind_host` | FunctionDef | 355 | — |
| `parse_ingest_tokens` | FunctionDef | 366 | — |
| `_ingest_tokens` | FunctionDef | 388 | — |
| `parse_ingest_client_hosts` | FunctionDef | 401 | — |
| `_ingest_client_hosts` | FunctionDef | 434 | — |
| `ApiSettings` | ClassDef | 442 | `_normalize_rate_limit_backend:459`, `_batches_fit_the_rate_limit:464`, `ingest_credentials:473`, `ingest_client_hosts:477`, `_client_hosts_match_the_clients:482` |
| `_default_agent_name` | FunctionDef | 506 | — |
| `_strict_environment` | FunctionDef | 512 | — |
| `comma_list` | FunctionDef | 523 | — |
| `_int_list` | FunctionDef | 528 | — |
| `parse_listen_address` | FunctionDef | 539 | — |
| `_listen_address` | FunctionDef | 551 | — |
| `parse_networks` | FunctionDef | 562 | — |
| `_networks` | FunctionDef | 567 | — |
| `parse_exporters` | FunctionDef | 577 | — |
| `_exporters` | FunctionDef | 592 | — |
| `_windows_levels` | FunctionDef | 600 | — |
| `AgentSettings` | ClassDef | 622 | `_spool_key_is_32_bytes:697`, `_https_outside_development:711`, `_agent_backoff_not_below_initial:722`, `_simulation_only_in_development:733`, `_collector_safeguards:742`, `log_file_paths:779`, `windows_eventlog_channels:785`, `pcap_file_paths:789`, `int_set:794` |
| `NormalizerSettings` | ClassDef | 799 | `_normalizer_backoff_not_below_initial:817` |

## الاعتماديات المحلية المباشرة

- `packages/config/base.py`

## الواردات المصرح بها

- `base64` (السطر 3)
- `binascii` (السطر 4)
- `re` (السطر 5)
- `socket` (السطر 6)
- `collections.abc` (السطر 7)
- `enum` (السطر 8)
- `ipaddress` (السطر 9)
- `pathlib` (السطر 10)
- `typing` (السطر 11)
- `urllib.parse` (السطر 12)
- `uuid` (السطر 13)
- `pydantic` (السطر 15)
- `pydantic_core` (السطر 29)
- `packages.config.base` (السطر 31)

التحليل ساكن: يشمل الواردات داخل الدوال وشروط TYPE_CHECKING؛ لا يثبت أن كل مسار ينفذ في وقت التشغيل.

SHA-256: `09ab21b0724442fe00e1ac31f896a78e9515628fefed5415913f8cd6a5b9b1e5`.
