# `tests/unit/config/test_sections.py`

ملف Python: 542 سطراً. الوحدة: `tests.unit.config.test_sections`.

وصف المصدر الأصلي:

> Parsing and validation rules of each configuration section.

## التعريفات

| التعريف | النوع | السطر | الطرق |
|---|---|---:|---|
| `test_app_settings_defaults` | FunctionDef | 30 | — |
| `test_app_env_is_case_insensitive` | FunctionDef | 47 | — |
| `test_invalid_app_values_are_rejected` | FunctionDef | 65 | — |
| `test_log_level_is_case_insensitive` | FunctionDef | 72 | — |
| `test_boolean_flags_are_parsed` | FunctionDef | 80 | — |
| `test_dry_run_defaults_to_true_in_production` | FunctionDef | 90 | — |
| `test_settings_are_immutable` | FunctionDef | 95 | — |
| `test_unrelated_variables_are_ignored` | FunctionDef | 101 | — |
| `test_database_url_accepts_postgres_dsns` | FunctionDef | 115 | — |
| `test_database_url_rejects_other_dsns` | FunctionDef | 129 | — |
| `test_database_url_with_a_raw_at_sign_in_the_password_is_explained` | FunctionDef | 136 | — |
| `test_database_url_with_an_encoded_at_sign_is_accepted` | FunctionDef | 146 | — |
| `test_database_url_is_required` | FunctionDef | 152 | — |
| `test_database_url_rejects_multi_host_dsn` | FunctionDef | 156 | — |
| `test_database_tuning_defaults` | FunctionDef | 163 | — |
| `test_database_ssl_mode_is_case_insensitive` | FunctionDef | 176 | — |
| `test_invalid_database_tuning_values_are_rejected` | FunctionDef | 198 | — |
| `test_redis_url_accepts_redis_dsns` | FunctionDef | 212 | — |
| `test_redis_url_rejects_other_urls` | FunctionDef | 218 | — |
| `test_redis_url_is_required` | FunctionDef | 225 | — |
| `test_kafka_settings_development_defaults` | FunctionDef | 229 | — |
| `test_kafka_bootstrap_servers_are_normalized` | FunctionDef | 251 | — |
| `test_kafka_bootstrap_servers_are_validated` | FunctionDef | 270 | — |
| `test_kafka_security_protocol_is_case_insensitive` | FunctionDef | 277 | — |
| `test_sasl_protocols_require_credentials` | FunctionDef | 288 | — |
| `test_sasl_credentials_are_optional_without_sasl` | FunctionDef | 300 | — |
| `test_production_requires_encrypted_kafka` | FunctionDef | 306 | — |
| `test_production_requires_database_tls` | FunctionDef | 320 | — |
| `test_production_accepts_database_tls` | FunctionDef | 329 | — |
| `test_staging_may_use_plaintext_on_private_networks` | FunctionDef | 337 | — |
| `test_invalid_kafka_values_are_rejected` | FunctionDef | 359 | — |
| `test_api_settings_defaults` | FunctionDef | 370 | — |
| `test_ingest_tokens_accept_several_clients` | FunctionDef | 381 | — |
| `test_malformed_ingest_tokens_are_rejected_without_echo` | FunctionDef | 403 | — |
| `test_ingest_tokens_are_required` | FunctionDef | 412 | — |
| `test_invalid_api_values_are_rejected` | FunctionDef | 430 | — |
| `test_api_host_accepts_addresses_and_hostnames` | FunctionDef | 439 | — |
| `test_agent_settings_defaults` | FunctionDef | 447 | — |
| `test_agent_spool_key_accepts_32_bytes_of_base64url` | FunctionDef | 463 | — |
| `test_agent_spool_key_must_be_32_bytes` | FunctionDef | 475 | — |
| `test_agent_log_files_are_split` | FunctionDef | 485 | — |
| `test_agent_requires_https_outside_development` | FunctionDef | 495 | — |
| `test_agent_simulation_is_refused_outside_development` | FunctionDef | 508 | — |
| `test_invalid_agent_values_are_rejected` | FunctionDef | 533 | — |
| `test_agent_token_is_required` | FunctionDef | 541 | — |

## الاعتماديات المحلية المباشرة

- `packages/config/__init__.py`

## الواردات المصرح بها

- `base64` (السطر 3)
- `collections.abc` (السطر 4)
- `pathlib` (السطر 5)
- `pytest` (السطر 7)
- `pydantic` (السطر 8)
- `packages.config` (السطر 10)

التحليل ساكن: يشمل الواردات داخل الدوال وشروط TYPE_CHECKING؛ لا يثبت أن كل مسار ينفذ في وقت التشغيل.

SHA-256: `39dda51eeedda54ea9e13a191f91b5e69e3ce2ae47606b490fe648e27037c59c`.
