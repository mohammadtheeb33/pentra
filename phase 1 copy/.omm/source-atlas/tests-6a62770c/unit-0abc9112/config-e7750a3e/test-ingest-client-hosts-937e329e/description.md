# `tests/unit/config/test_ingest_client_hosts.py`

ملف Python: 133 سطراً. الوحدة: `tests.unit.config.test_ingest_client_hosts`.

وصف المصدر الأصلي:

> ``API_INGEST_CLIENT_HOSTS``: which hosts an ingestion client's token may write (OD-34).

## التعريفات

| التعريف | النوع | السطر | الطرق |
|---|---|---:|---|
| `_tokens` | FunctionDef | 23 | — |
| `test_blank_value_restricts_no_client` | FunctionDef | 29 | — |
| `test_several_clients_and_hosts_are_parsed` | FunctionDef | 34 | — |
| `test_malformed_values_are_rejected` | FunctionDef | 60 | — |
| `test_error_messages_never_quote_the_value` | FunctionDef | 65 | — |
| `test_bound_agent_id_needs_the_agent_prefix_and_a_uuid` | FunctionDef | 71 | — |
| `test_default_restricts_no_client` | FunctionDef | 78 | — |
| `test_configured_hosts_are_exposed` | FunctionDef | 83 | — |
| `test_malformed_hosts_fail_at_start_up_naming_the_variable` | FunctionDef | 91 | — |
| `test_hosts_of_an_unknown_client_fail_at_start_up` | FunctionDef | 99 | — |
| `test_strict_environments_require_hosts_for_every_agent_bound_client` | FunctionDef | 111 | — |
| `test_strict_environments_accept_hosts_for_every_agent_bound_client` | FunctionDef | 126 | — |

## الاعتماديات المحلية المباشرة

- `packages/config/__init__.py`

## الواردات المصرح بها

- `collections.abc` (السطر 3)
- `uuid` (السطر 4)
- `pytest` (السطر 6)
- `packages.config` (السطر 8)

التحليل ساكن: يشمل الواردات داخل الدوال وشروط TYPE_CHECKING؛ لا يثبت أن كل مسار ينفذ في وقت التشغيل.

SHA-256: `83ab5ae092c710a6ad1979de88e0d4ab3620e7eb6888846c0810a2e3097eda67`.
