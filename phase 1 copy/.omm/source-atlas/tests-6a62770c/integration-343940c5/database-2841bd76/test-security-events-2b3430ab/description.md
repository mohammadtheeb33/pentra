# `tests/integration/database/test_security_events.py`

ملف Python: 341 سطراً. الوحدة: `tests.integration.database.test_security_events`.

وصف المصدر الأصلي:

> The first ADIS tables and their repositories against real PostgreSQL.

## التعريفات

| التعريف | النوع | السطر | الطرق |
|---|---|---:|---|
| `_at` | FunctionDef | 30 | — |
| `_store` | AsyncFunctionDef | 35 | — |
| `_register_agent` | AsyncFunctionDef | 40 | — |
| `test_models_match_the_migrated_schema` | AsyncFunctionDef | 52 | — |
| `test_expected_indexes_exist` | AsyncFunctionDef | 57 | — |
| `test_row_level_security_is_enabled` | AsyncFunctionDef | 82 | — |
| `test_downgrade_and_upgrade_again` | AsyncFunctionDef | 95 | — |
| `test_store_event_is_idempotent` | AsyncFunctionDef | 107 | — |
| `test_stored_columns_and_payload` | AsyncFunctionDef | 119 | — |
| `test_every_category_round_trips` | AsyncFunctionDef | 143 | — |
| `test_ipv6_addresses_and_zone_ids` | AsyncFunctionDef | 154 | — |
| `test_batch_reports_new_and_duplicate_events` | AsyncFunctionDef | 166 | — |
| `test_large_batches_are_stored_in_one_call` | AsyncFunctionDef | 177 | — |
| `_store_then_fail` | AsyncFunctionDef | 186 | — |
| `test_failed_unit_of_work_stores_nothing` | AsyncFunctionDef | 192 | — |
| `test_only_registered_agents_are_linked` | AsyncFunctionDef | 205 | — |
| `test_deleting_an_agent_keeps_its_events` | AsyncFunctionDef | 225 | — |
| `test_agent_defaults_and_update_timestamp` | AsyncFunctionDef | 242 | — |
| `test_database_constraints_reject_invalid_rows` | AsyncFunctionDef | 286 | — |
| `test_find_events_by_host` | AsyncFunctionDef | 297 | — |
| `test_find_events_by_time_range` | AsyncFunctionDef | 320 | — |

## الاعتماديات المحلية المباشرة

- `packages/database/__init__.py`
- `packages/database/models/__init__.py`
- `packages/database/repositories/__init__.py`
- `packages/events/canonical/__init__.py`
- `tests/integration/database/conftest.py`
- `tests/unit/events/canonical/samples.py`

## الواردات المصرح بها

- `asyncio` (السطر 3)
- `datetime` (السطر 4)
- `ipaddress` (السطر 5)
- `uuid` (السطر 6)
- `pytest` (السطر 8)
- `alembic` (السطر 9)
- `sqlalchemy` (السطر 10)
- `sqlalchemy.exc` (السطر 11)
- `packages.database` (السطر 13)
- `packages.database.models` (السطر 14)
- `packages.database.repositories` (السطر 15)
- `packages.events.canonical` (السطر 16)
- `tests.integration.database.conftest` (السطر 17)
- `tests.unit.events.canonical.samples` (السطر 18)

التحليل ساكن: يشمل الواردات داخل الدوال وشروط TYPE_CHECKING؛ لا يثبت أن كل مسار ينفذ في وقت التشغيل.

SHA-256: `64ad673ff922a82817de5a6021e02bea97ed98728fc0f9ef7ce335951476d9bb`.
