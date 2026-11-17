# `tests/unit/database/test_security_event_repository.py`

ملف Python: 232 سطراً. الوحدة: `tests.unit.database.test_security_event_repository`.

وصف المصدر الأصلي:

> SecurityEventRepository logic that does not need a database.

## التعريفات

| التعريف | النوع | السطر | الطرق |
|---|---|---:|---|
| `_result` | FunctionDef | 32 | — |
| `_session` | FunctionDef | 38 | — |
| `_events` | FunctionDef | 44 | — |
| `test_row_projects_network_fields_and_keeps_the_full_payload` | FunctionDef | 51 | — |
| `test_row_of_an_event_without_network_context` | FunctionDef | 74 | — |
| `test_ipv6_zone_ids_are_dropped_from_columns_but_kept_in_payload` | FunctionDef | 82 | — |
| `test_row_links_the_given_agent` | FunctionDef | 91 | — |
| `test_empty_batch_touches_nothing` | AsyncFunctionDef | 102 | — |
| `test_batch_reports_inserted_and_duplicate_events_in_input_order` | AsyncFunctionDef | 111 | — |
| `test_only_registered_agents_are_linked` | AsyncFunctionDef | 132 | — |
| `test_agents_are_not_queried_when_no_event_names_a_uuid_agent` | AsyncFunctionDef | 150 | — |
| `test_store_event_reports_whether_it_was_new` | AsyncFunctionDef | 159 | — |
| `test_query_limits_are_bounded` | AsyncFunctionDef | 170 | — |
| `test_naive_datetimes_are_rejected` | AsyncFunctionDef | 179 | — |
| `test_time_range_must_be_non_empty` | AsyncFunctionDef | 190 | — |
| `_query_sql` | FunctionDef | 198 | — |
| `test_host_pages_continue_after_the_cursor` | AsyncFunctionDef | 203 | — |
| `test_time_range_pages_follow_the_ordering` | AsyncFunctionDef | 215 | — |
| `test_cursors_must_be_timezone_aware` | AsyncFunctionDef | 228 | — |

## الاعتماديات المحلية المباشرة

- `packages/database/repositories/__init__.py`
- `packages/events/canonical/__init__.py`
- `tests/unit/events/canonical/samples.py`

## الواردات المصرح بها

- `collections.abc` (السطر 3)
- `datetime` (السطر 4)
- `ipaddress` (السطر 5)
- `unittest.mock` (السطر 6)
- `uuid` (السطر 7)
- `pytest` (السطر 9)
- `sqlalchemy.dialects` (السطر 10)
- `sqlalchemy.ext.asyncio` (السطر 11)
- `packages.database.repositories` (السطر 13)
- `packages.events.canonical` (السطر 19)
- `tests.unit.events.canonical.samples` (السطر 20)

التحليل ساكن: يشمل الواردات داخل الدوال وشروط TYPE_CHECKING؛ لا يثبت أن كل مسار ينفذ في وقت التشغيل.

SHA-256: `5b80a92b7292734e73a6c534b81491cb6eeff9a9bd455c03cde2865541080533`.
