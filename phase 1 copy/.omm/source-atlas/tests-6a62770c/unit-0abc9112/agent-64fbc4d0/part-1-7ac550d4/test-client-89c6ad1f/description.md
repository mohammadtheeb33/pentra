# `tests/unit/agent/test_client.py`

ملف Python: 184 سطراً. الوحدة: `tests.unit.agent.test_client`.

وصف المصدر الأصلي:

> HTTP client: request format and response classification.

## التعريفات

| التعريف | النوع | السطر | الطرق |
|---|---|---:|---|
| `_client` | FunctionDef | 12 | — |
| `_responding` | FunctionDef | 22 | `handle:25` |
| `test_batch_request_format` | AsyncFunctionDef | 31 | `handle:34` |
| `test_partial_acceptance_is_reported_per_index` | AsyncFunctionDef | 52 | — |
| `test_single_event_request` | AsyncFunctionDef | 65 | `handle:68` |
| `test_all_invalid_batch_is_rejected_per_index` | AsyncFunctionDef | 79 | — |
| `test_rejected_single_event_without_index` | AsyncFunctionDef | 97 | — |
| `test_statuses_are_classified` | AsyncFunctionDef | 125 | — |
| `test_network_failures_are_unavailable` | AsyncFunctionDef | 139 | `handle:140` |
| `test_unreadable_success_is_treated_as_unavailable` | AsyncFunctionDef | 153 | `handle:154` |
| `test_retry_after_parsing` | AsyncFunctionDef | 166 | — |
| `test_request_ids_are_unique_per_request` | AsyncFunctionDef | 173 | `handle:176` |

## الاعتماديات المحلية المباشرة

- `apps/agent/client.py`

## الواردات المصرح بها

- `httpx2` (السطر 3)
- `pytest` (السطر 4)
- `pydantic` (السطر 5)
- `apps.agent.client` (السطر 7)

التحليل ساكن: يشمل الواردات داخل الدوال وشروط TYPE_CHECKING؛ لا يثبت أن كل مسار ينفذ في وقت التشغيل.

SHA-256: `881c8a6f53487d613b2820183826a0676f0f7aa67355f96b1148eca52028ec5f`.
