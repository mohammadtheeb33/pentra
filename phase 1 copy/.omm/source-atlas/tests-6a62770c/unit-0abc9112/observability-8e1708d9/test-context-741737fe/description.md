# `tests/unit/observability/test_context.py`

ملف Python: 124 سطراً. الوحدة: `tests.unit.observability.test_context`.

وصف المصدر الأصلي:

> Correlation context binding and identifier validation.

## التعريفات

| التعريف | النوع | السطر | الطرق |
|---|---|---:|---|
| `test_context_is_empty_by_default` | FunctionDef | 27 | — |
| `test_log_context_binds_and_restores` | FunctionDef | 31 | — |
| `test_nested_context_overrides_only_given_fields` | FunctionDef | 40 | — |
| `test_context_is_restored_when_the_block_raises` | FunctionDef | 55 | — |
| `test_context_is_isolated_between_tasks` | AsyncFunctionDef | 62 | `run:63` |
| `test_generated_ids` | FunctionDef | 71 | — |
| `test_trace_id_validation` | FunctionDef | 87 | — |
| `test_request_id_validation` | FunctionDef | 105 | — |
| `test_traceparent_parsing` | FunctionDef | 123 | — |

## الاعتماديات المحلية المباشرة

- `packages/observability/__init__.py`

## الواردات المصرح بها

- `asyncio` (السطر 3)
- `re` (السطر 4)
- `uuid` (السطر 5)
- `pytest` (السطر 7)
- `packages.observability` (السطر 9)

التحليل ساكن: يشمل الواردات داخل الدوال وشروط TYPE_CHECKING؛ لا يثبت أن كل مسار ينفذ في وقت التشغيل.

SHA-256: `c04003e510a4f9e99441f0253d85457179b03cf508caee33dbd7ad68c0c668ec`.
