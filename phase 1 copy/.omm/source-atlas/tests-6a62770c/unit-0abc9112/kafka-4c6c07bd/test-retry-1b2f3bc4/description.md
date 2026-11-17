# `tests/unit/kafka/test_retry.py`

ملف Python: 115 سطراً. الوحدة: `tests.unit.kafka.test_retry`.

وصف المصدر الأصلي:

> Retry policy and retry loop.

## التعريفات

| التعريف | النوع | السطر | الطرق |
|---|---|---:|---|
| `Flaky` | ClassDef | 14 | `__init__:17`, `__call__:22` |
| `test_policy_from_settings` | FunctionDef | 29 | — |
| `test_backoff_grows_exponentially_and_is_capped` | FunctionDef | 43 | — |
| `test_backoff_always_waits_at_least_half_the_ceiling` | FunctionDef | 49 | — |
| `test_succeeds_after_transient_failures` | AsyncFunctionDef | 53 | — |
| `test_gives_up_after_max_attempts` | AsyncFunctionDef | 72 | — |
| `test_non_retriable_error_stops_immediately` | AsyncFunctionDef | 86 | — |
| `test_cancellation_is_not_retried` | AsyncFunctionDef | 102 | `cancelled:105` |

## الاعتماديات المحلية المباشرة

- `packages/config/__init__.py`
- `packages/kafka/__init__.py`
- `tests/unit/kafka/fakes.py`

## الواردات المصرح بها

- `asyncio` (السطر 3)
- `pytest` (السطر 5)
- `packages.config` (السطر 7)
- `packages.kafka` (السطر 8)
- `tests.unit.kafka.fakes` (السطر 9)

التحليل ساكن: يشمل الواردات داخل الدوال وشروط TYPE_CHECKING؛ لا يثبت أن كل مسار ينفذ في وقت التشغيل.

SHA-256: `dd416681b5ed45789556e97da9825f17bdb03db17168330ddecc269bf1462294`.
