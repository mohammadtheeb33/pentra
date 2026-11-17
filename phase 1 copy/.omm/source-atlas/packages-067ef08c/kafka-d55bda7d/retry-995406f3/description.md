# `packages/kafka/retry.py`

ملف Python: 112 سطراً. الوحدة: `packages.kafka.retry`.

وصف المصدر الأصلي:

> Bounded retries with exponential backoff and jitter.

## التعريفات

| التعريف | النوع | السطر | الطرق |
|---|---|---:|---|
| `default_jitter` | FunctionDef | 17 | — |
| `RetryPolicy` | ClassDef | 23 | `from_settings:39`, `backoff_seconds:47` |
| `RetryError` | ClassDef | 60 | `__init__:68` |
| `retry_async` | AsyncFunctionDef | 74 | — |

## الاعتماديات المحلية المباشرة

- `packages/config/__init__.py`

## الواردات المصرح بها

- `asyncio` (السطر 3)
- `random` (السطر 4)
- `collections.abc` (السطر 5)
- `dataclasses` (السطر 6)
- `typing` (السطر 7)
- `packages.config` (السطر 9)

التحليل ساكن: يشمل الواردات داخل الدوال وشروط TYPE_CHECKING؛ لا يثبت أن كل مسار ينفذ في وقت التشغيل.

SHA-256: `0c467d47ce78faadd5f547c7307d6ee12bd79fd342b43f7a4653a1561dc41262`.
