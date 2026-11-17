# `apps/normalizer/__main__.py`

ملف Python: 49 سطراً. الوحدة: `apps.normalizer.__main__`.

وصف المصدر الأصلي:

> Run the normalization pipeline: ``python -m apps.normalizer``.

## التعريفات

| التعريف | النوع | السطر | الطرق |
|---|---|---:|---|
| `main` | FunctionDef | 21 | — |
| `_serve` | AsyncFunctionDef | 38 | — |

## الاعتماديات المحلية المباشرة

- `apps/normalizer/service.py`
- `apps/normalizer/settings.py`
- `packages/config/__init__.py`
- `packages/kafka/__init__.py`
- `packages/observability/__init__.py`

## الواردات المصرح بها

- `asyncio` (السطر 3)
- `contextlib` (السطر 4)
- `logging` (السطر 5)
- `signal` (السطر 6)
- `sys` (السطر 7)
- `apps.normalizer.service` (السطر 9)
- `apps.normalizer.settings` (السطر 10)
- `packages.config` (السطر 11)
- `packages.kafka` (السطر 12)
- `packages.observability` (السطر 13)

التحليل ساكن: يشمل الواردات داخل الدوال وشروط TYPE_CHECKING؛ لا يثبت أن كل مسار ينفذ في وقت التشغيل.

SHA-256: `8eeb428184772f52abf81796d8f99886d5e1713a630baea938948a07a0aff330`.
