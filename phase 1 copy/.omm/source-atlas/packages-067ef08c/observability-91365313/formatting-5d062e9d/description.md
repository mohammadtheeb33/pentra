# `packages/observability/formatting.py`

ملف Python: 86 سطراً. الوحدة: `packages.observability.formatting`.

وصف المصدر الأصلي:

> JSON log formatter producing the ADIS log schema.

## التعريفات

| التعريف | النوع | السطر | الطرق |
|---|---|---:|---|
| `JsonFormatter` | ClassDef | 34 | `__init__:43`, `format:48` |
| `_timestamp` | FunctionDef | 84 | — |

## الاعتماديات المحلية المباشرة

- `packages/observability/context.py`
- `packages/observability/redaction.py`

## الواردات المصرح بها

- `json` (السطر 3)
- `logging` (السطر 4)
- `traceback` (السطر 5)
- `datetime` (السطر 6)
- `typing` (السطر 7)
- `packages.observability.context` (السطر 9)
- `packages.observability.redaction` (السطر 10)

التحليل ساكن: يشمل الواردات داخل الدوال وشروط TYPE_CHECKING؛ لا يثبت أن كل مسار ينفذ في وقت التشغيل.

SHA-256: `a3970c316cfe7cfd140d5da2a436d880b3c02c714be98a6213cbd265130bfeac`.
