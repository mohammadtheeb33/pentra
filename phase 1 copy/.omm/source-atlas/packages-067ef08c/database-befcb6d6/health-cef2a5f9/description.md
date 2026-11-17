# `packages/database/health.py`

ملف Python: 61 سطراً. الوحدة: `packages.database.health`.

وصف المصدر الأصلي:

> Database health check.

## التعريفات

| التعريف | النوع | السطر | الطرق |
|---|---|---:|---|
| `DatabaseHealth` | ClassDef | 15 | — |
| `check_database_health` | AsyncFunctionDef | 30 | — |
| `_elapsed_ms` | FunctionDef | 60 | — |

## الاعتماديات المحلية المباشرة

لا توجد واردات محلية مباشرة محلولة.

## الواردات المصرح بها

- `asyncio` (السطر 3)
- `logging` (السطر 4)
- `time` (السطر 5)
- `dataclasses` (السطر 6)
- `sqlalchemy` (السطر 8)
- `sqlalchemy.ext.asyncio` (السطر 9)

التحليل ساكن: يشمل الواردات داخل الدوال وشروط TYPE_CHECKING؛ لا يثبت أن كل مسار ينفذ في وقت التشغيل.

SHA-256: `787390906df0a9f80958e519ec1c898bbcc8a54c844ddc56d26b1ae38598b92f`.
