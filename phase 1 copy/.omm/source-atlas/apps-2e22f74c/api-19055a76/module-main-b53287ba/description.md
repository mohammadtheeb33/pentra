# `apps/api/__main__.py`

ملف Python: 45 سطراً. الوحدة: `apps.api.__main__`.

وصف المصدر الأصلي:

> Run the ingestion API: ``python -m apps.api``.

## التعريفات

| التعريف | النوع | السطر | الطرق |
|---|---|---:|---|
| `main` | FunctionDef | 15 | — |

## الاعتماديات المحلية المباشرة

- `apps/api/app.py`
- `apps/api/settings.py`
- `packages/config/__init__.py`
- `packages/observability/__init__.py`
- `packages/redis/__init__.py`

## الواردات المصرح بها

- `logging` (السطر 3)
- `sys` (السطر 4)
- `uvicorn` (السطر 6)
- `apps.api.app` (السطر 8)
- `apps.api.settings` (السطر 9)
- `packages.config` (السطر 10)
- `packages.observability` (السطر 11)
- `packages.redis` (السطر 12)

التحليل ساكن: يشمل الواردات داخل الدوال وشروط TYPE_CHECKING؛ لا يثبت أن كل مسار ينفذ في وقت التشغيل.

SHA-256: `75f65e983939ea4d9449952c08346f830d4b32d3b18fb9c7fcf7060df3d6cd62`.
