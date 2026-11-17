# `packages/observability/redaction.py`

ملف Python: 130 سطراً. الوحدة: `packages.observability.redaction`.

وصف المصدر الأصلي:

> Best-effort removal of secrets from log output.

## التعريفات

| التعريف | النوع | السطر | الطرق |
|---|---|---:|---|
| `is_sensitive_key` | FunctionDef | 83 | — |
| `redact_text` | FunctionDef | 99 | — |
| `redact` | FunctionDef | 106 | — |

## الاعتماديات المحلية المباشرة

لا توجد واردات محلية مباشرة محلولة.

## الواردات المصرح بها

- `re` (السطر 16)
- `collections.abc` (السطر 17)
- `typing` (السطر 18)
- `pydantic` (السطر 20)

التحليل ساكن: يشمل الواردات داخل الدوال وشروط TYPE_CHECKING؛ لا يثبت أن كل مسار ينفذ في وقت التشغيل.

SHA-256: `1e7814884b6e367343827d0b3019a23abf2b1f3535157cbd975fc5b0d53f0363`.
