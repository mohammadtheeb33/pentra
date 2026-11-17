# `apps/agent/collectors/sessions.py`

ملف Python: 186 سطراً. الوحدة: `apps.agent.collectors.sessions`.

وصف المصدر الأصلي:

> Session vectors: user behavior derived from authentication and access logs.

## التعريفات

| التعريف | النوع | السطر | الطرق |
|---|---|---:|---|
| `OpenSession` | ClassDef | 53 | — |
| `_Failures` | ClassDef | 68 | — |
| `SessionTracker` | ClassDef | 72 | `__init__:75`, `open_sessions:83`, `failure:87`, `start:100`, `alias:130`, `mark_privileged:137`, `explicit_credentials:144`, `end:151`, `_recent_failures:158`, `_vector:166` |

## الاعتماديات المحلية المباشرة

لا توجد واردات محلية مباشرة محلولة.

## الواردات المصرح بها

- `collections` (السطر 27)
- `dataclasses` (السطر 28)
- `datetime` (السطر 29)
- `typing` (السطر 30)
- `pydantic` (السطر 32)

التحليل ساكن: يشمل الواردات داخل الدوال وشروط TYPE_CHECKING؛ لا يثبت أن كل مسار ينفذ في وقت التشغيل.

SHA-256: `e59bb556b98eed923ea10e0f68f5bc3b940907adf1be45aab5e1d1fc6d33ab7c`.
