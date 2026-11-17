# `apps/agent/backoff.py`

ملف Python: 53 سطراً. الوحدة: `apps.agent.backoff`.

وصف المصدر الأصلي:

> Exponential backoff with jitter for an agent that retries indefinitely.

## التعريفات

| التعريف | النوع | السطر | الطرق |
|---|---|---:|---|
| `default_jitter` | FunctionDef | 12 | — |
| `Backoff` | ClassDef | 17 | `__init__:24`, `failures:41`, `next_delay:45`, `reset:51` |

## الاعتماديات المحلية المباشرة

لا توجد واردات محلية مباشرة محلولة.

## الواردات المصرح بها

- `random` (السطر 3)
- `collections.abc` (السطر 4)
- `typing` (السطر 5)

التحليل ساكن: يشمل الواردات داخل الدوال وشروط TYPE_CHECKING؛ لا يثبت أن كل مسار ينفذ في وقت التشغيل.

SHA-256: `dfe753f83f71c8ff5a607536f73bc86c9bb6749e743fc04ba3cf62876ad8bed6`.
