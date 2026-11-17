# `packages/database/repository.py`

ملف Python: 47 سطراً. الوحدة: `packages.database.repository`.

وصف المصدر الأصلي:

> Repository abstraction over async SQLAlchemy sessions.

## التعريفات

| التعريف | النوع | السطر | الطرق |
|---|---|---:|---|
| `Repository` | ClassDef | 7 | `__init__:22`, `session:28`, `get:32`, `add:36`, `delete:41`, `flush:45` |

## الاعتماديات المحلية المباشرة

لا توجد واردات محلية مباشرة محلولة.

## الواردات المصرح بها

- `sqlalchemy.ext.asyncio` (السطر 3)
- `sqlalchemy.orm` (السطر 4)

التحليل ساكن: يشمل الواردات داخل الدوال وشروط TYPE_CHECKING؛ لا يثبت أن كل مسار ينفذ في وقت التشغيل.

SHA-256: `ff274c9198bfc3abddfb0bda1e57d6e941c03cd2fedaf5df1f532b1c1f64a815`.
