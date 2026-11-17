# `packages/database/models/security_events.py`

ملف Python: 83 سطراً. الوحدة: `packages.database.models.security_events`.

وصف المصدر الأصلي:

> Stored canonical security events.

## التعريفات

| التعريف | النوع | السطر | الطرق |
|---|---|---:|---|
| `SecurityEventRecord` | ClassDef | 18 | `to_canonical:81` |

## الاعتماديات المحلية المباشرة

- `packages/database/base.py`
- `packages/database/ids.py`
- `packages/database/models/agents.py`
- `packages/events/canonical/__init__.py`

## الواردات المصرح بها

- `datetime` (السطر 3)
- `ipaddress` (السطر 4)
- `typing` (السطر 5)
- `uuid` (السطر 6)
- `sqlalchemy` (السطر 8)
- `sqlalchemy.dialects.postgresql` (السطر 9)
- `sqlalchemy.orm` (السطر 10)
- `packages.database.base` (السطر 12)
- `packages.database.ids` (السطر 13)
- `packages.database.models.agents` (السطر 14)
- `packages.events.canonical` (السطر 15)

التحليل ساكن: يشمل الواردات داخل الدوال وشروط TYPE_CHECKING؛ لا يثبت أن كل مسار ينفذ في وقت التشغيل.

SHA-256: `53432c1b61568602e6686b700b45cbc86f62e040d7ee0777e1204c55025ccf7d`.
