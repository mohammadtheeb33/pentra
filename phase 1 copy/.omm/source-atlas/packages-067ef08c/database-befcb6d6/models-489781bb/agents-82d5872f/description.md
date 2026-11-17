# `packages/database/models/agents.py`

ملف Python: 86 سطراً. الوحدة: `packages.database.models.agents`.

وصف المصدر الأصلي:

> Registered telemetry agents.

## التعريفات

| التعريف | النوع | السطر | الطرق |
|---|---|---:|---|
| `OsType` | ClassDef | 14 | — |
| `AgentStatus` | ClassDef | 23 | — |
| `_enum_values` | FunctionDef | 32 | — |
| `AgentRecord` | ClassDef | 36 | — |

## الاعتماديات المحلية المباشرة

- `packages/database/base.py`
- `packages/database/ids.py`

## الواردات المصرح بها

- `datetime` (السطر 3)
- `enum` (السطر 4)
- `uuid` (السطر 5)
- `sqlalchemy` (السطر 7)
- `sqlalchemy.orm` (السطر 8)
- `packages.database.base` (السطر 10)
- `packages.database.ids` (السطر 11)

التحليل ساكن: يشمل الواردات داخل الدوال وشروط TYPE_CHECKING؛ لا يثبت أن كل مسار ينفذ في وقت التشغيل.

SHA-256: `35f1c8f017bf5bf0121d8190e381ba63c6a534e5781fab73efe79a65746c3ffc`.
