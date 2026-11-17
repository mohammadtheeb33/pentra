# `packages/database/repositories/agents.py`

ملف Python: 105 سطراً. الوحدة: `packages.database.repositories.agents`.

وصف المصدر الأصلي:

> Persistence of telemetry agents.

## التعريفات

| التعريف | النوع | السطر | الطرق |
|---|---|---:|---|
| `AgentRegistration` | ClassDef | 18 | — |
| `AgentRepository` | ClassDef | 29 | `register_agents:34`, `touch_agents:87` |

## الاعتماديات المحلية المباشرة

- `packages/database/models/__init__.py`
- `packages/database/models/agents.py`
- `packages/database/repository.py`

## الواردات المصرح بها

- `collections.abc` (السطر 3)
- `dataclasses` (السطر 4)
- `datetime` (السطر 5)
- `typing` (السطر 6)
- `uuid` (السطر 7)
- `sqlalchemy` (السطر 9)
- `sqlalchemy.dialects.postgresql` (السطر 10)
- `packages.database.models` (السطر 12)
- `packages.database.models.agents` (السطر 13)
- `packages.database.repository` (السطر 14)

التحليل ساكن: يشمل الواردات داخل الدوال وشروط TYPE_CHECKING؛ لا يثبت أن كل مسار ينفذ في وقت التشغيل.

SHA-256: `470194f80a8d17a044d1078f2a3d795a84ccae49667ecd60bc46ff142ec34830`.
