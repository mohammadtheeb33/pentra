# `packages/database/database.py`

ملف Python: 115 سطراً. الوحدة: `packages.database.database`.

وصف المصدر الأصلي:

> Database lifecycle: connection pool, sessions, transactions, health and shutdown.

## التعريفات

| التعريف | النوع | السطر | الطرق |
|---|---|---:|---|
| `Database` | ClassDef | 19 | `__init__:30`, `from_settings:42`, `engine:57`, `session_factory:62`, `session:67`, `transaction:77`, `provide_session:85`, `health_check:95`, `dispose:101`, `__aenter__:106`, `__aexit__:109` |

## الاعتماديات المحلية المباشرة

- `packages/config/__init__.py`
- `packages/database/engine.py`
- `packages/database/health.py`
- `packages/database/session.py`

## الواردات المصرح بها

- `logging` (السطر 3)
- `collections.abc` (السطر 4)
- `contextlib` (السطر 5)
- `types` (السطر 6)
- `typing` (السطر 7)
- `sqlalchemy.ext.asyncio` (السطر 9)
- `packages.config` (السطر 11)
- `packages.database.engine` (السطر 12)
- `packages.database.health` (السطر 13)
- `packages.database.session` (السطر 14)

التحليل ساكن: يشمل الواردات داخل الدوال وشروط TYPE_CHECKING؛ لا يثبت أن كل مسار ينفذ في وقت التشغيل.

SHA-256: `c5bfb7f862b6239f98c4257d6e398439c675d3685a0922aa84823827be0bdeb6`.
