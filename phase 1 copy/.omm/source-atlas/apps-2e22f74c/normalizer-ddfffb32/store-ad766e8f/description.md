# `apps/normalizer/store.py`

ملف Python: 83 سطراً. الوحدة: `apps.normalizer.store`.

وصف المصدر الأصلي:

> Units of work over the event store (Supabase PostgreSQL).

## التعريفات

| التعريف | النوع | السطر | الطرق |
|---|---|---:|---|
| `EventWriter` | ClassDef | 21 | `store_events_batch:24`, `find_payloads:28`, `register_agents:32`, `touch_agents:36` |
| `EventStore` | ClassDef | 41 | `unit_of_work:44` |
| `DatabaseWriter` | ClassDef | 49 | `__init__:52`, `store_events_batch:56`, `find_payloads:60`, `register_agents:64`, `touch_agents:68` |
| `DatabaseEventStore` | ClassDef | 73 | `__init__:76`, `unit_of_work:80` |

## الاعتماديات المحلية المباشرة

- `packages/database/__init__.py`
- `packages/database/repositories/__init__.py`
- `packages/events/canonical/__init__.py`

## الواردات المصرح بها

- `collections.abc` (السطر 3)
- `contextlib` (السطر 4)
- `datetime` (السطر 5)
- `typing` (السطر 6)
- `uuid` (السطر 7)
- `sqlalchemy.ext.asyncio` (السطر 9)
- `packages.database` (السطر 11)
- `packages.database.repositories` (السطر 12)
- `packages.events.canonical` (السطر 18)

التحليل ساكن: يشمل الواردات داخل الدوال وشروط TYPE_CHECKING؛ لا يثبت أن كل مسار ينفذ في وقت التشغيل.

SHA-256: `cc9dadecae644ce7b8c665b9df86cf4034a8cd0f0128b48b0a6e0737b754397b`.
