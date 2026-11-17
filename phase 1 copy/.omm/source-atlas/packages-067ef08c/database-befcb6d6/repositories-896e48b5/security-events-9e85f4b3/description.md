# `packages/database/repositories/security_events.py`

ملف Python: 297 سطراً. الوحدة: `packages.database.repositories.security_events`.

وصف المصدر الأصلي:

> Persistence of canonical security events.

## التعريفات

| التعريف | النوع | السطر | الطرق |
|---|---|---:|---|
| `BatchStoreResult` | ClassDef | 26 | — |
| `EventCursor` | ClassDef | 40 | `after_record:51` |
| `security_event_row` | FunctionDef | 56 | — |
| `SecurityEventRepository` | ClassDef | 83 | `store_event:93`, `store_events_batch:98`, `find_payloads:133`, `find_event:144`, `find_events_by_host:149`, `find_host_history:175`, `find_events_by_time_range:205`, `_registered_agents:239` |
| `_linked_agent` | FunctionDef | 254 | — |
| `_as_uuid` | FunctionDef | 259 | — |
| `_inet` | FunctionDef | 268 | — |
| `_enum_value` | FunctionDef | 277 | — |
| `_position` | FunctionDef | 281 | — |
| `_cursor` | FunctionDef | 285 | — |
| `_check_limit` | FunctionDef | 289 | — |
| `_aware` | FunctionDef | 294 | — |

## الاعتماديات المحلية المباشرة

- `packages/database/ids.py`
- `packages/database/models/__init__.py`
- `packages/database/repository.py`
- `packages/events/canonical/__init__.py`

## الواردات المصرح بها

- `logging` (السطر 3)
- `collections.abc` (السطر 4)
- `dataclasses` (السطر 5)
- `datetime` (السطر 6)
- `ipaddress` (السطر 7)
- `typing` (السطر 8)
- `uuid` (السطر 9)
- `sqlalchemy` (السطر 11)
- `sqlalchemy.dialects.postgresql` (السطر 12)
- `packages.database.ids` (السطر 14)
- `packages.database.models` (السطر 15)
- `packages.database.repository` (السطر 16)
- `packages.events.canonical` (السطر 17)

التحليل ساكن: يشمل الواردات داخل الدوال وشروط TYPE_CHECKING؛ لا يثبت أن كل مسار ينفذ في وقت التشغيل.

SHA-256: `5a730c933e73705b39bf35488372577d3d0d0b7e2120ea59568128c68d390a1a`.
