# `apps/agent/collectors/windows_auth.py`

ملف Python: 375 سطراً. الوحدة: `apps.agent.collectors.windows_auth`.

وصف المصدر الأصلي:

> Windows Security log: logons, logoffs and session vectors (authentication, user behavior).

## التعريفات

| التعريف | النوع | السطر | الطرق |
|---|---|---:|---|
| `recorded` | FunctionDef | 118 | — |
| `account_name` | FunctionDef | 126 | — |
| `account_matches` | FunctionDef | 134 | — |
| `same_computer` | FunctionDef | 142 | — |
| `_int` | FunctionDef | 147 | — |
| `_ip` | FunctionDef | 157 | — |
| `_status` | FunctionDef | 170 | — |
| `AuthenticationMapper` | ClassDef | 175 | `__init__:178`, `channels:196`, `event_ids:200`, `select:204`, `to_events:220`, `_authentication:230`, `_session:310` |
| `_derived_id` | FunctionDef | 365 | — |
| `_primary_account` | FunctionDef | 369 | — |

## الاعتماديات المحلية المباشرة

- `apps/agent/collectors/base.py`
- `apps/agent/collectors/sessions.py`
- `apps/agent/collectors/windows_events.py`
- `packages/events/canonical/__init__.py`

## الواردات المصرح بها

- `ipaddress` (السطر 26)
- `logging` (السطر 27)
- `datetime` (السطر 28)
- `fnmatch` (السطر 29)
- `typing` (السطر 30)
- `uuid` (السطر 31)
- `pydantic` (السطر 33)
- `apps.agent.collectors.base` (السطر 35)
- `apps.agent.collectors.sessions` (السطر 36)
- `apps.agent.collectors.windows_events` (السطر 37)
- `packages.events.canonical` (السطر 45)

التحليل ساكن: يشمل الواردات داخل الدوال وشروط TYPE_CHECKING؛ لا يثبت أن كل مسار ينفذ في وقت التشغيل.

SHA-256: `c546bd26d466a9540b2fe810b6234b6bcae77106ba8de30e02fc7de926f09cc2`.
