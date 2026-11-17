# `apps/agent/registration.py`

ملف Python: 129 سطراً. الوحدة: `apps.agent.registration`.

وصف المصدر الأصلي:

> Agent registration.

## التعريفات

| التعريف | النوع | السطر | الطرق |
|---|---|---:|---|
| `RegistrationError` | ClassDef | 35 | — |
| `registration_event` | FunctionDef | 39 | — |
| `_first_registered` | AsyncFunctionDef | 58 | — |
| `register` | AsyncFunctionDef | 73 | — |

## الاعتماديات المحلية المباشرة

- `apps/agent/backoff.py`
- `apps/agent/client.py`
- `apps/agent/identity.py`
- `apps/agent/spool.py`
- `packages/events/agents.py`
- `packages/events/canonical/__init__.py`

## الواردات المصرح بها

- `asyncio` (السطر 12)
- `hashlib` (السطر 13)
- `json` (السطر 14)
- `logging` (السطر 15)
- `dataclasses` (السطر 16)
- `datetime` (السطر 17)
- `typing` (السطر 18)
- `uuid` (السطر 19)
- `apps.agent.backoff` (السطر 21)
- `apps.agent.client` (السطر 22)
- `apps.agent.identity` (السطر 23)
- `apps.agent.spool` (السطر 24)
- `packages.events.agents` (السطر 25)
- `packages.events.canonical` (السطر 26)

التحليل ساكن: يشمل الواردات داخل الدوال وشروط TYPE_CHECKING؛ لا يثبت أن كل مسار ينفذ في وقت التشغيل.

SHA-256: `ea44294eb96be24c4a1dadf144666043897cd527952a3cce5e400205da906621`.
