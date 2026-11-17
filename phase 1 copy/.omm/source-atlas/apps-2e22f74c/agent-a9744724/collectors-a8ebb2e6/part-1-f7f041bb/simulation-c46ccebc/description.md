# `apps/agent/collectors/simulation.py`

ملف Python: 246 سطراً. الوحدة: `apps.agent.collectors.simulation`.

وصف المصدر الأصلي:

> Synthetic telemetry for development: authentication events and network flows.

## التعريفات

| التعريف | النوع | السطر | الطرق |
|---|---|---:|---|
| `_address` | FunctionDef | 58 | — |
| `_ephemeral_port` | FunctionDef | 62 | — |
| `_metadata` | FunctionDef | 66 | — |
| `_RateLimitedSimulator` | ClassDef | 70 | `__init__:75`, `run:92`, `generate:103` |
| `AuthEventSimulator` | ClassDef | 108 | `generate:113`, `_one:117` |
| `NetworkFlowSimulator` | ClassDef | 162 | `generate:167`, `_one:171` |

## الاعتماديات المحلية المباشرة

- `apps/agent/collectors/base.py`
- `packages/events/canonical/__init__.py`

## الواردات المصرح بها

- `asyncio` (السطر 17)
- `random` (السطر 18)
- `collections.abc` (السطر 19)
- `datetime` (السطر 20)
- `ipaddress` (السطر 21)
- `typing` (السطر 22)
- `pydantic` (السطر 24)
- `apps.agent.collectors.base` (السطر 26)
- `packages.events.canonical` (السطر 27)

التحليل ساكن: يشمل الواردات داخل الدوال وشروط TYPE_CHECKING؛ لا يثبت أن كل مسار ينفذ في وقت التشغيل.

SHA-256: `8bd2f10f61cac033ad42c9f72da0580daf157feed77846d61dbbd65f385f3ec4`.
