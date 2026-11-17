# `tests/unit/agent/test_contract.py`

ملف Python: 108 سطراً. الوحدة: `tests.unit.agent.test_contract`.

وصف المصدر الأصلي:

> The agent against the real ingestion API application (in-process, no network).

## التعريفات

| التعريف | النوع | السطر | الطرق |
|---|---|---:|---|
| `_agent_with_api` | AsyncFunctionDef | 23 | — |
| `test_agent_registers_and_delivers_simulated_telemetry` | AsyncFunctionDef | 37 | — |
| `test_log_lines_reach_the_api` | AsyncFunctionDef | 59 | — |
| `test_wrong_token_keeps_events_buffered` | AsyncFunctionDef | 73 | — |
| `test_server_side_rejections_are_quarantined` | AsyncFunctionDef | 94 | — |

## الاعتماديات المحلية المباشرة

- `apps/agent/agent.py`
- `apps/agent/registration.py`
- `apps/api/app.py`
- `packages/events/canonical/__init__.py`
- `tests/unit/agent/fakes.py`
- `tests/unit/api/fakes.py`

## الواردات المصرح بها

- `asyncio` (السطر 7)
- `collections.abc` (السطر 8)
- `contextlib` (السطر 9)
- `pathlib` (السطر 10)
- `httpx2` (السطر 12)
- `apps.agent.agent` (السطر 14)
- `apps.agent.registration` (السطر 15)
- `apps.api.app` (السطر 16)
- `packages.events.canonical` (السطر 17)
- `tests.unit.agent.fakes` (السطر 18)
- `tests.unit.api.fakes` (السطر 19)

التحليل ساكن: يشمل الواردات داخل الدوال وشروط TYPE_CHECKING؛ لا يثبت أن كل مسار ينفذ في وقت التشغيل.

SHA-256: `49e7a51c375bf1e2c57acd1d801737b41295710f6277113983fda59332708ba2`.
