# `tests/unit/agent/test_agent.py`

ملف Python: 299 سطراً. الوحدة: `tests.unit.agent.test_agent`.

وصف المصدر الأصلي:

> Registration and the agent runtime (collectors, spool, batcher) with a scripted server.

## التعريفات

| التعريف | النوع | السطر | الطرق |
|---|---|---:|---|
| `_backoff` | FunctionDef | 41 | — |
| `test_registration_event_describes_the_agent` | FunctionDef | 48 | — |
| `test_registration_event_id_is_stable_until_the_identity_changes` | FunctionDef | 60 | — |
| `test_registration_retries_until_acknowledged` | AsyncFunctionDef | 69 | — |
| `test_restart_resends_the_identical_registration` | AsyncFunctionDef | 85 | — |
| `test_registration_stops_when_asked` | AsyncFunctionDef | 98 | — |
| `test_permanent_registration_rejection_is_an_error` | AsyncFunctionDef | 113 | — |
| `OneShotCollector` | ClassDef | 125 | `__init__:130`, `run:133` |
| `CrashingCollector` | ClassDef | 138 | `__init__:143`, `run:147` |
| `_agent` | FunctionDef | 155 | — |
| `test_agent_registers_then_delivers_collected_events` | AsyncFunctionDef | 172 | — |
| `_HostIdRecorder` | ClassDef | 186 | `__init__:189`, `emit:193` |
| `test_agent_logs_carry_the_host_id` | AsyncFunctionDef | 197 | — |
| `test_events_are_buffered_while_the_server_is_unreachable` | AsyncFunctionDef | 217 | `all_spooled:222` |
| `test_failed_collectors_are_restarted` | AsyncFunctionDef | 234 | — |
| `test_sink_applies_backpressure_instead_of_dropping` | AsyncFunctionDef | 249 | — |
| `test_full_batch_wakes_the_sender` | AsyncFunctionDef | 269 | — |
| `test_collectors_follow_configuration` | FunctionDef | 281 | — |

## الاعتماديات المحلية المباشرة

- `apps/agent/agent.py`
- `apps/agent/backoff.py`
- `apps/agent/batcher.py`
- `apps/agent/client.py`
- `apps/agent/collectors/__init__.py`
- `apps/agent/registration.py`
- `packages/events/canonical/__init__.py`
- `packages/observability/__init__.py`
- `tests/unit/agent/fakes.py`
- `tests/unit/events/canonical/samples.py`

## الواردات المصرح بها

- `asyncio` (السطر 3)
- `json` (السطر 4)
- `logging` (السطر 5)
- `collections.abc` (السطر 6)
- `pathlib` (السطر 7)
- `pytest` (السطر 9)
- `apps.agent.agent` (السطر 11)
- `apps.agent.backoff` (السطر 12)
- `apps.agent.batcher` (السطر 13)
- `apps.agent.client` (السطر 14)
- `apps.agent.collectors` (السطر 15)
- `apps.agent.registration` (السطر 22)
- `packages.events.canonical` (السطر 29)
- `packages.observability` (السطر 30)
- `tests.unit.agent.fakes` (السطر 31)
- `tests.unit.events.canonical.samples` (السطر 38)

التحليل ساكن: يشمل الواردات داخل الدوال وشروط TYPE_CHECKING؛ لا يثبت أن كل مسار ينفذ في وقت التشغيل.

SHA-256: `f847059337c0d66ba973570c2cc160f73277c08ee76fba3e15331ae5e347392a`.
