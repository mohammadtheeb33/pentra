# `tests/unit/agent/test_collector_settings.py`

ملف Python: 125 سطراً. الوحدة: `tests.unit.agent.test_collector_settings`.

وصف المصدر الأصلي:

> Collector settings: safeguards, parsing helpers and which collectors the agent builds.

## التعريفات

| التعريف | النوع | السطر | الطرق |
|---|---|---:|---|
| `test_listen_addresses_name_one_interface` | FunctionDef | 21 | — |
| `test_exporters_and_networks_are_parsed` | FunctionDef | 29 | — |
| `test_live_capture_needs_explicit_authorization` | FunctionDef | 39 | — |
| `test_promiscuous_capture_needs_lab_networks` | FunctionDef | 44 | — |
| `test_non_loopback_listeners_need_explicit_approval` | FunctionDef | 54 | — |
| `test_flow_collection_needs_listed_exporters` | FunctionDef | 63 | — |
| `test_malformed_values_are_refused` | FunctionDef | 78 | — |
| `test_no_collector_is_enabled_by_default` | FunctionDef | 83 | — |
| `test_every_collector_can_be_enabled` | FunctionDef | 87 | — |
| `test_windows_collectors_are_built_on_windows` | FunctionDef | 115 | — |

## الاعتماديات المحلية المباشرة

- `apps/agent/agent.py`
- `apps/agent/collectors/__init__.py`
- `packages/config/__init__.py`
- `tests/unit/agent/fakes.py`

## الواردات المصرح بها

- `pathlib` (السطر 3)
- `pytest` (السطر 5)
- `pydantic` (السطر 6)
- `apps.agent.agent` (السطر 8)
- `apps.agent.collectors` (السطر 9)
- `packages.config` (السطر 17)
- `tests.unit.agent.fakes` (السطر 18)

التحليل ساكن: يشمل الواردات داخل الدوال وشروط TYPE_CHECKING؛ لا يثبت أن كل مسار ينفذ في وقت التشغيل.

SHA-256: `d55a018415bd65d8a994d45e07a66463238e58362071d10fe2d4df8d2782747c`.
