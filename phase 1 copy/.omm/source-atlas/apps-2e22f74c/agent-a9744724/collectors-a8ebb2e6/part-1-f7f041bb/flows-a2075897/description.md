# `apps/agent/collectors/flows.py`

ملف Python: 293 سطراً. الوحدة: `apps.agent.collectors.flows`.

وصف المصدر الأصلي:

> Aggregate packets into bidirectional 5-tuple flows and map them to ``network.flow`` events.

## التعريفات

| التعريف | النوع | السطر | الطرق |
|---|---|---:|---|
| `FlowKey` | ClassDef | 51 | `reverse:61` |
| `Direction` | ClassDef | 69 | `add:78` |
| `Flow` | ClassDef | 91 | `duration_ns:103`, `add:107` |
| `flow_key` | FunctionDef | 116 | — |
| `FlowAggregator` | ClassDef | 128 | `__init__:131`, `active_flows:139`, `add:143`, `advance:170`, `flush:175`, `_end_idle_flows:183` |
| `iso_utc` | FunctionDef | 194 | — |
| `utc_datetime` | FunctionDef | 199 | — |
| `flow_in_networks` | FunctionDef | 205 | — |
| `_flags` | FunctionDef | 215 | — |
| `_flag_counts` | FunctionDef | 219 | — |
| `flow_event` | FunctionDef | 227 | — |

## الاعتماديات المحلية المباشرة

- `apps/agent/collectors/base.py`
- `apps/agent/collectors/packets.py`
- `packages/events/canonical/__init__.py`

## الواردات المصرح بها

- `ipaddress` (السطر 17)
- `collections` (السطر 18)
- `collections.abc` (السطر 19)
- `dataclasses` (السطر 20)
- `datetime` (السطر 21)
- `typing` (السطر 22)
- `uuid` (السطر 23)
- `pydantic` (السطر 25)
- `apps.agent.collectors.base` (السطر 27)
- `apps.agent.collectors.packets` (السطر 28)
- `packages.events.canonical` (السطر 29)

التحليل ساكن: يشمل الواردات داخل الدوال وشروط TYPE_CHECKING؛ لا يثبت أن كل مسار ينفذ في وقت التشغيل.

SHA-256: `b21340068ea976fa0e4b7ba2f4420959528b5aeff037831e75b3bf36d6c1906d`.
