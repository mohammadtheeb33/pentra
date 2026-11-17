# `apps/agent/collectors/netflow.py`

ملف Python: 447 سطراً. الوحدة: `apps.agent.collectors.netflow`.

وصف المصدر الأصلي:

> NetFlow v5/v9 and IPFIX from authorized exporters, decoded by GoFlow2 → ``network.flow``.

## التعريفات

| التعريف | النوع | السطر | الطرق |
|---|---|---:|---|
| `InvalidFlowRecordError` | ClassDef | 71 | `__init__:74` |
| `FlowRecord` | ClassDef | 80 | — |
| `_uint` | FunctionDef | 91 | — |
| `parse_line` | FunctionDef | 99 | — |
| `_address` | FunctionDef | 131 | — |
| `_protocol` | FunctionDef | 138 | — |
| `flow_times` | FunctionDef | 148 | `side:159` |
| `_sampling` | FunctionDef | 179 | — |
| `flow_record_event` | FunctionDef | 189 | — |
| `FlowRecordConverter` | ClassDef | 300 | `__init__:303`, `convert:309` |
| `NetflowRecordsFileCollector` | ClassDef | 336 | `__init__:341`, `run:355`, `poll:361` |
| `GoFlow2ProcessCollector` | ClassDef | 380 | `__init__:385`, `command:398`, `run:412` |

## الاعتماديات المحلية المباشرة

- `apps/agent/collectors/base.py`
- `apps/agent/collectors/flows.py`
- `apps/agent/collectors/tail.py`
- `packages/events/canonical/__init__.py`

## الواردات المصرح بها

- `asyncio` (السطر 21)
- `ipaddress` (السطر 22)
- `json` (السطر 23)
- `logging` (السطر 24)
- `collections` (السطر 25)
- `collections.abc` (السطر 26)
- `dataclasses` (السطر 27)
- `pathlib` (السطر 28)
- `typing` (السطر 29)
- `uuid` (السطر 30)
- `pydantic` (السطر 32)
- `apps.agent.collectors.base` (السطر 34)
- `apps.agent.collectors.flows` (السطر 35)
- `apps.agent.collectors.tail` (السطر 43)
- `packages.events.canonical` (السطر 44)

التحليل ساكن: يشمل الواردات داخل الدوال وشروط TYPE_CHECKING؛ لا يثبت أن كل مسار ينفذ في وقت التشغيل.

SHA-256: `ec8e6270679904c4f7f535c4b58104c07c4dc3109566f87fbc19255605cbfff3`.
