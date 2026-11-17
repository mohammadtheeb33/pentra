# `apps/agent/collectors/syscalls.py`

ملف Python: 503 سطراً. الوحدة: `apps.agent.collectors.syscalls`.

وصف المصدر الأصلي:

> System calls from auditd and eBPF, aggregated into per-process call sequences.

## التعريفات

| التعريف | النوع | السطر | الطرق |
|---|---|---:|---|
| `SyscallRecord` | ClassDef | 98 | — |
| `UnreadableRecordError` | ClassDef | 115 | — |
| `_value` | FunctionDef | 123 | — |
| `_int` | FunctionDef | 134 | — |
| `parse_audit_line` | FunctionDef | 144 | — |
| `parse_ebpf_line` | FunctionDef | 179 | — |
| `OpenSequence` | ClassDef | 229 | — |
| `SequenceAggregator` | ClassDef | 241 | `__init__:244`, `oldest_offset:250`, `add:254`, `expire:283`, `flush:292` |
| `_utc` | FunctionDef | 299 | — |
| `_process_name` | FunctionDef | 304 | — |
| `SyscallMapper` | ClassDef | 310 | `__init__:313`, `started:321`, `sequence:341`, `_event:369` |
| `SyscallFileCollector` | ClassDef | 398 | `__init__:401`, `name:428`, `run:432`, `poll:438`, `_started:474`, `_report_unreadable:482`, `_sequences:496` |

## الاعتماديات المحلية المباشرة

- `apps/agent/collectors/base.py`
- `apps/agent/collectors/tail.py`
- `packages/events/canonical/__init__.py`

## الواردات المصرح بها

- `asyncio` (السطر 21)
- `json` (السطر 22)
- `logging` (السطر 23)
- `re` (السطر 24)
- `time` (السطر 25)
- `collections` (السطر 26)
- `collections.abc` (السطر 27)
- `dataclasses` (السطر 28)
- `datetime` (السطر 29)
- `pathlib` (السطر 30)
- `typing` (السطر 31)
- `uuid` (السطر 32)
- `pydantic` (السطر 34)
- `apps.agent.collectors.base` (السطر 36)
- `apps.agent.collectors.tail` (السطر 37)
- `packages.events.canonical` (السطر 38)

التحليل ساكن: يشمل الواردات داخل الدوال وشروط TYPE_CHECKING؛ لا يثبت أن كل مسار ينفذ في وقت التشغيل.

SHA-256: `7de53c328b24ebd7c771b252c9bad0ac06904f091d4116dd029c565a3e619e64`.
