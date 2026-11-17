# `apps/agent/collectors/pcap.py`

ملف Python: 152 سطراً. الوحدة: `apps.agent.collectors.pcap`.

وصف المصدر الأصلي:

> Offline PCAP/PCAPNG files → bidirectional flows → ``network.flow`` events.

## التعريفات

| التعريف | النوع | السطر | الطرق |
|---|---|---:|---|
| `PcapFileCollector` | ClassDef | 31 | `__init__:36`, `run:56`, `process_all:62`, `_process_if_changed:69`, `_read_file:106` |

## الاعتماديات المحلية المباشرة

- `apps/agent/collectors/base.py`
- `apps/agent/collectors/flows.py`
- `apps/agent/collectors/packets.py`
- `packages/events/canonical/__init__.py`

## الواردات المصرح بها

- `asyncio` (السطر 10)
- `logging` (السطر 11)
- `os` (السطر 12)
- `collections.abc` (السطر 13)
- `pathlib` (السطر 14)
- `typing` (السطر 15)
- `apps.agent.collectors.base` (السطر 17)
- `apps.agent.collectors.flows` (السطر 18)
- `apps.agent.collectors.packets` (السطر 19)
- `packages.events.canonical` (السطر 20)

التحليل ساكن: يشمل الواردات داخل الدوال وشروط TYPE_CHECKING؛ لا يثبت أن كل مسار ينفذ في وقت التشغيل.

SHA-256: `2ccd256f99ea5ca5cd1fbecdeb42b5eb7491d7f93c6116c0ac3eae5dbcdc6f9a`.
