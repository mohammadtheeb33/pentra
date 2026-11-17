# `apps/agent/collectors/live_capture.py`

ملف Python: 480 سطراً. الوحدة: `apps.agent.collectors.live_capture`.

وصف المصدر الأصلي:

> Live packet capture on one interface → bidirectional flows → ``network.flow`` events.

## التعريفات

| التعريف | النوع | السطر | الطرق |
|---|---|---:|---|
| `CaptureUnavailableError` | ClassDef | 60 | — |
| `InterfaceInfo` | ClassDef | 65 | — |
| `CaptureStats` | ClassDef | 75 | — |
| `_plain_address` | FunctionDef | 86 | — |
| `list_interfaces` | FunctionDef | 93 | — |
| `resolve_interface` | FunctionDef | 114 | — |
| `capture_available` | FunctionDef | 130 | — |
| `build_capture_filter` | FunctionDef | 154 | — |
| `server_endpoint` | FunctionDef | 178 | — |
| `ScapyLiveSource` | ClassDef | 191 | `__init__:194`, `start:213`, `handle_packet:238`, `drain:260`, `stop:269` |
| `_normalize` | FunctionDef | 281 | — |
| `_open_socket` | FunctionDef | 285 | — |
| `_header_only_socket_class` | FunctionDef | 303 | — |
| `LiveCaptureCollector` | ClassDef | 342 | `__init__:347`, `source:372`, `run:391`, `capture:414`, `_ended:457`, `_submit:463` |

## الاعتماديات المحلية المباشرة

- `apps/agent/collectors/base.py`
- `apps/agent/collectors/flows.py`
- `apps/agent/collectors/packets.py`
- `packages/events/canonical/__init__.py`

## الواردات المصرح بها

- `asyncio` (السطر 19)
- `functools` (السطر 20)
- `ipaddress` (السطر 21)
- `logging` (السطر 22)
- `queue` (السطر 23)
- `time` (السطر 24)
- `collections.abc` (السطر 25)
- `dataclasses` (السطر 26)
- `typing` (السطر 27)
- `urllib.parse` (السطر 28)
- `pydantic` (السطر 30)
- `apps.agent.collectors.base` (السطر 32)
- `apps.agent.collectors.flows` (السطر 33)
- `apps.agent.collectors.packets` (السطر 34)
- `packages.events.canonical` (السطر 41)
- `scapy.interfaces` (السطر 44)
- `scapy.arch` (السطر 96)
- `scapy.config` (السطر 97)
- `scapy.arch` (السطر 137)
- `scapy.config` (السطر 138)
- `scapy.arch.libpcap` (السطر 289)
- `scapy.arch.libpcap` (السطر 310)
- `scapy.data` (السطر 311)
- `scapy.arch.libpcap` (السطر 148)
- `scapy.config` (السطر 221)
- `scapy.sendrecv` (السطر 222)

التحليل ساكن: يشمل الواردات داخل الدوال وشروط TYPE_CHECKING؛ لا يثبت أن كل مسار ينفذ في وقت التشغيل.

SHA-256: `fb6e932fa34dbe726e06abec0f74888f1f943933eb38a335e4477c9e78bef365`.
