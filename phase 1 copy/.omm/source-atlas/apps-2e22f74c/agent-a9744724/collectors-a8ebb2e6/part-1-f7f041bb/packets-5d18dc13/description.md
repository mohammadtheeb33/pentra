# `apps/agent/collectors/packets.py`

ملف Python: 330 سطراً. الوحدة: `apps.agent.collectors.packets`.

وصف المصدر الأصلي:

> Packet header metadata from PCAP/PCAPNG files and live captures, via Scapy.

## التعريفات

| التعريف | النوع | السطر | الطرق |
|---|---|---:|---|
| `CaptureFileError` | ClassDef | 41 | — |
| `PacketMeta` | ClassDef | 46 | — |
| `ReadStats` | ClassDef | 66 | — |
| `scapy_namespace` | FunctionDef | 79 | — |
| `_SharedLayerFilter` | ClassDef | 124 | `__init__:131`, `users:136`, `acquire:140`, `release:147` |
| `header_only_dissection` | FunctionDef | 159 | — |
| `read_packets` | FunctionDef | 169 | — |
| `packet_metadata` | FunctionDef | 215 | — |
| `_ipv4` | FunctionDef | 230 | — |
| `_ipv6` | FunctionDef | 272 | — |
| `_transport` | FunctionDef | 302 | — |
| `_link_announces_ip` | FunctionDef | 318 | — |

## الاعتماديات المحلية المباشرة

لا توجد واردات محلية مباشرة محلولة.

## الواردات المصرح بها

- `functools` (السطر 10)
- `logging` (السطر 11)
- `threading` (السطر 12)
- `collections.abc` (السطر 13)
- `contextlib` (السطر 14)
- `dataclasses` (السطر 15)
- `pathlib` (السطر 16)
- `types` (السطر 17)
- `typing` (السطر 18)
- `scapy.config` (السطر 83)
- `scapy.error` (السطر 84)
- `scapy.layers` (السطر 85)
- `scapy.layers.inet` (السطر 86)
- `scapy.layers.l2` (السطر 87)
- `scapy.packet` (السطر 88)
- `scapy.utils` (السطر 89)

التحليل ساكن: يشمل الواردات داخل الدوال وشروط TYPE_CHECKING؛ لا يثبت أن كل مسار ينفذ في وقت التشغيل.

SHA-256: `87099d8e7adf42d34482e87791d92d7b1253937a41b0b7031baa13d5b521ada4`.
