# `apps/agent/collectors/syslog.py`

ملف Python: 712 سطراً. الوحدة: `apps.agent.collectors.syslog`.

وصف المصدر الأصلي:

> Syslog receiver: RFC 5424 and RFC 3164 messages over UDP and TCP.

## التعريفات

| التعريف | النوع | السطر | الطرق |
|---|---|---:|---|
| `SyslogMessage` | ClassDef | 137 | — |
| `parse_syslog` | FunctionDef | 153 | — |
| `_withheld` | FunctionDef | 206 | — |
| `_nil` | FunctionDef | 218 | — |
| `_iso_timestamp` | FunctionDef | 222 | — |
| `_ip` | FunctionDef | 232 | — |
| `SyslogMapper` | ClassDef | 244 | `__init__:247`, `to_events:263`, `_host_id:317`, `_authentication:322`, `_remember:399`, `_note_failure:406`, `_session:417`, `_auth:459` |
| `_UdpProtocol` | ClassDef | 506 | `__init__:507`, `datagram_received:510` |
| `SyslogReceiver` | ClassDef | 514 | `__init__:519`, `backlog:546`, `allowed:550`, `received:557`, `_update_room:593`, `_refuse:606`, `run:615`, `flush:655`, `_tcp_client:668` |
| `_read_frame` | AsyncFunctionDef | 696 | — |
| `_endpoint` | FunctionDef | 711 | — |

## الاعتماديات المحلية المباشرة

- `apps/agent/collectors/base.py`
- `apps/agent/collectors/sessions.py`
- `packages/events/canonical/__init__.py`
- `packages/events/canonical/v1.py`
- `packages/observability/__init__.py`

## الواردات المصرح بها

- `asyncio` (السطر 28)
- `contextlib` (السطر 29)
- `ipaddress` (السطر 30)
- `logging` (السطر 31)
- `re` (السطر 32)
- `collections` (السطر 33)
- `collections.abc` (السطر 34)
- `dataclasses` (السطر 35)
- `datetime` (السطر 36)
- `typing` (السطر 37)
- `uuid` (السطر 38)
- `pydantic` (السطر 40)
- `apps.agent.collectors.base` (السطر 42)
- `apps.agent.collectors.sessions` (السطر 43)
- `packages.events.canonical` (السطر 44)
- `packages.events.canonical.v1` (السطر 52)
- `packages.observability` (السطر 53)

التحليل ساكن: يشمل الواردات داخل الدوال وشروط TYPE_CHECKING؛ لا يثبت أن كل مسار ينفذ في وقت التشغيل.

SHA-256: `32e30de9ab577f25cfc485e6f2d4aabbbcee0d240b83ce7a33bcd97b83d25929`.
