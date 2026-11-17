# `packages/events/canonical/v1.py`

ملف Python: 453 سطراً. الوحدة: `packages.events.canonical.v1`.

وصف المصدر الأصلي:

> Canonical ADIS security event schema, version 1.

## التعريفات

| التعريف | النوع | السطر | الطرق |
|---|---|---:|---|
| `EventCategory` | ClassDef | 93 | — |
| `SeverityHint` | ClassDef | 103 | — |
| `NetworkProtocol` | ClassDef | 113 | — |
| `AuthMethod` | ClassDef | 144 | — |
| `AuthFailureReason` | ClassDef | 161 | — |
| `_protocol` | FunctionDef | 174 | — |
| `_utc_now` | FunctionDef | 184 | — |
| `_inherited_or_new_trace_id` | FunctionDef | 188 | — |
| `_CanonicalModel` | ClassDef | 220 | — |
| `CanonicalEvent` | ClassDef | 226 | `_normalize_severity:268`, `_reject_all_zero_trace_id:273`, `_event_type_matches_category:279` |
| `NetworkContext` | ClassDef | 290 | `_normalize_protocol:305`, `_ports_only_for_port_protocols:309` |
| `AuthenticationContext` | ClassDef | 319 | `_normalize_vocabulary:333`, `_failure_reason_only_on_failure:337` |
| `ProcessContext` | ClassDef | 345 | `_derive_process_name:359` |
| `_MetadataField` | ClassDef | 369 | — |
| `SystemEvent` | ClassDef | 378 | — |
| `AuthenticationEvent` | ClassDef | 386 | — |
| `NetworkFlowEvent` | ClassDef | 394 | `_complete_flow:405` |
| `ProcessEvent` | ClassDef | 417 | — |
| `SecurityEvent` | ClassDef | 429 | — |

## الاعتماديات المحلية المباشرة

- `packages/events/envelope.py`
- `packages/events/validation.py`
- `packages/observability/context.py`
- `packages/observability/redaction.py`

## الواردات المصرح بها

- `datetime` (السطر 16)
- `enum` (السطر 17)
- `ipaddress` (السطر 18)
- `typing` (السطر 19)
- `uuid` (السطر 20)
- `pydantic` (السطر 22)
- `pydantic_core` (السطر 34)
- `packages.events.envelope` (السطر 36)
- `packages.events.validation` (السطر 37)
- `packages.observability.context` (السطر 45)
- `packages.observability.redaction` (السطر 46)

التحليل ساكن: يشمل الواردات داخل الدوال وشروط TYPE_CHECKING؛ لا يثبت أن كل مسار ينفذ في وقت التشغيل.

SHA-256: `053690e794b5d6cfd2dc2030dbe78bc340ccbfb9086d1f08b1dfd7e8c2c81762`.
