# `tests/e2e/phase1/generator.py`

ملف Python: 248 سطراً. الوحدة: `tests.e2e.phase1.generator`.

وصف المصدر الأصلي:

> Synthetic telemetry for the verification: system, authentication and network events.

## التعريفات

| التعريف | النوع | السطر | الطرق |
|---|---|---:|---|
| `GeneratedEvent` | ClassDef | 31 | — |
| `InvalidEvent` | ClassDef | 41 | — |
| `PoisonRecord` | ClassDef | 51 | — |
| `utc_now` | FunctionDef | 64 | — |
| `TelemetryGenerator` | ClassDef | 69 | `__init__:72`, `events:77`, `event:81`, `invalid_events:92`, `poison_records:122`, `_base:162`, `_system:178`, `_authentication:188`, `_network:206`, `_address:221`, `_envelope:225`, `_marker_text:237`, `_without:242` |
| `batch_body` | FunctionDef | 246 | — |

## الاعتماديات المحلية المباشرة

- `packages/events/__init__.py`
- `packages/events/canonical/__init__.py`
- `packages/kafka/__init__.py`

## الواردات المصرح بها

- `json` (السطر 8)
- `random` (السطر 9)
- `collections.abc` (السطر 10)
- `dataclasses` (السطر 11)
- `datetime` (السطر 12)
- `typing` (السطر 13)
- `uuid` (السطر 14)
- `packages.events` (السطر 16)
- `packages.events.canonical` (السطر 17)
- `packages.kafka` (السطر 18)

التحليل ساكن: يشمل الواردات داخل الدوال وشروط TYPE_CHECKING؛ لا يثبت أن كل مسار ينفذ في وقت التشغيل.

SHA-256: `1940e84bd98f00f5c196545a5e68e317ca0bac0e263dc9e96ce6068e7e2e07d8`.
