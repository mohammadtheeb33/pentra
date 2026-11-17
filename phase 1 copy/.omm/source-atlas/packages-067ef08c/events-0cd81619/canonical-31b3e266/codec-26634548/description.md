# `packages/events/canonical/codec.py`

ملف Python: 162 سطراً. الوحدة: `packages.events.canonical.codec`.

وصف المصدر الأصلي:

> Parsing, JSON serialization, envelope mapping and JSON Schema of canonical events.

## التعريفات

| التعريف | النوع | السطر | الطرق |
|---|---|---:|---|
| `CanonicalEventError` | ClassDef | 30 | `__init__:37`, `from_validation_error:43` |
| `UnsupportedSchemaVersionError` | ClassDef | 54 | — |
| `parse_canonical_event` | FunctionDef | 58 | — |
| `serialize_canonical_event` | FunctionDef | 87 | — |
| `to_envelope` | FunctionDef | 92 | — |
| `from_envelope` | FunctionDef | 109 | — |
| `canonical_event_json_schema` | FunctionDef | 134 | — |
| `_adapter_for` | FunctionDef | 147 | — |
| `_major` | FunctionDef | 161 | — |

## الاعتماديات المحلية المباشرة

- `packages/events/canonical/__init__.py`
- `packages/events/canonical/v1.py`
- `packages/events/envelope.py`

## الواردات المصرح بها

- `re` (السطر 3)
- `collections.abc` (السطر 4)
- `typing` (السطر 5)
- `pydantic` (السطر 7)
- `pydantic_core` (السطر 8)
- `packages.events.canonical` (السطر 10)
- `packages.events.envelope` (السطر 11)

التحليل ساكن: يشمل الواردات داخل الدوال وشروط TYPE_CHECKING؛ لا يثبت أن كل مسار ينفذ في وقت التشغيل.

SHA-256: `5bd77531d20f7c092eedb02263df169958b25bcb74ecd5778bde77d53f050df3`.
