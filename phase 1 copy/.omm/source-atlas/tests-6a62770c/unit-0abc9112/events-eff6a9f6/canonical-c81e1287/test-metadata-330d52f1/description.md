# `tests/unit/events/canonical/test_metadata.py`

ملف Python: 178 سطراً. الوحدة: `tests.unit.events.canonical.test_metadata`.

وصف المصدر الأصلي:

> Vendor metadata: preserved losslessly when JSON-safe, bounded, credentials redacted.

## التعريفات

| التعريف | النوع | السطر | الطرق |
|---|---|---:|---|
| `Color` | ClassDef | 22 | — |
| `_metadata` | FunctionDef | 28 | — |
| `_nested` | FunctionDef | 32 | — |
| `test_unknown_vendor_data_survives_a_json_round_trip` | FunctionDef | 39 | — |
| `test_python_values_are_converted_to_json` | FunctionDef | 57 | — |
| `test_unsafe_metadata_is_rejected` | FunctionDef | 97 | — |
| `test_limits_are_inclusive` | FunctionDef | 102 | — |
| `test_unstorable_characters_are_replaced_in_keys_and_values` | FunctionDef | 109 | — |
| `test_credential_keys_are_redacted_at_any_depth` | FunctionDef | 135 | — |
| `test_security_relevant_lookalikes_are_preserved` | FunctionDef | 155 | — |
| `test_metadata_cannot_shadow_canonical_fields` | FunctionDef | 159 | — |
| `test_metadata_is_serialized_last` | FunctionDef | 169 | — |
| `test_aware_datetime_metadata_is_normalized_to_utc_z` | FunctionDef | 177 | — |

## الاعتماديات المحلية المباشرة

- `packages/events/canonical/__init__.py`
- `packages/events/canonical/v1.py`
- `packages/observability/__init__.py`
- `tests/unit/events/canonical/samples.py`

## الواردات المصرح بها

- `json` (السطر 3)
- `datetime` (السطر 4)
- `enum` (السطر 5)
- `ipaddress` (السطر 6)
- `uuid` (السطر 7)
- `pytest` (السطر 9)
- `pydantic` (السطر 10)
- `packages.events.canonical` (السطر 12)
- `packages.events.canonical.v1` (السطر 13)
- `packages.observability` (السطر 18)
- `tests.unit.events.canonical.samples` (السطر 19)

التحليل ساكن: يشمل الواردات داخل الدوال وشروط TYPE_CHECKING؛ لا يثبت أن كل مسار ينفذ في وقت التشغيل.

SHA-256: `04e9994ab19c1e67a4c05db9fd1fe44ddbeed4843b2088f6ec10b855105d8855`.
