# `tests/unit/events/test_envelope.py`

ملف Python: 136 سطراً. الوحدة: `tests.unit.events.test_envelope`.

وصف المصدر الأصلي:

> Event envelope defaults, validation and JSON round trip.

## التعريفات

| التعريف | النوع | السطر | الطرق |
|---|---|---:|---|
| `_envelope` | FunctionDef | 14 | — |
| `test_defaults_are_generated` | FunctionDef | 25 | — |
| `test_generated_identifiers_are_unique` | FunctionDef | 34 | — |
| `test_new_trace_id_format` | FunctionDef | 41 | — |
| `test_timestamp_is_normalized_to_utc` | FunctionDef | 45 | — |
| `test_json_round_trip_preserves_every_field` | FunctionDef | 54 | — |
| `test_trace_id_is_propagated_when_given` | FunctionDef | 62 | — |
| `test_invalid_envelopes_are_rejected` | FunctionDef | 86 | — |
| `test_required_fields` | FunctionDef | 92 | — |
| `test_envelope_is_immutable` | FunctionDef | 105 | — |
| `test_validation_errors_do_not_echo_payload_values` | FunctionDef | 112 | — |
| `test_trace_id_is_inherited_from_the_log_context` | FunctionDef | 119 | — |
| `test_explicit_trace_id_wins_over_the_log_context` | FunctionDef | 130 | — |

## الاعتماديات المحلية المباشرة

- `packages/events/__init__.py`
- `packages/observability/__init__.py`

## الواردات المصرح بها

- `re` (السطر 3)
- `datetime` (السطر 4)
- `uuid` (السطر 5)
- `pytest` (السطر 7)
- `pydantic` (السطر 8)
- `packages.events` (السطر 10)
- `packages.observability` (السطر 11)

التحليل ساكن: يشمل الواردات داخل الدوال وشروط TYPE_CHECKING؛ لا يثبت أن كل مسار ينفذ في وقت التشغيل.

SHA-256: `ea834b90a74305ac92fef6c55c6f084fc659827d756720d6173496d12dc5942c`.
