# `tests/unit/events/canonical/test_codec.py`

ملف Python: 194 سطراً. الوحدة: `tests.unit.events.canonical.test_codec`.

وصف المصدر الأصلي:

> Parsing, JSON serialization, versioning and envelope mapping.

## التعريفات

| التعريف | النوع | السطر | الطرق |
|---|---|---:|---|
| `test_versions` | FunctionDef | 37 | — |
| `test_parse_selects_the_model_by_category` | FunctionDef | 44 | — |
| `test_json_round_trip_is_lossless` | FunctionDef | 58 | — |
| `test_serialized_form` | FunctionDef | 64 | — |
| `test_non_ascii_text_is_kept_as_utf8` | FunctionDef | 82 | — |
| `test_unknown_schema_versions_are_rejected_with_the_supported_list` | FunctionDef | 89 | — |
| `test_malformed_schema_versions_are_rejected` | FunctionDef | 95 | — |
| `test_missing_schema_version_is_rejected` | FunctionDef | 100 | — |
| `test_unknown_or_missing_category_is_rejected` | FunctionDef | 112 | — |
| `test_non_object_json_is_rejected` | FunctionDef | 118 | — |
| `test_oversized_events_are_rejected_before_parsing` | FunctionDef | 123 | — |
| `test_errors_name_fields_but_never_echo_values` | FunctionDef | 130 | — |
| `test_envelope_round_trip` | FunctionDef | 144 | — |
| `test_envelope_survives_the_kafka_wire_format` | FunctionDef | 159 | — |
| `test_envelope_disagreeing_with_its_payload_is_rejected` | FunctionDef | 176 | — |
| `test_envelope_with_invalid_payload_is_rejected` | FunctionDef | 185 | — |

## الاعتماديات المحلية المباشرة

- `packages/events/__init__.py`
- `packages/events/canonical/__init__.py`
- `packages/events/canonical/v1.py`
- `packages/kafka/__init__.py`
- `tests/unit/events/canonical/samples.py`

## الواردات المصرح بها

- `json` (السطر 3)
- `typing` (السطر 4)
- `pytest` (السطر 6)
- `packages.events` (السطر 8)
- `packages.events.canonical` (السطر 9)
- `packages.events.canonical.v1` (السطر 24)
- `packages.kafka` (السطر 25)
- `tests.unit.events.canonical.samples` (السطر 26)

التحليل ساكن: يشمل الواردات داخل الدوال وشروط TYPE_CHECKING؛ لا يثبت أن كل مسار ينفذ في وقت التشغيل.

SHA-256: `eb90545ca3973f456dbaf0c71bf887096d3a354bceef83b18a53a78957c117d3`.
