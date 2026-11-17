# `tests/unit/normalizer/test_normalization.py`

ملف Python: 322 سطراً. الوحدة: `tests.unit.normalizer.test_normalization`.

وصف المصدر الأصلي:

> Normalization rules: timestamps, addresses, ports, protocols, envelope fields, enrichment.

## التعريفات

| التعريف | النوع | السطر | الطرق |
|---|---|---:|---|
| `_context` | FunctionDef | 22 | — |
| `_normalize` | FunctionDef | 33 | — |
| `_flow` | FunctionDef | 40 | — |
| `test_canonical_events_pass_through_unchanged_apart_from_enrichment` | FunctionDef | 47 | — |
| `test_ingestion_metadata_describes_the_record` | FunctionDef | 59 | — |
| `test_producer_supplied_ingestion_metadata_is_replaced` | FunctionDef | 74 | — |
| `test_enrichment_is_left_out_rather_than_losing_a_full_event` | FunctionDef | 83 | — |
| `test_invalid_provenance_headers_are_ignored` | FunctionDef | 95 | — |
| `test_epoch_and_rfc2822_timestamps_become_utc` | FunctionDef | 129 | — |
| `test_fractional_epoch_keeps_microseconds` | FunctionDef | 136 | — |
| `test_nanosecond_epoch_is_truncated_to_microseconds` | FunctionDef | 142 | — |
| `test_received_at_is_normalized_too` | FunctionDef | 148 | — |
| `test_iso_offsets_are_converted_by_the_schema` | FunctionDef | 155 | — |
| `test_implausible_epochs_are_rejected` | FunctionDef | 163 | — |
| `test_timestamps_without_a_zone_are_rejected` | FunctionDef | 169 | — |
| `test_rejections_never_echo_the_value` | FunctionDef | 174 | — |
| `test_addresses_take_their_canonical_form` | FunctionDef | 192 | — |
| `test_ipv4_mapped_addresses_become_ipv4` | FunctionDef | 199 | — |
| `test_unset_markers_clear_optional_addresses` | FunctionDef | 206 | — |
| `test_invalid_addresses_are_rejected` | FunctionDef | 213 | — |
| `test_a_flow_needs_both_addresses` | FunctionDef | 218 | — |
| `test_numeric_ports_become_integers` | FunctionDef | 227 | — |
| `test_invalid_ports_are_rejected` | FunctionDef | 235 | — |
| `test_protocol_names_are_normalized` | FunctionDef | 251 | — |
| `test_icmp_aliases` | FunctionDef | 261 | — |
| `test_unknown_protocols_are_rejected_not_guessed` | FunctionDef | 270 | — |
| `test_every_rewritten_field_is_reported` | FunctionDef | 275 | — |
| `test_missing_fields_are_taken_from_the_envelope` | FunctionDef | 289 | — |
| `test_payload_and_envelope_must_agree` | FunctionDef | 311 | — |
| `test_unknown_schema_versions_are_rejected` | FunctionDef | 318 | — |

## الاعتماديات المحلية المباشرة

- `apps/normalizer/errors.py`
- `apps/normalizer/normalization.py`
- `packages/events/__init__.py`
- `packages/events/canonical/__init__.py`
- `packages/kafka/__init__.py`
- `tests/unit/events/canonical/samples.py`
- `tests/unit/normalizer/fakes.py`

## الواردات المصرح بها

- `datetime` (السطر 3)
- `uuid` (السطر 4)
- `pytest` (السطر 6)
- `apps.normalizer.errors` (السطر 8)
- `apps.normalizer.normalization` (السطر 9)
- `packages.events` (السطر 15)
- `packages.events.canonical` (السطر 16)
- `packages.kafka` (السطر 17)
- `tests.unit.events.canonical.samples` (السطر 18)
- `tests.unit.normalizer.fakes` (السطر 19)

التحليل ساكن: يشمل الواردات داخل الدوال وشروط TYPE_CHECKING؛ لا يثبت أن كل مسار ينفذ في وقت التشغيل.

SHA-256: `0ce842497b2bf03d317956304d32a6e2c51efc9c4197f6c16cfd4429bc9df926`.
