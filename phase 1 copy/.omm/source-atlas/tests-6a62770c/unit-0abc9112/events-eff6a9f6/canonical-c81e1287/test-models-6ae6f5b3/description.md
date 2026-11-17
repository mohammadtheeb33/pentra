# `tests/unit/events/canonical/test_models.py`

ملف Python: 546 سطراً. الوحدة: `tests.unit.events.canonical.test_models`.

وصف المصدر الأصلي:

> Canonical event models: base fields, categories and cross-field rules.

## التعريفات

| التعريف | النوع | السطر | الطرق |
|---|---|---:|---|
| `_invalid` | FunctionDef | 45 | — |
| `test_every_category_validates_its_sample` | FunctionDef | 54 | — |
| `test_defaults_are_generated` | FunctionDef | 61 | — |
| `test_category_is_fixed_by_the_model` | FunctionDef | 78 | — |
| `test_event_type_must_belong_to_the_category` | FunctionDef | 94 | — |
| `test_nested_event_types_are_allowed` | FunctionDef | 98 | — |
| `test_timestamps_are_normalized_to_utc` | FunctionDef | 117 | — |
| `test_ambiguous_or_malformed_timestamps_are_rejected` | FunctionDef | 143 | — |
| `test_timestamp_is_required` | FunctionDef | 147 | — |
| `test_malformed_base_fields_are_rejected` | FunctionDef | 177 | — |
| `test_identifier_formats` | FunctionDef | 185 | — |
| `test_severity_hint_is_case_insensitive` | FunctionDef | 189 | — |
| `test_trace_id_is_inherited_from_the_log_context` | FunctionDef | 195 | — |
| `test_unknown_top_level_fields_are_rejected` | FunctionDef | 206 | — |
| `test_events_are_immutable` | FunctionDef | 210 | — |
| `test_validation_errors_do_not_echo_input` | FunctionDef | 217 | — |
| `test_ip_addresses_are_parsed_and_normalized` | FunctionDef | 240 | — |
| `test_malformed_addresses_are_rejected` | FunctionDef | 265 | — |
| `test_valid_ports` | FunctionDef | 270 | — |
| `test_invalid_ports_are_rejected` | FunctionDef | 278 | — |
| `test_protocol_names_and_iana_numbers` | FunctionDef | 296 | — |
| `test_invalid_protocols_are_rejected` | FunctionDef | 305 | — |
| `test_ports_are_rejected_for_portless_protocols` | FunctionDef | 310 | — |
| `test_icmp_flow_without_ports` | FunctionDef | 314 | — |
| `test_port_protocol_flows_require_both_ports` | FunctionDef | 325 | — |
| `test_flows_require_endpoints_and_protocol` | FunctionDef | 333 | — |
| `test_flow_endpoints_must_share_an_ip_version` | FunctionDef | 340 | — |
| `test_invalid_byte_counters_are_rejected` | FunctionDef | 353 | — |
| `test_byte_counters_accept_zero_and_int64_max` | FunctionDef | 357 | — |
| `test_authentication_network_context_is_optional` | FunctionDef | 363 | — |
| `test_ports_without_protocol_are_allowed_in_context` | FunctionDef | 373 | — |
| `test_success_must_be_a_boolean` | FunctionDef | 383 | — |
| `test_success_is_required` | FunctionDef | 387 | — |
| `test_failure_reason_is_only_allowed_on_failure` | FunctionDef | 394 | — |
| `test_authentication_vocabularies_are_case_insensitive` | FunctionDef | 401 | — |
| `test_unknown_authentication_vocabulary_is_rejected` | FunctionDef | 413 | — |
| `test_usernames_are_preserved_but_made_storable` | FunctionDef | 430 | — |
| `test_overlong_usernames_are_truncated_not_rejected` | FunctionDef | 434 | — |
| `test_process_name_is_derived_from_the_executable_path` | FunctionDef | 452 | — |
| `test_explicit_process_name_is_kept` | FunctionDef | 459 | — |
| `test_process_event_requires_a_name_or_path_and_a_pid` | FunctionDef | 465 | — |
| `test_invalid_process_ids_are_rejected` | FunctionDef | 485 | — |
| `test_executable_paths_are_made_storable_and_truncated` | FunctionDef | 489 | — |
| `test_security_event_carries_network_and_process_context` | FunctionDef | 502 | — |
| `test_minimal_security_event` | FunctionDef | 510 | — |
| `test_base_fields_come_first_and_metadata_last` | FunctionDef | 528 | — |
| `test_every_field_is_documented` | FunctionDef | 536 | — |
| `test_no_process_name_is_derived_from_a_directory_path` | FunctionDef | 542 | — |

## الاعتماديات المحلية المباشرة

- `packages/events/canonical/__init__.py`
- `packages/events/canonical/v1.py`
- `packages/observability/__init__.py`
- `tests/unit/events/canonical/samples.py`

## الواردات المصرح بها

- `re` (السطر 3)
- `datetime` (السطر 4)
- `ipaddress` (السطر 5)
- `uuid` (السطر 6)
- `pytest` (السطر 8)
- `pydantic` (السطر 9)
- `packages.events.canonical` (السطر 11)
- `packages.events.canonical.v1` (السطر 24)
- `packages.observability` (السطر 25)
- `tests.unit.events.canonical.samples` (السطر 26)

التحليل ساكن: يشمل الواردات داخل الدوال وشروط TYPE_CHECKING؛ لا يثبت أن كل مسار ينفذ في وقت التشغيل.

SHA-256: `594aeb9f57675f3609f39158baaa6439207bbf36a83165a1fa4f6e0e1a4aa99a`.
