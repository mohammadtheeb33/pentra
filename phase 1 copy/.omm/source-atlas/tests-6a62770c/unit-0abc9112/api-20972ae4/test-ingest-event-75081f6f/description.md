# `tests/unit/api/test_ingest_event.py`

ملف Python: 244 سطراً. الوحدة: `tests.unit.api.test_ingest_event`.

وصف المصدر الأصلي:

> POST /api/v1/events.

## التعريفات

| التعريف | النوع | السطر | الطرق |
|---|---|---:|---|
| `_event` | FunctionDef | 19 | — |
| `test_valid_event_is_enqueued` | FunctionDef | 24 | — |
| `test_received_at_is_set_by_the_server` | FunctionDef | 40 | — |
| `test_event_without_trace_joins_the_request_trace` | FunctionDef | 50 | — |
| `test_event_trace_is_kept_when_provided` | FunctionDef | 60 | — |
| `test_success_reports_rate_limit_headers` | FunctionDef | 67 | — |
| `test_each_client_is_identified_by_its_own_token` | FunctionDef | 76 | — |
| `test_invalid_events_are_rejected` | FunctionDef | 93 | — |
| `test_rejections_never_echo_submitted_values` | FunctionDef | 107 | — |
| `test_invalid_json_is_a_bad_request` | FunctionDef | 117 | — |
| `test_non_json_media_types_are_rejected` | FunctionDef | 127 | — |
| `test_json_media_type_parameters_are_accepted` | FunctionDef | 141 | — |
| `test_events_larger_than_the_canonical_limit_are_rejected` | FunctionDef | 152 | — |
| `test_declared_oversized_bodies_are_rejected_before_reading` | FunctionDef | 162 | — |
| `test_streamed_oversized_bodies_are_cut_off` | FunctionDef | 173 | `chunks:174` |
| `test_unauthenticated_requests_are_rejected` | FunctionDef | 195 | — |
| `test_tokens_never_reach_the_logs` | FunctionDef | 209 | — |
| `test_unavailable_kafka_is_a_retryable_503` | FunctionDef | 218 | — |
| `test_unexpected_failures_are_opaque_500s` | FunctionDef | 229 | — |

## الاعتماديات المحلية المباشرة

- `apps/api/publisher.py`
- `packages/events/canonical/v1.py`
- `tests/unit/api/fakes.py`
- `tests/unit/events/canonical/samples.py`
- `tests/unit/log_capture.py`

## الواردات المصرح بها

- `json` (السطر 3)
- `collections.abc` (السطر 4)
- `datetime` (السطر 5)
- `pytest` (السطر 7)
- `apps.api.publisher` (السطر 9)
- `packages.events.canonical.v1` (السطر 10)
- `tests.unit.api.fakes` (السطر 11)
- `tests.unit.events.canonical.samples` (السطر 12)
- `tests.unit.log_capture` (السطر 13)

التحليل ساكن: يشمل الواردات داخل الدوال وشروط TYPE_CHECKING؛ لا يثبت أن كل مسار ينفذ في وقت التشغيل.

SHA-256: `7cd98ee9b9e86f750909e2ab455bd957eb3df75dd8727f77ff2c373ee1a6a589`.
