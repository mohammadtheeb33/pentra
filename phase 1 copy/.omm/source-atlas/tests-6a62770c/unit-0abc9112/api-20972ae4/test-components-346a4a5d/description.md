# `tests/unit/api/test_components.py`

ملف Python: 222 سطراً. الوحدة: `tests.unit.api.test_components`.

وصف المصدر الأصلي:

> Authenticator, rate limiter and Kafka publisher in isolation.

## التعريفات

| التعريف | النوع | السطر | الطرق |
|---|---|---:|---|
| `test_authenticator_resolves_known_tokens_only` | FunctionDef | 22 | — |
| `test_authenticator_does_not_retain_tokens` | FunctionDef | 31 | — |
| `Clock` | ClassDef | 40 | `__init__:43`, `__call__:46` |
| `test_bucket_spends_and_refills` | AsyncFunctionDef | 50 | — |
| `test_refused_requests_are_not_charged` | AsyncFunctionDef | 65 | — |
| `test_buckets_never_exceed_capacity` | AsyncFunctionDef | 75 | — |
| `test_least_recently_used_clients_are_evicted` | AsyncFunctionDef | 91 | — |
| `test_invalid_limiter_configuration` | FunctionDef | 109 | — |
| `test_cost_must_be_positive` | AsyncFunctionDef | 114 | — |
| `_publisher` | FunctionDef | 122 | — |
| `_published` | AsyncFunctionDef | 128 | — |
| `test_events_are_routed_to_their_telemetry_topics` | AsyncFunctionDef | 139 | — |
| `test_records_are_keyed_by_host_and_carry_provenance` | AsyncFunctionDef | 151 | — |
| `test_request_id_header_is_omitted_when_unknown` | AsyncFunctionDef | 165 | — |
| `test_broker_rejection_is_reported_as_unavailable` | AsyncFunctionDef | 173 | — |
| `SlowProducerClient` | ClassDef | 181 | `send_and_wait:184` |
| `test_slow_acknowledgements_time_out` | AsyncFunctionDef | 189 | — |
| `test_unexpected_errors_are_not_masked` | AsyncFunctionDef | 197 | `broken:201` |
| `test_readiness` | AsyncFunctionDef | 210 | — |

## الاعتماديات المحلية المباشرة

- `apps/api/auth.py`
- `apps/api/publisher.py`
- `apps/api/rate_limit.py`
- `packages/events/canonical/__init__.py`
- `packages/kafka/__init__.py`
- `tests/unit/events/canonical/samples.py`
- `tests/unit/kafka/fakes.py`

## الواردات المصرح بها

- `asyncio` (السطر 3)
- `pytest` (السطر 5)
- `aiokafka.errors` (السطر 6)
- `apps.api.auth` (السطر 8)
- `apps.api.publisher` (السطر 9)
- `apps.api.rate_limit` (السطر 10)
- `packages.events.canonical` (السطر 11)
- `packages.kafka` (السطر 12)
- `tests.unit.events.canonical.samples` (السطر 13)
- `tests.unit.kafka.fakes` (السطر 14)

التحليل ساكن: يشمل الواردات داخل الدوال وشروط TYPE_CHECKING؛ لا يثبت أن كل مسار ينفذ في وقت التشغيل.

SHA-256: `0464be85cd64b10298dfaf0aba8e1ee55315786c172db12783426532327ea4ba`.
