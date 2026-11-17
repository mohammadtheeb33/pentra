# `tests/unit/api/test_resilience.py`

ملف Python: 264 سطراً. الوحدة: `tests.unit.api.test_resilience`.

وصف المصدر الأصلي:

> API remediation features: Redis limiting, agent binding, metrics, readiness, start-up.

## التعريفات

| التعريف | النوع | السطر | الطرق |
|---|---|---:|---|
| `_redis` | FunctionDef | 27 | — |
| `test_redis_budget_is_shared_between_limiter_instances` | AsyncFunctionDef | 34 | — |
| `test_redis_outage_falls_back_to_the_local_budget` | AsyncFunctionDef | 55 | — |
| `test_redis_is_left_alone_for_a_while_after_a_failure` | AsyncFunctionDef | 74 | — |
| `test_redis_limiting_serves_requests_and_readiness_reports_redis` | FunctionDef | 103 | — |
| `test_agent_bound_clients_may_only_submit_their_own_events` | FunctionDef | 130 | — |
| `test_unbound_clients_may_submit_for_any_agent` | FunctionDef | 157 | — |
| `test_metrics_count_events_and_requests` | FunctionDef | 167 | — |
| `test_metrics_can_be_disabled` | FunctionDef | 182 | — |
| `test_unknown_paths_share_one_metrics_label` | FunctionDef | 187 | — |
| `test_every_accepted_event_is_logged_with_its_ids` | FunctionDef | 199 | — |
| `test_lifecycle_logging_can_be_turned_off` | FunctionDef | 211 | — |
| `test_publish_failures_are_logged_without_stack_traces` | FunctionDef | 218 | — |
| `test_api_starts_without_kafka_and_connects_in_the_background` | AsyncFunctionDef | 233 | — |

## الاعتماديات المحلية المباشرة

- `apps/api/app.py`
- `apps/api/auth.py`
- `apps/api/publisher.py`
- `apps/api/rate_limit.py`
- `packages/events/canonical/__init__.py`
- `packages/kafka/__init__.py`
- `packages/redis/__init__.py`
- `tests/unit/api/fakes.py`
- `tests/unit/events/canonical/samples.py`
- `tests/unit/kafka/fakes.py`
- `tests/unit/log_capture.py`
- `tests/unit/redis/fakes.py`

## الواردات المصرح بها

- `asyncio` (السطر 3)
- `uuid` (السطر 4)
- `pytest` (السطر 6)
- `aiokafka.errors` (السطر 7)
- `fastapi.testclient` (السطر 8)
- `redis.exceptions` (السطر 9)
- `apps.api.app` (السطر 11)
- `apps.api.auth` (السطر 12)
- `apps.api.publisher` (السطر 13)
- `apps.api.rate_limit` (السطر 14)
- `packages.events.canonical` (السطر 15)
- `packages.kafka` (السطر 16)
- `packages.redis` (السطر 17)
- `tests.unit.api.fakes` (السطر 18)
- `tests.unit.events.canonical.samples` (السطر 19)
- `tests.unit.kafka.fakes` (السطر 20)
- `tests.unit.log_capture` (السطر 21)
- `tests.unit.redis.fakes` (السطر 22)

التحليل ساكن: يشمل الواردات داخل الدوال وشروط TYPE_CHECKING؛ لا يثبت أن كل مسار ينفذ في وقت التشغيل.

SHA-256: `8f805334b9739e77a582cc9b9ee94e64541a804a5ff1f141efb22dda2a73b207`.
