# `tests/integration/normalizer/test_normalizer.py`

ملف Python: 346 سطراً. الوحدة: `tests.integration.normalizer.test_normalizer`.

وصف المصدر الأصلي:

> The normalization pipeline against a real broker and a real database.

## التعريفات

| التعريف | النوع | السطر | الطرق |
|---|---|---:|---|
| `_settings` | FunctionDef | 40 | — |
| `_free_port` | FunctionDef | 51 | — |
| `_get` | AsyncFunctionDef | 58 | — |
| `_rows` | AsyncFunctionDef | 71 | — |
| `_run_until` | AsyncFunctionDef | 80 | — |
| `_event_id` | FunctionDef | 98 | — |
| `test_normalize_deduplicate_store_publish_and_dead_letter` | AsyncFunctionDef | 105 | `both_stored:141` |
| `test_replaying_everything_creates_no_duplicates` | AsyncFunctionDef | 175 | `stored:191`, `replayed:194` |
| `test_conflicting_duplicate_is_dead_lettered_and_the_stored_event_kept` | AsyncFunctionDef | 208 | `stored:226`, `conflicted:229` |
| `test_registration_fills_the_agent_registry_and_links_telemetry` | AsyncFunctionDef | 253 | `registered:279`, `linked:282` |
| `test_health_readiness_and_metrics_endpoints` | AsyncFunctionDef | 309 | — |

## الاعتماديات المحلية المباشرة

- `apps/agent/identity.py`
- `apps/agent/registration.py`
- `apps/normalizer/service.py`
- `apps/normalizer/settings.py`
- `packages/config/__init__.py`
- `packages/database/__init__.py`
- `packages/database/models/__init__.py`
- `packages/database/repositories/__init__.py`
- `packages/events/__init__.py`
- `packages/events/canonical/__init__.py`
- `packages/kafka/__init__.py`
- `packages/kafka/consumer.py`
- `tests/integration/kafka/helpers.py`
- `tests/unit/events/canonical/samples.py`

## الواردات المصرح بها

- `asyncio` (السطر 3)
- `contextlib` (السطر 4)
- `json` (السطر 5)
- `socket` (السطر 6)
- `collections.abc` (السطر 7)
- `typing` (السطر 8)
- `uuid` (السطر 9)
- `pytest` (السطر 11)
- `sqlalchemy` (السطر 12)
- `apps.agent.identity` (السطر 14)
- `apps.agent.registration` (السطر 15)
- `apps.normalizer.service` (السطر 16)
- `apps.normalizer.settings` (السطر 17)
- `packages.config` (السطر 18)
- `packages.database` (السطر 19)
- `packages.database.models` (السطر 20)
- `packages.database.repositories` (السطر 21)
- `packages.events` (السطر 22)
- `packages.events.canonical` (السطر 23)
- `packages.kafka` (السطر 24)
- `packages.kafka.consumer` (السطر 25)
- `tests.integration.kafka.helpers` (السطر 26)
- `tests.unit.events.canonical.samples` (السطر 32)

التحليل ساكن: يشمل الواردات داخل الدوال وشروط TYPE_CHECKING؛ لا يثبت أن كل مسار ينفذ في وقت التشغيل.

SHA-256: `4e42e54d95390a3109a76ed86e9b3888a4fb25fa0a9f9a7624d3f200e5bf4095`.
