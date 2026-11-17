# `tests/unit/normalizer/test_remediation.py`

ملف Python: 343 سطراً. الوحدة: `tests.unit.normalizer.test_remediation`.

وصف المصدر الأصلي:

> Normalizer remediation: agent registry, conflicting duplicates, skew, logs, metrics, health.

## التعريفات

| التعريف | النوع | السطر | الطرق |
|---|---|---:|---|
| `_registration` | FunctionDef | 28 | — |
| `test_registrations_populate_the_agent_registry` | AsyncFunctionDef | 47 | — |
| `test_incomplete_registrations_are_stored_but_not_registered` | AsyncFunctionDef | 74 | — |
| `test_unknown_operating_systems_register_as_other` | AsyncFunctionDef | 85 | — |
| `test_events_of_unregistered_agents_do_not_create_agents` | AsyncFunctionDef | 93 | — |
| `test_a_resubmission_with_the_same_content_is_a_plain_duplicate` | AsyncFunctionDef | 104 | — |
| `test_a_stored_event_id_with_different_content_is_dead_lettered` | AsyncFunctionDef | 118 | — |
| `test_conflicting_repeats_inside_one_batch_are_dead_lettered` | AsyncFunctionDef | 136 | — |
| `test_future_timestamps_are_kept_and_flagged` | AsyncFunctionDef | 155 | — |
| `test_small_clock_skew_is_not_flagged` | AsyncFunctionDef | 169 | — |
| `test_every_event_is_logged_with_its_ids` | AsyncFunctionDef | 194 | — |
| `test_dead_letter_logs_carry_the_record_ids` | AsyncFunctionDef | 211 | — |
| `test_metrics_count_outcomes` | AsyncFunctionDef | 224 | `value:233` |
| `_database` | FunctionDef | 246 | — |
| `_get` | AsyncFunctionDef | 252 | — |
| `test_health_ready_and_metrics_are_served` | AsyncFunctionDef | 266 | — |
| `test_the_service_waits_for_kafka_instead_of_exiting` | AsyncFunctionDef | 313 | — |

## الاعتماديات المحلية المباشرة

- `apps/normalizer/errors.py`
- `apps/normalizer/metrics.py`
- `apps/normalizer/normalization.py`
- `apps/normalizer/service.py`
- `packages/config/__init__.py`
- `packages/database/__init__.py`
- `packages/database/models/agents.py`
- `packages/events/canonical/__init__.py`
- `packages/kafka/__init__.py`
- `tests/unit/events/canonical/samples.py`
- `tests/unit/kafka/fakes.py`
- `tests/unit/log_capture.py`
- `tests/unit/normalizer/fakes.py`

## الواردات المصرح بها

- `asyncio` (السطر 3)
- `json` (السطر 4)
- `datetime` (السطر 5)
- `uuid` (السطر 6)
- `pytest` (السطر 8)
- `aiokafka.errors` (السطر 9)
- `apps.normalizer.errors` (السطر 11)
- `apps.normalizer.metrics` (السطر 12)
- `apps.normalizer.normalization` (السطر 13)
- `apps.normalizer.service` (السطر 14)
- `packages.config` (السطر 15)
- `packages.database` (السطر 16)
- `packages.database.models.agents` (السطر 17)
- `packages.events.canonical` (السطر 18)
- `packages.kafka` (السطر 19)
- `tests.unit.events.canonical.samples` (السطر 20)
- `tests.unit.kafka.fakes` (السطر 21)
- `tests.unit.log_capture` (السطر 22)
- `tests.unit.normalizer.fakes` (السطر 23)

التحليل ساكن: يشمل الواردات داخل الدوال وشروط TYPE_CHECKING؛ لا يثبت أن كل مسار ينفذ في وقت التشغيل.

SHA-256: `970e915e063cfdd7cff614946a5eaa474e4f3d311a713866a8081f0643636c6e`.
