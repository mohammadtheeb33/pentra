# `tests/integration/database/test_agent_registry.py`

ملف Python: 147 سطراً. الوحدة: `tests.integration.database.test_agent_registry`.

وصف المصدر الأصلي:

> The agent registry (``adis.agents``) kept by registration events, on real PostgreSQL.

## التعريفات

| التعريف | النوع | السطر | الطرق |
|---|---|---:|---|
| `_registration` | FunctionDef | 25 | — |
| `_register` | AsyncFunctionDef | 38 | — |
| `_agent` | AsyncFunctionDef | 43 | — |
| `test_registration_creates_an_active_agent` | AsyncFunctionDef | 50 | — |
| `test_events_stored_with_their_registration_are_linked` | AsyncFunctionDef | 67 | — |
| `test_reregistration_refreshes_attributes_without_rewinding_history` | AsyncFunctionDef | 85 | — |
| `test_duplicate_registrations_in_one_batch_keep_the_latest` | AsyncFunctionDef | 100 | — |
| `test_decommissioned_agents_stay_decommissioned` | AsyncFunctionDef | 117 | — |
| `test_touch_moves_last_seen_forward_only` | AsyncFunctionDef | 133 | — |

## الاعتماديات المحلية المباشرة

- `apps/normalizer/store.py`
- `packages/database/__init__.py`
- `packages/database/models/__init__.py`
- `packages/database/repositories/__init__.py`
- `packages/events/canonical/__init__.py`
- `tests/unit/events/canonical/samples.py`

## الواردات المصرح بها

- `datetime` (السطر 3)
- `uuid` (السطر 4)
- `pytest` (السطر 6)
- `sqlalchemy` (السطر 7)
- `apps.normalizer.store` (السطر 9)
- `packages.database` (السطر 10)
- `packages.database.models` (السطر 11)
- `packages.database.repositories` (السطر 12)
- `packages.events.canonical` (السطر 17)
- `tests.unit.events.canonical.samples` (السطر 18)

التحليل ساكن: يشمل الواردات داخل الدوال وشروط TYPE_CHECKING؛ لا يثبت أن كل مسار ينفذ في وقت التشغيل.

SHA-256: `d0cd671e153050a61d443832493126d6a1b5b90389cc1b8fd075c40ecd63480d`.
