# `tests/unit/api/test_host_binding.py`

ملف Python: 180 سطراً. الوحدة: `tests.unit.api.test_host_binding`.

وصف المصدر الأصلي:

> Host-bound clients may only write the hosts they are configured for (OD-34).

## التعريفات

| التعريف | النوع | السطر | الطرق |
|---|---|---:|---|
| `_bound` | FunctionDef | 27 | — |
| `test_a_host_bound_client_may_submit_its_own_hosts` | FunctionDef | 35 | — |
| `test_a_host_bound_client_cannot_write_another_hosts_telemetry` | FunctionDef | 52 | — |
| `test_a_host_bound_client_cannot_omit_the_host` | FunctionDef | 74 | — |
| `test_a_batch_is_partially_accepted_per_host` | FunctionDef | 86 | — |
| `test_the_agent_binding_is_checked_before_the_host_binding` | FunctionDef | 112 | — |
| `test_clients_without_hosts_remain_unrestricted` | FunctionDef | 123 | — |
| `test_the_authenticator_attaches_hosts_to_the_right_client` | FunctionDef | 139 | — |
| `test_the_host_scope_reflects_how_many_hosts_a_client_may_write` | FunctionDef | 153 | — |
| `test_every_published_event_carries_its_host_scope` | AsyncFunctionDef | 163 | — |

## الاعتماديات المحلية المباشرة

- `apps/api/auth.py`
- `apps/api/publisher.py`
- `packages/events/canonical/__init__.py`
- `tests/unit/api/fakes.py`
- `tests/unit/events/canonical/samples.py`
- `tests/unit/kafka/fakes.py`

## الواردات المصرح بها

- `contextlib` (السطر 8)
- `uuid` (السطر 9)
- `pytest` (السطر 11)
- `fastapi.testclient` (السطر 12)
- `apps.api.auth` (السطر 14)
- `apps.api.publisher` (السطر 15)
- `packages.events.canonical` (السطر 16)
- `tests.unit.api.fakes` (السطر 17)
- `tests.unit.events.canonical.samples` (السطر 18)
- `tests.unit.kafka.fakes` (السطر 19)

التحليل ساكن: يشمل الواردات داخل الدوال وشروط TYPE_CHECKING؛ لا يثبت أن كل مسار ينفذ في وقت التشغيل.

SHA-256: `495e341e8c0ccf61f6084d3b37c530bfab8f04ebf4c0d815cbabd4e7be5f7a21`.
