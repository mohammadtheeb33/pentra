# `tests/unit/agent/test_cli.py`

ملف Python: 83 سطراً. الوحدة: `tests.unit.agent.test_cli`.

وصف المصدر الأصلي:

> Command-line interface: generate, status, simulate guards and configuration errors.

## التعريفات

| التعريف | النوع | السطر | الطرق |
|---|---|---:|---|
| `isolated_environment` | FunctionDef | 22 | — |
| `test_generate_prints_valid_canonical_events` | FunctionDef | 29 | — |
| `test_generate_batch_body` | FunctionDef | 41 | — |
| `test_generate_is_refused_outside_development` | FunctionDef | 48 | — |
| `test_simulate_is_refused_outside_development` | FunctionDef | 55 | — |
| `test_missing_configuration_is_reported` | FunctionDef | 65 | — |
| `test_status_reports_identity_and_queues` | FunctionDef | 69 | — |

## الاعتماديات المحلية المباشرة

- `apps/agent/__init__.py`
- `apps/agent/__main__.py`
- `packages/events/canonical/__init__.py`

## الواردات المصرح بها

- `json` (السطر 3)
- `pathlib` (السطر 4)
- `pytest` (السطر 6)
- `apps.agent` (السطر 8)
- `packages.events.canonical` (السطر 9)

التحليل ساكن: يشمل الواردات داخل الدوال وشروط TYPE_CHECKING؛ لا يثبت أن كل مسار ينفذ في وقت التشغيل.

SHA-256: `c237ec158ecf1c5effb3e8fde1f6b03344dca15d617502e2b91b9f2dc116c61c`.
