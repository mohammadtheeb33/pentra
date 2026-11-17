# `tests/unit/observability/test_asgi.py`

ملف Python: 191 سطراً. الوحدة: `tests.unit.observability.test_asgi`.

وصف المصدر الأصلي:

> Request id and trace propagation through FastAPI.

## التعريفات

| التعريف | النوع | السطر | الطرق |
|---|---|---:|---|
| `_app` | FunctionDef | 26 | `context:31`, `boom:45`, `health:49`, `websocket:53` |
| `client` | FunctionDef | 62 | — |
| `test_ids_are_generated_bound_and_returned` | FunctionDef | 66 | — |
| `test_safe_client_request_id_is_propagated` | FunctionDef | 76 | — |
| `test_unsafe_client_request_id_is_replaced` | FunctionDef | 84 | — |
| `test_traceparent_continues_the_trace` | FunctionDef | 91 | — |
| `test_invalid_traceparent_starts_a_new_trace` | FunctionDef | 98 | — |
| `test_each_request_gets_its_own_ids` | FunctionDef | 104 | — |
| `test_logs_carry_request_and_trace_ids` | FunctionDef | 111 | — |
| `test_authorization_and_cookies_are_never_logged` | FunctionDef | 128 | — |
| `test_unhandled_error_returns_generic_500_with_correlation_headers` | FunctionDef | 140 | — |
| `test_quiet_paths_log_at_debug` | FunctionDef | 159 | — |
| `test_websocket_connections_are_correlated` | FunctionDef | 166 | — |
| `test_custom_error_body_keeps_the_application_error_format` | FunctionDef | 174 | `boom:182` |

## الاعتماديات المحلية المباشرة

- `packages/events/__init__.py`
- `packages/observability/__init__.py`
- `tests/unit/log_capture.py`

## الواردات المصرح بها

- `logging` (السطر 3)
- `typing` (السطر 4)
- `pytest` (السطر 6)
- `fastapi` (السطر 7)
- `fastapi.testclient` (السطر 8)
- `packages.events` (السطر 10)
- `packages.observability` (السطر 11)
- `tests.unit.log_capture` (السطر 19)

التحليل ساكن: يشمل الواردات داخل الدوال وشروط TYPE_CHECKING؛ لا يثبت أن كل مسار ينفذ في وقت التشغيل.

SHA-256: `8ee67a20a499d4ef5214d07126a2674a42d253c4a326412cea608d24d9f9f0db`.
