# `tests/unit/kafka/test_clients.py`

ملف Python: 111 سطراً. الوحدة: `tests.unit.kafka.test_clients`.

وصف المصدر الأصلي:

> aiokafka client options and error classification.

## التعريفات

| التعريف | النوع | السطر | الطرق |
|---|---|---:|---|
| `_settings` | FunctionDef | 26 | — |
| `test_producer_is_durable_and_idempotent` | FunctionDef | 32 | — |
| `test_consumer_commits_manually` | FunctionDef | 44 | — |
| `test_ssl_uses_a_verifying_context` | FunctionDef | 53 | — |
| `test_sasl_options_carry_the_credentials` | FunctionDef | 63 | — |
| `test_sasl_without_credentials_is_a_configuration_error` | FunctionDef | 79 | — |
| `test_retriable_classification` | FunctionDef | 97 | — |
| `test_real_clients_accept_the_generated_options` | AsyncFunctionDef | 101 | — |

## الاعتماديات المحلية المباشرة

- `packages/config/__init__.py`
- `packages/kafka/__init__.py`
- `packages/kafka/clients.py`

## الواردات المصرح بها

- `ssl` (السطر 3)
- `pytest` (السطر 5)
- `aiokafka` (السطر 6)
- `aiokafka.admin` (السطر 7)
- `aiokafka.errors` (السطر 8)
- `packages.config` (السطر 16)
- `packages.kafka` (السطر 17)
- `packages.kafka.clients` (السطر 18)

التحليل ساكن: يشمل الواردات داخل الدوال وشروط TYPE_CHECKING؛ لا يثبت أن كل مسار ينفذ في وقت التشغيل.

SHA-256: `66e27a63bce3954eb043ec9623c9c997a7006efe9b919b0d13eed7dbe9d13e7e`.
