# `tests/unit/config/test_secret_safety.py`

ملف Python: 80 سطراً. الوحدة: `tests.unit.config.test_secret_safety`.

وصف المصدر الأصلي:

> Secrets and rejected values must never surface in reprs, dumps or error messages.

## التعريفات

| التعريف | النوع | السطر | الطرق |
|---|---|---:|---|
| `SecretBearingSettings` | ClassDef | 24 | — |
| `test_secrets_are_masked_in_repr_str_and_redacted_dump` | FunctionDef | 28 | — |
| `test_redacted_dump_is_keyed_by_variable_and_masks_every_secret` | FunctionDef | 35 | — |
| `test_rejected_values_are_not_echoed_in_configuration_errors` | FunctionDef | 52 | — |
| `test_configuration_error_does_not_chain_the_validation_error` | FunctionDef | 66 | — |
| `test_raw_validation_errors_hide_input_values` | FunctionDef | 75 | — |

## الاعتماديات المحلية المباشرة

- `packages/config/__init__.py`

## الواردات المصرح بها

- `json` (السطر 3)
- `traceback` (السطر 4)
- `collections.abc` (السطر 5)
- `pytest` (السطر 7)
- `pydantic` (السطر 8)
- `packages.config` (السطر 10)

التحليل ساكن: يشمل الواردات داخل الدوال وشروط TYPE_CHECKING؛ لا يثبت أن كل مسار ينفذ في وقت التشغيل.

SHA-256: `90a2437673f7ac38c72180d455645a56b0c93fd4aac087190cfafb7760299a63`.
