# `tests/unit/agent/test_spool_crypto.py`

ملف Python: 252 سطراً. الوحدة: `tests.unit.agent.test_spool_crypto`.

وصف المصدر الأصلي:

> Spool encryption at rest: sealing, key storage, key checks and recovery.

## التعريفات

| التعريف | النوع | السطر | الطرق |
|---|---|---:|---|
| `_cipher` | FunctionDef | 28 | — |
| `_preserved_spools` | FunctionDef | 32 | — |
| `_file_contains` | FunctionDef | 36 | — |
| `_stored_payloads` | FunctionDef | 40 | — |
| `test_sealed_records_round_trip_and_hide_the_payload` | FunctionDef | 48 | — |
| `test_a_record_cannot_move_to_another_event_id` | FunctionDef | 59 | — |
| `test_altered_records_are_detected` | FunctionDef | 67 | — |
| `test_another_key_cannot_open_a_record` | FunctionDef | 76 | — |
| `test_plaintext_records_written_before_encryption_stay_readable` | FunctionDef | 81 | — |
| `test_without_encryption_a_sealed_record_needs_the_key` | FunctionDef | 85 | — |
| `test_the_key_is_created_once_and_reused` | FunctionDef | 93 | — |
| `test_the_key_file_is_wrapped_by_dpapi_on_windows` | FunctionDef | 102 | — |
| `test_the_key_file_is_private_on_posix` | FunctionDef | 112 | — |
| `test_a_supplied_key_replaces_the_key_file` | FunctionDef | 118 | — |
| `test_supplied_keys_must_be_32_bytes` | FunctionDef | 132 | — |
| `test_disabled_encryption_creates_no_key` | FunctionDef | 139 | — |
| `test_an_unusable_key_file_is_preserved_and_replaced` | FunctionDef | 146 | — |
| `test_the_spool_stores_only_sealed_payloads` | AsyncFunctionDef | 163 | — |
| `test_a_spool_the_key_cannot_open_is_preserved_and_replaced` | AsyncFunctionDef | 175 | — |
| `test_turning_encryption_off_does_not_expose_an_encrypted_spool` | AsyncFunctionDef | 192 | — |
| `test_a_plaintext_spool_is_upgraded_when_encryption_is_turned_on` | AsyncFunctionDef | 203 | — |
| `test_an_altered_record_is_quarantined_and_the_rest_delivered` | AsyncFunctionDef | 221 | — |
| `test_the_spool_reports_its_encryption` | FunctionDef | 248 | — |

## الاعتماديات المحلية المباشرة

- `apps/agent/spool.py`
- `apps/agent/spool_crypto.py`
- `tests/unit/log_capture.py`

## الواردات المصرح بها

- `base64` (السطر 3)
- `sqlite3` (السطر 4)
- `sys` (السطر 5)
- `pathlib` (السطر 6)
- `pytest` (السطر 8)
- `pydantic` (السطر 9)
- `apps.agent.spool` (السطر 11)
- `apps.agent.spool_crypto` (السطر 12)
- `tests.unit.log_capture` (السطر 23)

التحليل ساكن: يشمل الواردات داخل الدوال وشروط TYPE_CHECKING؛ لا يثبت أن كل مسار ينفذ في وقت التشغيل.

SHA-256: `506e6acaf12b5f1d234b26b8dd0d18d161dff05c226134938db4d8a203c911d7`.
