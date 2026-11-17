# `tests/unit/agent/test_windows_collectors.py`

ملف Python: 436 سطراً. الوحدة: `tests.unit.agent.test_windows_collectors`.

وصف المصدر الأصلي:

> Windows Event Log collectors: parsing, system and authentication mapping, polling loop.

## التعريفات

| التعريف | النوع | السطر | الطرق |
|---|---|---:|---|
| `_xml` | FunctionDef | 40 | — |
| `_context` | FunctionDef | 44 | — |
| `_system_mapper` | FunctionDef | 48 | — |
| `_auth_mapper` | FunctionDef | 58 | — |
| `test_event_xml_is_parsed` | FunctionDef | 71 | — |
| `test_malformed_xml_is_refused` | FunctionDef | 92 | — |
| `test_record_id_hint_reads_unparseable_records` | FunctionDef | 97 | — |
| `test_event_ids_are_deterministic` | FunctionDef | 102 | — |
| `test_query_filters_by_record_and_event_ids` | FunctionDef | 109 | — |
| `test_secret_fields_are_dropped_and_text_redacted` | FunctionDef | 116 | — |
| `test_system_events_are_selected_by_level_and_extra_ids` | FunctionDef | 129 | — |
| `test_system_event_becomes_a_canonical_system_event` | FunctionDef | 150 | — |
| `test_kernel_power_is_critical` | FunctionDef | 163 | — |
| `test_application_secrets_never_leave_the_host` | FunctionDef | 170 | — |
| `_auth` | FunctionDef | 183 | — |
| `test_successful_logon_is_a_login_with_a_session_start` | FunctionDef | 192 | — |
| `test_wrong_password_is_a_failed_login_with_a_reason` | FunctionDef | 211 | — |
| `test_unknown_account_name_is_withheld` | FunctionDef | 219 | — |
| `test_service_logons_are_excluded` | FunctionDef | 228 | — |
| `test_session_vector_covers_failures_privileges_and_duration` | FunctionDef | 234 | — |
| `test_user_requested_logoff_ends_the_session_once` | FunctionDef | 253 | — |
| `test_lockout_and_explicit_credentials` | FunctionDef | 267 | — |
| `test_events_of_other_computers_are_skipped` | FunctionDef | 279 | — |
| `test_network_logon_keeps_its_remote_source` | FunctionDef | 285 | — |
| `MemoryEventLog` | ClassDef | 296 | `_ids:303`, `newest_record_id:308`, `oldest_record_id:311`, `first_record_id_since:314`, `read_after:317` |
| `_with_record` | FunctionDef | 330 | — |
| `_no_sleep` | AsyncFunctionDef | 338 | — |
| `test_first_run_starts_at_the_newest_record_and_checkpoints` | AsyncFunctionDef | 342 | — |
| `test_backfill_reads_the_recent_past` | AsyncFunctionDef | 357 | — |
| `test_restart_resumes_from_the_stored_checkpoint` | AsyncFunctionDef | 380 | — |
| `test_cleared_log_restarts_from_its_beginning` | AsyncFunctionDef | 391 | — |
| `test_unavailable_channel_does_not_stop_the_others` | AsyncFunctionDef | 402 | — |
| `test_unparseable_records_are_skipped_but_passed` | AsyncFunctionDef | 427 | — |

## الاعتماديات المحلية المباشرة

- `apps/agent/collectors/base.py`
- `apps/agent/collectors/windows_auth.py`
- `apps/agent/collectors/windows_events.py`
- `packages/events/canonical/__init__.py`
- `tests/unit/agent/fakes.py`

## الواردات المصرح بها

- `collections.abc` (السطر 3)
- `dataclasses` (السطر 4)
- `datetime` (السطر 5)
- `ipaddress` (السطر 6)
- `pathlib` (السطر 7)
- `pytest` (السطر 9)
- `apps.agent.collectors.base` (السطر 11)
- `apps.agent.collectors.windows_auth` (السطر 12)
- `apps.agent.collectors.windows_events` (السطر 13)
- `packages.events.canonical` (السطر 26)
- `tests.unit.agent.fakes` (السطر 35)

التحليل ساكن: يشمل الواردات داخل الدوال وشروط TYPE_CHECKING؛ لا يثبت أن كل مسار ينفذ في وقت التشغيل.

SHA-256: `14ea18a1aecf4650782485ef7910a1acfacc6496ed51b8e797fe59fdefe1dc0e`.
