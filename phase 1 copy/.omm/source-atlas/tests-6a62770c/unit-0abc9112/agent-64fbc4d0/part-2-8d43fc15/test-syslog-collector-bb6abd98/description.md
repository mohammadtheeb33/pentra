# `tests/unit/agent/test_syslog_collector.py`

ملف Python: 392 سطراً. الوحدة: `tests.unit.agent.test_syslog_collector`.

وصف المصدر الأصلي:

> Syslog receiver: RFC 5424 and 3164 parsing, sshd/PAM authentication, sessions, transport.

## التعريفات

| التعريف | النوع | السطر | الطرق |
|---|---|---:|---|
| `_mapper` | FunctionDef | 31 | — |
| `_events` | FunctionDef | 42 | — |
| `test_rfc5424_is_parsed` | FunctionDef | 55 | — |
| `test_rfc3164_classic_header_has_no_reliable_time` | FunctionDef | 68 | — |
| `test_rfc3164_with_iso_date_keeps_its_time` | FunctionDef | 77 | — |
| `test_messages_without_a_valid_priority_are_refused` | FunctionDef | 85 | — |
| `test_plain_messages_are_system_events` | FunctionDef | 92 | — |
| `test_sender_address_names_hosts_without_a_usable_hostname` | FunctionDef | 103 | — |
| `test_future_timestamps_are_dated_on_receipt` | FunctionDef | 110 | — |
| `test_sshd_logins_become_authentication_events` | FunctionDef | 118 | — |
| `test_rsyslog_rfc5424_messages_with_a_leading_space_are_recognized` | FunctionDef | 145 | — |
| `test_typed_names_of_nonexistent_accounts_never_leave_the_host` | FunctionDef | 160 | — |
| `test_a_rejected_key_is_one_failure_not_two` | FunctionDef | 179 | — |
| `test_pam_sessions_become_session_vectors` | FunctionDef | 198 | — |
| `test_pam_authentication_failures_are_failed_logins` | FunctionDef | 238 | — |
| `_receiver` | FunctionDef | 257 | — |
| `test_unlisted_senders_are_dropped` | FunctionDef | 267 | — |
| `BlockedSink` | ClassDef | 277 | `__init__:280`, `submit:284` |
| `test_udp_beyond_the_backlog_bound_is_dropped_and_counted` | AsyncFunctionDef | 291 | — |
| `test_tcp_senders_are_paused_not_dropped_while_the_backlog_is_full` | AsyncFunctionDef | 320 | — |
| `_free_port` | FunctionDef | 355 | — |
| `test_udp_and_tcp_messages_are_received_and_spooled` | AsyncFunctionDef | 361 | — |

## الاعتماديات المحلية المباشرة

- `apps/agent/collectors/syslog.py`
- `packages/events/canonical/__init__.py`
- `tests/unit/agent/fakes.py`

## الواردات المصرح بها

- `asyncio` (السطر 3)
- `socket` (السطر 4)
- `collections.abc` (السطر 5)
- `datetime` (السطر 6)
- `ipaddress` (السطر 7)
- `pytest` (السطر 9)
- `apps.agent.collectors.syslog` (السطر 11)
- `packages.events.canonical` (السطر 16)
- `tests.unit.agent.fakes` (السطر 26)

التحليل ساكن: يشمل الواردات داخل الدوال وشروط TYPE_CHECKING؛ لا يثبت أن كل مسار ينفذ في وقت التشغيل.

SHA-256: `86db380ddc2f083adb307eedb883a6c71c91cb06dfe92e1f1b89f1f4073f09df`.
