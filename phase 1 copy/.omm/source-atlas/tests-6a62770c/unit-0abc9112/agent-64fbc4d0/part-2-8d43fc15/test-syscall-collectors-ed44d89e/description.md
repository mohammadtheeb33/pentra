# `tests/unit/agent/test_syscall_collectors.py`

ملف Python: 341 سطراً. الوحدة: `tests.unit.agent.test_syscall_collectors`.

وصف المصدر الأصلي:

> System-call collectors: audit log and eBPF parsing, call sequences, file collection.

## التعريفات

| التعريف | النوع | السطر | الطرق |
|---|---|---:|---|
| `_ebpf` | FunctionDef | 73 | — |
| `test_audit_syscall_records_are_parsed` | FunctionDef | 91 | — |
| `test_audit_numbers_hex_names_and_enriched_names_are_understood` | FunctionDef | 106 | — |
| `test_other_audit_records_and_arguments_are_ignored` | FunctionDef | 116 | — |
| `test_ebpf_lines_are_parsed` | FunctionDef | 121 | — |
| `test_ebpf_names_and_paths_cannot_break_or_forge_a_record` | FunctionDef | 132 | — |
| `test_a_process_named_bpftrace_is_traced` | FunctionDef | 146 | — |
| `test_lines_that_are_not_tracer_records_are_unreadable` | FunctionDef | 163 | — |
| `test_tracer_excludes_itself_by_pid_and_escapes_its_output` | FunctionDef | 168 | — |
| `test_sequences_close_on_window_length_and_expiry` | FunctionDef | 184 | — |
| `test_sequence_and_exec_events_are_canonical_process_events` | FunctionDef | 200 | — |
| `test_failed_exec_is_not_a_process_start` | FunctionDef | 229 | — |
| `_collector` | FunctionDef | 242 | — |
| `test_file_collector_emits_and_checkpoints_before_open_sequences` | AsyncFunctionDef | 256 | — |
| `test_restart_rebuilds_open_sequences_with_the_same_ids` | AsyncFunctionDef | 283 | — |
| `test_unreadable_lines_are_counted_and_logged` | AsyncFunctionDef | 303 | — |
| `test_missing_file_is_waited_for` | AsyncFunctionDef | 324 | — |
| `test_audit_parser_never_raises_on_garbage` | FunctionDef | 333 | — |
| `test_ebpf_parser_reports_garbage_as_unreadable` | FunctionDef | 338 | — |

## الاعتماديات المحلية المباشرة

- `apps/agent/collectors/syscalls.py`
- `packages/events/canonical/__init__.py`
- `tests/unit/agent/fakes.py`

## الواردات المصرح بها

- `json` (السطر 3)
- `logging` (السطر 4)
- `pathlib` (السطر 5)
- `pytest` (السطر 7)
- `apps.agent.collectors.syscalls` (السطر 9)
- `packages.events.canonical` (السطر 17)
- `tests.unit.agent.fakes` (السطر 18)

التحليل ساكن: يشمل الواردات داخل الدوال وشروط TYPE_CHECKING؛ لا يثبت أن كل مسار ينفذ في وقت التشغيل.

SHA-256: `d4e576566cc6a142044592d18fdc3515d51682ff98ae08b4f22450bd51ba084e`.
