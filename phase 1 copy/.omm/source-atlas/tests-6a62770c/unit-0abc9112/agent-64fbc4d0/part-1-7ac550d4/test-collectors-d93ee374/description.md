# `tests/unit/agent/test_collectors.py`

ملف Python: 363 سطراً. الوحدة: `tests.unit.agent.test_collectors`.

وصف المصدر الأصلي:

> Log file collector and synthetic telemetry simulators.

## التعريفات

| التعريف | النوع | السطر | الطرق |
|---|---|---:|---|
| `_collector` | FunctionDef | 30 | — |
| `_messages` | FunctionDef | 36 | — |
| `_append` | FunctionDef | 44 | — |
| `test_each_complete_line_becomes_an_event` | AsyncFunctionDef | 52 | — |
| `test_partial_lines_wait_for_their_newline` | AsyncFunctionDef | 69 | — |
| `test_new_files_start_at_the_end_unless_configured` | AsyncFunctionDef | 82 | — |
| `test_restart_resumes_from_the_checkpoint` | AsyncFunctionDef | 95 | — |
| `test_event_ids_are_deterministic_for_replays` | AsyncFunctionDef | 107 | — |
| `test_rotation_restarts_from_the_beginning_with_new_ids` | AsyncFunctionDef | 118 | — |
| `test_truncation_restarts_with_a_new_generation` | AsyncFunctionDef | 133 | — |
| `test_lines_written_before_a_rotation_are_not_lost` | AsyncFunctionDef | 147 | — |
| `test_a_restart_after_rotation_still_reads_the_previous_file` | AsyncFunctionDef | 165 | — |
| `test_copytruncate_refilled_past_the_old_offset_is_not_misread` | AsyncFunctionDef | 181 | — |
| `test_secrets_are_scrubbed_before_leaving_the_host` | AsyncFunctionDef | 206 | — |
| `test_severity_hint_is_derived_from_keywords` | AsyncFunctionDef | 234 | — |
| `test_huge_lines_are_split_not_stalled` | AsyncFunctionDef | 246 | — |
| `test_undecodable_bytes_are_replaced` | AsyncFunctionDef | 256 | — |
| `test_missing_files_are_waited_for` | AsyncFunctionDef | 266 | — |
| `test_emitted_events_are_valid_canonical_json` | AsyncFunctionDef | 278 | — |
| `_within_simulation_networks` | FunctionDef | 292 | — |
| `test_auth_simulator_generates_marked_valid_events` | FunctionDef | 296 | — |
| `test_flow_simulator_generates_marked_valid_events` | FunctionDef | 314 | — |
| `test_seeded_simulators_are_reproducible` | FunctionDef | 335 | `scenarios:336` |
| `test_simulator_rate_is_spread_over_ticks` | AsyncFunctionDef | 343 | `fake_sleep:346` |
| `test_simulator_rate_must_be_positive` | FunctionDef | 361 | — |

## الاعتماديات المحلية المباشرة

- `apps/agent/collectors/__init__.py`
- `apps/agent/collectors/logfile.py`
- `apps/agent/collectors/simulation.py`
- `packages/events/canonical/__init__.py`
- `tests/unit/agent/fakes.py`

## الواردات المصرح بها

- `asyncio` (السطر 3)
- `os` (السطر 4)
- `random` (السطر 5)
- `shutil` (السطر 6)
- `ipaddress` (السطر 7)
- `pathlib` (السطر 8)
- `pytest` (السطر 10)
- `apps.agent.collectors` (السطر 12)
- `apps.agent.collectors.logfile` (السطر 17)
- `apps.agent.collectors.simulation` (السطر 18)
- `packages.events.canonical` (السطر 19)
- `tests.unit.agent.fakes` (السطر 27)

التحليل ساكن: يشمل الواردات داخل الدوال وشروط TYPE_CHECKING؛ لا يثبت أن كل مسار ينفذ في وقت التشغيل.

SHA-256: `25410e64f74d93537b6cc10d635d71eb2170b443e34267f8a64d54adedfc9e27`.
