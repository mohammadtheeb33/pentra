# `tests/unit/agent/test_network_collectors.py`

ملف Python: 444 سطراً. الوحدة: `tests.unit.agent.test_network_collectors`.

وصف المصدر الأصلي:

> Network collectors: packet headers, bidirectional flows, PCAP files, live capture, NetFlow.

## التعريفات

| التعريف | النوع | السطر | الطرق |
|---|---|---:|---|
| `_packet` | FunctionDef | 54 | — |
| `_flows` | FunctionDef | 79 | — |
| `test_capture_files_are_read_header_only` | FunctionDef | 105 | — |
| `test_both_directions_form_one_flow` | FunctionDef | 115 | — |
| `test_ipv6_icmp_and_portless_protocols_are_kept` | FunctionDef | 130 | — |
| `test_flow_ids_are_deterministic` | FunctionDef | 141 | — |
| `test_idle_and_active_timeouts_end_flows` | FunctionDef | 148 | — |
| `test_flow_table_is_bounded` | FunctionDef | 161 | — |
| `test_capture_files_can_be_read_while_a_live_capture_holds_the_filter` | FunctionDef | 172 | — |
| `test_missing_or_damaged_file_is_reported` | FunctionDef | 184 | — |
| `test_pcap_collector_processes_each_file_once` | AsyncFunctionDef | 197 | — |
| `test_pcap_collector_limits_to_allowed_networks` | AsyncFunctionDef | 213 | — |
| `test_pcap_collector_skips_unreadable_files` | AsyncFunctionDef | 231 | — |
| `test_interfaces_are_matched_exactly` | FunctionDef | 257 | — |
| `test_unknown_interface_is_refused` | FunctionDef | 263 | — |
| `test_capture_filter_keeps_own_traffic_and_excludes_the_pipeline` | FunctionDef | 270 | — |
| `test_server_endpoint_is_resolved_for_exclusion` | FunctionDef | 283 | — |
| `_frame` | FunctionDef | 289 | — |
| `test_live_source_keeps_only_local_header_metadata` | FunctionDef | 298 | — |
| `test_live_capture_spools_flows_and_flushes_on_stop` | AsyncFunctionDef | 315 | — |
| `_context` | FunctionDef | 350 | — |
| `test_goflow2_lines_become_exporter_flows` | FunctionDef | 354 | — |
| `test_unlisted_exporters_are_refused_and_counted` | FunctionDef | 371 | — |
| `test_bidirectional_records_fill_bytes_received` | FunctionDef | 380 | — |
| `test_invalid_records_are_classified` | FunctionDef | 411 | — |
| `test_records_file_is_tailed_with_a_checkpoint` | AsyncFunctionDef | 418 | — |
| `test_goflow2_command_line_is_explicit` | FunctionDef | 435 | — |

## الاعتماديات المحلية المباشرة

- `apps/agent/collectors/base.py`
- `apps/agent/collectors/flows.py`
- `apps/agent/collectors/live_capture.py`
- `apps/agent/collectors/netflow.py`
- `apps/agent/collectors/packets.py`
- `apps/agent/collectors/pcap.py`
- `packages/events/canonical/__init__.py`
- `tests/unit/agent/fakes.py`

## الواردات المصرح بها

- `asyncio` (السطر 3)
- `json` (السطر 4)
- `os` (السطر 5)
- `ipaddress` (السطر 6)
- `pathlib` (السطر 7)
- `pytest` (السطر 9)
- `apps.agent.collectors.base` (السطر 11)
- `apps.agent.collectors.flows` (السطر 12)
- `apps.agent.collectors.live_capture` (السطر 13)
- `apps.agent.collectors.netflow` (السطر 21)
- `apps.agent.collectors.packets` (السطر 28)
- `apps.agent.collectors.pcap` (السطر 34)
- `packages.events.canonical` (السطر 35)
- `tests.unit.agent.fakes` (السطر 41)
- `apps.agent.collectors.packets` (السطر 175)
- `apps.agent.collectors.live_capture` (السطر 264)
- `scapy.layers.inet` (السطر 291)
- `scapy.layers.l2` (السطر 292)

التحليل ساكن: يشمل الواردات داخل الدوال وشروط TYPE_CHECKING؛ لا يثبت أن كل مسار ينفذ في وقت التشغيل.

SHA-256: `08140f3bd0f8ccb541eba422423460d06ebc92e3975644f0f6839d29a9195b8b`.
