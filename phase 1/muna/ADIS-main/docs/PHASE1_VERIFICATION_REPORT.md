# ADIS Phase 1 - verification report

Date: 2026-10-10. Everything below was run on the development computer. Results are copied
from the actual runs; nothing is estimated. Where something could not be run, this report
says so and why.

## 1. Test environment

| Item | Value |
|---|---|
| Operating system | Windows 11 Pro 10.0.26100 |
| Python | 3.13.0 (venv `.venv`; exact packages in `requirements-lock.txt`) |
| Kafka | Apache Kafka 4.3.1, KRaft, single node, native on Windows via `kafka-native.ps1`, 127.0.0.1:9092 |
| Java | 17.0.11 |
| Gateway | `python -m adis.gateway` on 127.0.0.1:**8010** (port 8000 is used by another program on this computer) |
| Windows account | administrator account, **not elevated**, not a member of Event Log Readers |
| Npcap / TShark | not installed |
| Docker | Docker Desktop installed, engine cannot start: WSL is not installed |

## 2. Implemented components

| Component | Code | Command |
|---|---|---|
| Common event schema (`SecurityEvent`, `NormalizedSecurityEvent`), metadata rules, normalization | `src/adis/common/` | - |
| FastAPI ingestion gateway: validation, normalization, structured errors, health/readiness, Swagger | `src/adis/gateway/` | `adis-gateway` |
| Kafka producer (`acks=all`, idempotent), topic routing, record key/headers, failure handling | `src/adis/kafka/` | - |
| Verification consumer, incl. `--event-uid` and `--summary` | `src/adis/kafka/consume.py` | `adis-consume` |
| Local Kafka: native Windows script and Docker compose file | `deploy/kafka/` | `kafka-native.ps1` |
| Windows System/Application Event Log collector (checkpoints, filters, privacy, `.evtx` files) | `src/adis/collectors/windows_eventlog/` | `adis-winlog` |
| Windows authentication collector (4624/4625/4634/4648/4740, optional 4647) + activity metadata | `src/adis/collectors/windows_auth/` | `adis-winauth` |
| Offline PCAP/PCAPNG processor: header-only parsing, directional 5-tuple flows | `src/adis/collectors/pcap/` | `adis-pcap` |
| Live capture (Npcap), with explicit interface, confirmation, local-only filter, bounded duration | `src/adis/collectors/livecapture/` | `adis-live-capture` |
| Shared gateway client (DELIVERED / REJECTED / RETRY) and `ADIS_GATEWAY_URL` | `src/adis/collectors/` | - |
| Read-only environment diagnostics | `src/adis/diagnostics.py` | `adis-doctor` |
| End-to-end demonstration with safe fixtures, read back from Kafka | `src/adis/demo.py` | `adis-demo` |

Routing: `system_logs` → `system_logs`; `auth_events` and `user_behavior` → `auth_events`;
`network_flows` → `network_flows`. Not implemented (by decision): NetFlow/IPFIX exporter
collection, Linux collectors, anything from Phase 2 (detection, models, response).

## 3. Tests performed and results

### 3.1 Automated test suite (no broker, no elevation)

```
.\.venv\Scripts\python.exe -m pytest      -> 553 passed, 15 skipped, 0 failed
.\.venv\Scripts\python.exe -m ruff check src tests -> All checks passed!
```

The 15 skipped tests are the opt-in real-system tests of 3.2 and 3.3.

| Area | Tests | What they cover |
|---|---:|---|
| `tests/test_security_event_api.py` | 117 | API validation and normalization: required fields, IPs, timestamps, metadata limits, secret keys, body size, error format |
| `tests/test_schema.py`, `test_examples.py`, `test_config.py` | 54 | schema rules, shipped example events, settings |
| `tests/test_kafka_*.py`, `test_health.py` | 56 | producer, routing, headers, Kafka down/timeout/topic missing/rejected, readiness |
| `tests/test_consume.py`, `test_gateway_client.py`, `test_checkpoint.py` | 35 | consumer, gateway client answers, checkpoint files |
| `tests/test_phase1_contract.py` | 7 | all collectors' fixture output → real FastAPI app → producer → in-memory Kafka: routing, schema, unique IDs, duplicates, malformed events, Kafka outage and recovery, demo read-back, topic names in code = Docker = native script |
| `tests/test_diagnostics_and_tools.py` | 6 | `adis-doctor`, `adis-consume --summary`, `ADIS_GATEWAY_URL` |
| `tests/windows_eventlog/` | 181 | parser, system and authentication mapping, activity records, filters, privacy, checkpoints, retries, channel errors, pipeline through FastAPI |
| `tests/pcap_flows/` | 50 | PCAP and PCAPNG, IPv4/IPv6, VLAN, fragments, malformed packets, flow timeouts, large file memory, Kafka outage |
| `tests/live_capture/` | 47 | safeguards (interface, confirmation, promiscuous rules, duration), BPF filter, status file, outage handling, with a simulated capture source |
| `tests/integration/` | 15 | opt-in, see below |

### 3.2 Real Kafka broker (`ADIS_KAFKA_INTEGRATION=1 pytest -m kafka`)

7 passed: one event of each category stored in its topic and read back (4), readiness sees
the broker and topics, PCAP fixture flows stored in `network_flows`, unreachable broker
answered with 503.

### 3.3 Real Windows event logs (`ADIS_WINEVT_LIVE=1 pytest -m windows_eventlog`)

7 passed, 1 skipped:

- passed: latest real System and Application events parse and validate; reading needs no
  administrator rights; Security log access is refused with guidance; the authentication
  collector exits with code 3 and guidance; a real System log export (`.evtx`) is read in file
  mode; a missing `.evtx` file is reported.
- skipped: *real logon events convert to valid payloads*, because the Security log is not
  readable from a non-elevated window.

(3.2 and 3.3 were run together: 14 passed, 1 skipped.)

### 3.4 Diagnostics (`adis-doctor`, gateway and Kafka running)

`18 OK, 2 warnings, 0 failures.` The warnings are the two missing prerequisites: Security
log not readable from this window, Npcap not installed.

### 3.5 Real Windows events → FastAPI → Kafka `system_logs`

```
adis-winlog --once --backfill-minutes 10080 --state-file <temporary file>
Poll finished: read=998 delivered=127 filtered=871 rejected=0 unparsed=0.   (exit code 0)
```

The gateway logged 127 `published ... category=system_logs` lines. One of these real events
was read back from Kafka by its `event_uid` (`adis-consume --event-uid`, exit code 0). Only
identifiers are shown here, for privacy:

| Field | Value |
|---|---|
| Kafka location | topic `system_logs`, partition 2, offset 126 |
| `event_uid` (value and `adis-event-uid` header) | `6db8a0bc-7fc6-5a5f-8612-19899649bc97` (they match) |
| `adis-schema` header | `adis.security_event.v1` |
| source / category / event_type | `windows_eventlog` / `system_logs` / `windows_event_257` |
| Windows channel / provider / Event ID / record ID | Application / Edge / 257 / 52634 |

**Delivery of a real Windows event is confirmed.**

### 3.6 End-to-end demonstration (`adis-demo`)

Safe fixtures through the real collector code, the running gateway and Kafka, each record read
back from Kafka at its reported partition/offset with a matching `adis-event-uid` header:

```
  auth_events     sent  10, read back from Kafka  10
  network_flows   sent  13, read back from Kafka  13
  system_logs     sent   7, read back from Kafka   7

RESULT: 30 of 30 events acknowledged by Kafka and read back.   (exit code 0)
```

Run twice; both runs: 30 of 30, exit code 0.

### 3.7 Duplicates (`adis-consume --summary`, after the second demo run)

```
topic            records  distinct event_uid  duplicates
system_logs          151                 137          14
auth_events           36                  16          20
network_flows         81                  29          52
```

The second demo run added exactly 30 records (7 + 10 + 13) and no new distinct `event_uid`:
resent events are stored again (at-least-once) and are recognisable by `event_uid`. The other
duplicates come from earlier test and demo runs that resent the same fixtures.

### 3.8 Refusals without the prerequisites (real commands)

| Command | Result |
|---|---|
| `adis-winauth --once` | exit 3: "Access denied reading the 'Security' log ... This collector never changes these settings itself." |
| `adis-live-capture --list-interfaces` | exit 0: interfaces listed; "Live capture available: no ... ADIS does not install capture drivers." |
| `adis-live-capture --interface "Ethernet 3" --duration 10 --yes` | exit 3: Npcap missing; nothing captured |

Nothing was elevated, installed or changed by these commands.

### 3.9 Error handling

| Situation | Where verified | Result |
|---|---|---|
| Malformed events (bad category, missing timestamp, secret metadata key, Event ID as `event_uid`, bad IP, oversized body, ...) | unit and contract tests, real FastAPI app | 422/413 with details, nothing written to Kafka, collectors skip them as REJECTED and move on |
| Duplicates | contract test + real Kafka (3.7) | accepted and stored; same `event_uid` |
| Kafka unreachable | contract and publisher tests (fake), real aiokafka against a closed port (3.2) | 503 with `retryable: true`; collectors keep the event and retry; recovery delivers it once Kafka is back (tested with the fake) |
| Kafka timeout / topic missing / record rejected | publisher tests (fake) | 504 / 503 / 502 with structured errors |
| Gateway unreachable | collector, PCAP and live capture tests | RETRY with backoff; checkpoint not advanced |

### 3.10 Failed tests

None in the final runs. While this step was being written, one new test failed because its
expected text was missing the report's two-space indentation; the test was corrected and all
later runs passed. No product defect remained open.

## 4. Real versus simulated verification

| Path | Source data | Gateway | Kafka | Status |
|---|---|---|---|---|
| Windows System/Application → FastAPI → `system_logs` | **real** events of this computer | real | real | **verified end to end (3.5)** |
| Windows authentication → FastAPI → `auth_events` | safe XML fixtures in the real Windows format | real | real | verified with fixtures (3.6); **real Security log not read** (no permission) |
| User activity metadata → `auth_events` | derived from the fixtures above | real | real | verified with fixtures (3.6) |
| PCAP file → flows → FastAPI → `network_flows` | safe synthetic capture `lab_sample.pcapng` | real | real | verified with fixture (3.6, 3.2); no real lab capture was provided |
| Live capture → flows → FastAPI → `network_flows` | simulated capture source in tests | in-process | fake | **not run on a real interface** (Npcap missing); refusal verified (3.8) |
| Kafka outage and recovery | - | real / in-process | real closed port / fake | 503 verified on real aiokafka; recovery verified with the fake |

## 5. Untested components and missing prerequisites

| Not verified | Why | What is needed (by you) |
|---|---|---|
| Reading the real Security log (authentication collector on real logons) | window not elevated; account not in Event Log Readers | run PowerShell as administrator, or add the account to Event Log Readers and sign in again; then `adis-winauth --once --backfill-minutes 60` and `pytest -m windows_eventlog` |
| Live capture on a real interface | Npcap not installed | install Npcap from https://npcap.com; then `adis-live-capture --interface "Ethernet 3" --duration 60` |
| Docker Kafka (`compose.yaml`) | WSL not installed | `wsl --install --no-distribution` (administrator), restart; the native Kafka path is verified instead |
| A real lab PCAP file | none provided | `adis-pcap <your capture>` |
| NetFlow/IPFIX exporter records | not implemented: no exporter known, extra dependency needs approval | an exporter in the lab and your approval |
| Linux collectors | optional in the specification; not implemented | - |

## 6. Limitations

- Single-node development Kafka: replication factor 1, no TLS or authentication, 127.0.0.1 only;
  Apache does not officially support Kafka on Windows.
- At-least-once delivery: duplicates are possible after retries or re-runs; nothing removes them
  in Phase 1.
- Kafka keeps records for 7 days (`log.retention.hours=168` in both Kafka setups); older events
  are deleted by Kafka.
- The gateway port must be chosen when 8000 is in use (`ADIS_PORT`, `ADIS_GATEWAY_URL`).
- The PCAP processor handled about 10,000 packets per second on this computer (measured during
  development, not a guaranteed figure); events are sent one HTTP request at a time.
- Flows are built by ADIS from packets (`flow_source: pcap_derived`); they are not NetFlow/IPFIX
  exporter records.

## 7. Startup commands

```powershell
# once
py -3.13 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -e ".[dev]"
powershell -ExecutionPolicy Bypass -File deploy\kafka\windows\kafka-native.ps1 setup

# each session
powershell -ExecutionPolicy Bypass -File deploy\kafka\windows\kafka-native.ps1 start
$env:ADIS_PORT = "8010"; .\.venv\Scripts\python.exe -m adis.gateway          # own window

$env:ADIS_GATEWAY_URL = "http://127.0.0.1:8010/api/security-event"            # other window
.\.venv\Scripts\adis-doctor.exe
.\.venv\Scripts\adis-demo.exe
.\.venv\Scripts\adis-winlog.exe
.\.venv\Scripts\adis-pcap.exe C:\lab-captures\capture.pcapng
.\.venv\Scripts\adis-consume.exe --summary

# stop: Ctrl+C in the gateway window, then
powershell -ExecutionPolicy Bypass -File deploy\kafka\windows\kafka-native.ps1 stop
```

## 8. Phase 2 integration points (described only; nothing of Phase 2 is implemented)

- **Input**: Kafka topics `system_logs`, `auth_events`, `network_flows` on `localhost:9092`. A
  Phase 2 service should read them with its own consumer group; `adis-consume` uses no group
  and commits nothing, so it does not interfere.
- **Record format**: value = `NormalizedSecurityEvent` JSON (Python model in
  `adis.common.schema`); key = hostname (per-host order within a partition); headers
  `adis-event-uid`, `adis-category`, `adis-schema` (`adis.security_event.v1`), `content-type`.
- **Deduplication**: `event_uid` is deterministic per source event; a consumer should drop
  records whose `event_uid` it has already processed.
- **Schema versioning**: check the `adis-schema` header before parsing; a future v2 would get a
  new header value.
- **User behaviour**: `user_behavior` records travel in `auth_events`; select them by the
  `adis-category` header or `category`. They carry `record_kind: activity_metadata`,
  `derived_from_event_uid`, logon type and session times/duration when known.
- **Flow features**: `metadata` of `network_flows` holds first/last seen, duration, packets,
  bytes, frame bytes, TCP flags and counts, end reason, capture details and `flow_source`
  (`pcap_derived` now; `exporter` reserved for NetFlow/IPFIX).
- **Windows events**: `metadata.windows_event_id`, `windows_provider`, `windows_channel`,
  `windows_level` and the filtered `event_data`; `severity` is mapped from the Windows level.
  Flows carry no severity.
- **Time**: `timestamp` is the event's own time in UTC; the Kafka record timestamp is the time
  the broker stored it.

## 9. ملخص بالعربية

- **ما تم تنفيذه:** بوابة FastAPI للتحقق من الأحداث وتوحيدها، ناشر Kafka بتأكيد `acks=all`،
  مجمّع سجلات Windows (System/Application)، مجمّع أحداث المصادقة من سجل Security مع بيانات
  نشاط المستخدم، معالج ملفات PCAP/PCAPNG إلى تدفقات، الالتقاط الحي عبر Npcap مع ضمانات أمان،
  أداة التشخيص `adis-doctor`، والعرض التوضيحي `adis-demo`.
- **الاختبارات:** 553 اختبارًا نجحت و15 اختبارًا اختياريًا تخطّيت في التشغيل العادي، ولا يوجد
  أي فشل. اختبارات Kafka الحقيقية: 7 من 7 نجحت. اختبارات سجلات Windows الحقيقية: 7 نجحت و1 تخطّى
  (سجل Security يحتاج صلاحية).
- **تحقق حقيقي:** 127 حدثًا حقيقيًا من هذا الحاسوب وصلت إلى `system_logs`، وتمت قراءة أحدها من
  Kafka بمعرّفه `event_uid` (السجل 52634 من Application). العرض التوضيحي: 30 من 30 حدثًا وصلت
  إلى المواضيع الثلاثة وقُرئت من Kafka.
- **محاكى أو غير مُختبر:** أحداث المصادقة اختُبرت ببيانات اختبار آمنة فقط لأن سجل Security يحتاج
  تشغيلًا كمسؤول أو عضوية Event Log Readers؛ الالتقاط الحي لم يُشغّل لأن Npcap غير مثبّت؛ Docker
  غير متاح لعدم وجود WSL (استُخدم Kafka الأصلي بدلًا منه).
