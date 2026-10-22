# ADIS - Phase 1: sensing and data collection

ADIS (Adaptive Digital Immune System) collects security telemetry from this Windows computer and
from authorized network devices (NetFlow/IPFIX), validates and normalizes every event into one
schema, streams it through Apache Kafka and stores it in PostgreSQL for the later phases. Phase 1 only collects: there is **no anomaly detection, no AI model
and no automated response** in this code.

```
Windows System/Application logs ──┐
Windows Security log (logons) ────┤
PCAP/PCAPNG files ── flows ───────┤             validate +          ┌─ system_logs ────┐
Live capture (Npcap) ── flows ────┼─> FastAPI ─> normalize ─> Kafka ┼─ auth_events ────┼─> adis-db-writer ─> PostgreSQL
NetFlow/IPFIX exporters ─ GoFlow2 ┘   gateway    (SecurityEvent)    └─ network_flows ──┘     (adis_db)
  └ adis-flow-collector (batches)                                       └─> adis-flow-summary (1/5-min windows)
```

A collector treats an event as delivered only when the gateway answers `"status": "published"`,
which it does after Kafka acknowledged the record (`acks=all`). If the gateway or Kafka is down,
collectors wait and retry from the same place; events are never dropped silently. Delivery is
**at-least-once**: a resent event keeps its deterministic `event_uid`, so duplicates can be
recognised downstream.

The project specification is in `adis.pdf` and `adis_phase1.html`. What was verified, how, and
what was not: [docs/PHASE1_VERIFICATION_REPORT.md](docs/PHASE1_VERIFICATION_REPORT.md).

## Requirements

| Needed for | Requirement | Notes |
|---|---|---|
| everything | Windows 10/11, Python 3.11+ | verified with Python 3.13.0 on Windows 11 |
| Kafka without Docker | Java 17+ | verified with Java 17.0.11; `kafka-native.ps1 setup` downloads Kafka 4.3.1 once |
| Kafka with Docker (alternative) | Docker Desktop with WSL 2 | not verified here: WSL is not installed on this computer |
| authentication events | elevated PowerShell or membership of **Event Log Readers** | set by you; ADIS never changes it |
| live capture | Npcap from https://npcap.com | installed by you; ADIS never installs drivers |
| NetFlow/IPFIX collection | GoFlow2 2.2.7 | `deploy\goflow2\windows\goflow2-setup.ps1` downloads it (SHA-256 checked) |
| persistent storage | PostgreSQL 18 | native zip via `deploy\postgres\windows\postgres-native.ps1` (verified) or Docker (`deploy\postgres\compose.yaml`) |

## Quick start (Windows, PowerShell)

Run the commands from the project folder.

**1. Install (once).**

```powershell
py -3.13 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -e ".[dev]"
```

To get exactly the versions the verification used, install from the lock file instead:

```powershell
.\.venv\Scripts\python.exe -m pip install -r requirements-lock.txt
.\.venv\Scripts\python.exe -m pip install -e . --no-deps
```

**2. Start Kafka** (`setup` only the first time; `start` returns once the broker and the three
topics are ready, and Kafka keeps running in the background).

```powershell
powershell -ExecutionPolicy Bypass -File deploy\kafka\windows\kafka-native.ps1 setup
powershell -ExecutionPolicy Bypass -File deploy\kafka\windows\kafka-native.ps1 start
```

**3. Start the gateway** in its own PowerShell window. The default port is 8000; if that port is
already used by another program (as on the development computer), choose another one:

```powershell
$env:ADIS_PORT = "8010"
.\.venv\Scripts\python.exe -m adis.gateway
```

Swagger UI: http://127.0.0.1:8010/docs

**4. Check, demonstrate, collect** in a third window. `ADIS_GATEWAY_URL` tells the collectors,
the demo and the doctor where the gateway is (not needed when it runs on port 8000).

```powershell
$env:ADIS_GATEWAY_URL = "http://127.0.0.1:8010/api/security-event"
.\.venv\Scripts\adis-doctor.exe                                  # what works, what is missing
.\.venv\Scripts\adis-demo.exe                                    # safe fixtures -> all 3 topics
.\.venv\Scripts\adis-winlog.exe --once --backfill-minutes 60     # real System/Application events
.\.venv\Scripts\adis-consume.exe --summary                       # what is stored in Kafka
```

**5. Store in PostgreSQL (optional).** Once: create secrets and the local database, then run
the Kafka-to-PostgreSQL writer in its own window (details: [docs/DATABASE.md](docs/DATABASE.md)).

```powershell
powershell -ExecutionPolicy Bypass -File deploy\postgres\new-dev-secrets.ps1           # once
powershell -ExecutionPolicy Bypass -File deploy\postgres\windows\postgres-native.ps1 setup    # once
powershell -ExecutionPolicy Bypass -File deploy\postgres\windows\postgres-native.ps1 init     # once
powershell -ExecutionPolicy Bypass -File deploy\postgres\windows\postgres-native.ps1 start
.\.venv\Scripts\adis-db.exe upgrade
.\.venv\Scripts\adis-db-writer.exe
```

**6. Stop.** Ctrl+C in the gateway and writer windows, then:

```powershell
powershell -ExecutionPolicy Bypass -File deploy\kafka\windows\kafka-native.ps1 stop
powershell -ExecutionPolicy Bypass -File deploy\postgres\windows\postgres-native.ps1 stop
```

Stored events stay in `.adis\kafka\data`. All local state (Kafka, checkpoints, capture status)
is under `.adis\`, which is git-ignored.

## Diagnostics: adis-doctor

Read-only checks; it changes nothing and needs no administrator rights.

```powershell
.\.venv\Scripts\adis-doctor.exe
.\.venv\Scripts\adis-doctor.exe --gateway-url http://127.0.0.1:8010/api/security-event --bootstrap-servers localhost:9092
```

It checks the Python version, the installed packages, the four TOML files and the gateway
settings, the gateway (`/health`, `/health/ready`), Kafka and its topics, whether the System,
Application and Security logs can be read from this window, whether Npcap is installed, and
what is in `.adis\`. Each line is `[ OK ]`, `[WARN]` (something optional is missing, with a hint),
`[FAIL]` or `[INFO]`. Exit code 1 only if a check failed.

## End-to-end demo: adis-demo

Sends the **safe test fixtures** through the real collector code, the running gateway and
Kafka, then reads every record back from Kafka (by topic, partition and offset, comparing the
`adis-event-uid` header):

| Fixtures | Collector code used | Topic |
|---|---|---|
| 9 Windows System/Application events (XML) | event log parser + system mapping | `system_logs`: 7 events (2 filtered by the default rules) |
| 11 Windows Security events (XML) | authentication mapping + activity records | `auth_events`: 8 `auth_events` + 2 `user_behavior` (3 not selected by default) |
| `lab_sample.pcapng` (24 packets) | packet parser + flow aggregator | `network_flows`: 13 flows |

```powershell
.\.venv\Scripts\adis-demo.exe --gateway-url http://127.0.0.1:8010/api/security-event
```

The output ends with `RESULT: 30 of 30 events acknowledged by Kafka and read back.` Exit codes:
0 = all read back, 1 = some were not, 2 = gateway not ready. The fixtures use the made-up host
`win-lab-01`, sensor `adis-demo-sensor` and documentation IP addresses, so they are easy to tell
apart from real data. No real log, account or network interface is read. Running the demo again
sends the same events with the same `event_uid`s; `adis-consume --summary` then counts them as
duplicates.

## Kafka (local, single node)

Apache Kafka 4.3.1 in KRaft mode (no ZooKeeper), on `127.0.0.1:9092` only, with the topics
`system_logs`, `auth_events` and `network_flows`. This is a development broker: one node,
replication factor 1, no TLS or authentication. An acknowledgement means that broker wrote the
record; it is not protected against losing that broker's disk.

### Kafka directly on Windows (verified)

`deploy\kafka\windows\kafka-native.ps1` needs Java 17+. `setup` downloads Kafka 4.3.1 from
downloads.apache.org once, verifies its SHA-512 checksum and unpacks it into `.adis\kafka`;
`start` runs the broker on 127.0.0.1:9092 only and creates the three topics. Data stays in
`.adis\kafka\data`. Development only: Apache does not officially support Kafka on Windows.

```powershell
powershell -ExecutionPolicy Bypass -File deploy\kafka\windows\kafka-native.ps1 setup
powershell -ExecutionPolicy Bypass -File deploy\kafka\windows\kafka-native.ps1 start
powershell -ExecutionPolicy Bypass -File deploy\kafka\windows\kafka-native.ps1 status
powershell -ExecutionPolicy Bypass -File deploy\kafka\windows\kafka-native.ps1 stop
```

### Kafka in Docker (alternative, not verified on this computer)

`deploy/kafka/compose.yaml` runs the same setup in Docker Desktop, which needs WSL 2 on Windows.
If Docker Desktop reports "no virtualization available", run `wsl --install --no-distribution`
in an administrator PowerShell, restart Windows, then start Docker Desktop.

```powershell
docker compose -f deploy/kafka/compose.yaml up -d     # start and create topics
docker compose -f deploy/kafka/compose.yaml ps        # kafka should be "healthy"
docker compose -f deploy/kafka/compose.yaml stop      # stop, keep stored events
docker compose -f deploy/kafka/compose.yaml down -v   # remove, including stored events
```

### Topic routing

| Category | Topic |
|---|---|
| `system_logs` | `system_logs` |
| `auth_events` | `auth_events` |
| `network_flows` | `network_flows` |
| `user_behavior` | `auth_events` |

The specification (adis.pdf, section 2) names three topics and lists user behaviour as coming
from authentication and access logs, so `user_behavior` events go to `auth_events`. They keep
`"category": "user_behavior"` in the message and in the `adis-category` header.

Each record: value = the normalized event as JSON (same as the API response), key = hostname
(keeps one host's events in order), headers = `adis-event-uid`, `adis-category`,
`adis-schema`, `content-type`.

### Verification consumer

Prints events without analysing them. It joins no consumer group and commits no offsets.

```powershell
.\.venv\Scripts\adis-consume.exe --from-beginning --idle-timeout 10
.\.venv\Scripts\adis-consume.exe --topic auth_events --from-beginning --event-uid <uuid> --idle-timeout 10
.\.venv\Scripts\adis-consume.exe --summary
```

`--summary` reads all topics from the beginning and prints, per topic, the number of records,
distinct `event_uid`s and duplicates, and the category/source mix; it stops after 5 s without
new records. Exit codes: 0 = done, 1 = `--event-uid` not found, 2 = Kafka unreachable.

## Run the gateway

```powershell
.\.venv\Scripts\python.exe -m adis.gateway
```

The server listens on `http://127.0.0.1:8000` by default (`ADIS_HOST`, `ADIS_PORT`). At startup it
logs whether Kafka is enabled and where. Equivalent commands: `.\.venv\Scripts\adis-gateway.exe`,
or `.\.venv\Scripts\uvicorn.exe adis.gateway.main:app --reload` for auto-reload while coding.

| URL | Purpose |
|---|---|
| `/docs` | Swagger UI, with example events in the request-body drop-down |
| `/health` | Liveness check |
| `/health/ready` | Readiness: Kafka reachable and topics present (503 otherwise) |
| `POST /api/security-event` | Validate, normalize and publish one event |

Publishing errors:

| HTTP | `error.code` | Meaning |
|---|---|---|
| 503 | `kafka_unavailable` | Cannot reach Kafka. Not written, unless the message says the outcome is unknown |
| 503 | `kafka_topic_missing` | The topic does not exist. Not written |
| 504 | `kafka_timeout` | No acknowledgement in time. May or may not be written |
| 502 | `kafka_publish_failed` | Kafka rejected the record. Not written |

503/504 responses carry `Retry-After`, `retryable: true` and the `event_uid`; retry with the
same `event_uid` so a duplicate can be recognised downstream. Invalid events get 422 with the
failing fields (submitted values are never echoed) and are never written to Kafka.

With `ADIS_KAFKA_ENABLED=false` the gateway only validates and answers
`"status": "validated_only"`; collectors treat that as *not delivered* unless started with
`--allow-validated-only`.

## Windows Event Log collector

Reads the **System** and **Application** logs of this computer through the native Windows
Event Log API (pywin32: `EvtQuery`/`EvtNext`/`EvtRender`), converts each selected event to the
ADIS schema and posts it to the gateway. Every event goes to the `system_logs` topic with
`"source": "windows_eventlog"` and `"category": "system_logs"`. No administrator rights are
needed, and audit policies are never changed.

```powershell
.\.venv\Scripts\python.exe -m adis.collectors.windows_eventlog --config config\windows_eventlog.toml
.\.venv\Scripts\python.exe -m adis.collectors.windows_eventlog --dry-run --once --backfill-minutes 60
```

`.\.venv\Scripts\adis-winlog.exe` is the same command. Stop it with Ctrl+C.

| Option | Meaning |
|---|---|
| `--config FILE` | Settings file (default `config\windows_eventlog.toml`) |
| `--gateway-url URL` | Gateway endpoint (default: `ADIS_GATEWAY_URL`, else the config file) |
| `--once` | One poll, then exit |
| `--dry-run` | Print what would be sent; send nothing, save no checkpoint |
| `--backfill-minutes N` | First run only: also collect the last N minutes |
| `--state-file FILE` | Checkpoint file (default `.adis\windows_eventlog_state.json`) |
| `--allow-validated-only` | Count `validated_only` answers as delivered (testing without Kafka) |

How it behaves:

- **No history by default.** On the first run each channel starts at its newest event.
  `initial_backfill_minutes` / `--backfill-minutes` collects a recent window instead.
- **No duplicates across restarts.** The last handled `EventRecordID` per channel is saved in
  the state file. Each event gets a deterministic `event_uid` (UUIDv5 of computer, channel,
  record ID and time), so an event that is resent after a failure carries the same ID.
- **At-least-once delivery.** The checkpoint moves past an event only after the gateway
  confirms Kafka stored it (or the event was filtered out or permanently rejected). If the
  gateway or Kafka is down, the collector pauses (5 s, doubling to 60 s) and resumes from
  the same record; the Windows log keeps the events meanwhile. If the log fills up and
  overwrites records before they are collected, or is cleared, a warning says so.
- **Unavailable channels** (missing, access denied) are reported and retried every 60 s;
  other channels keep working.

Filtering (per channel in the TOML file): events whose level is in `levels`, plus
`extra_event_ids` at any level, minus `exclude_event_ids` and `exclude_providers`. Defaults:
critical, error and warning events, plus selected informational events such as 7045 (new
service), 104 (log cleared), 1074 (shutdown requested), 12/13 (OS start/stop), 1 (time change)
and Windows Installer installs/removals.

What is sent: Event ID, record ID, channel, provider, level, task, opcode, keywords, process
ID, and the event's own data fields. Privacy rules (`[privacy]` in the TOML file):

- data fields whose names look like secrets are dropped (listed in `event_data_omitted`);
  text such as `password=...`, `Bearer ...` or JWTs is replaced by `[REDACTED]`;
- values are cut to 256 characters, at most 32 fields;
- the full message text is **not** sent unless `include_message = true`;
- personal account SIDs are **not** sent unless `include_user_sid = true` (SYSTEM, LOCAL
  SERVICE and NETWORK SERVICE are sent as `username`);
- logs never contain event content, only record IDs, event IDs and event types.

Severity mapping: Critical -> critical, Error -> high, Warning -> medium, Information and
Verbose -> informational.

## Windows authentication collector

Reads logon/logoff events from this computer's **Security** log and sends them to the gateway
(`"source": "windows_security_log"`). Settings: `config\windows_auth.toml`.

| Event | `event_type` | `username` | Other fields (only when Windows recorded them) |
|---|---|---|---|
| 4624 logon | `logon_success` | account logged on | `auth_outcome: success`, logon type, logon ID, source IP/port, workstation, authentication package, logon process, process name, elevated token |
| 4625 failed logon | `logon_failure` | account tried (see below) | `auth_outcome: failure`, `failure_reason`, status codes, logon type, source IP/port, workstation |
| 4634 logoff | `logoff` | account logged off | logon type, logon ID |
| 4648 explicit credentials | `explicit_credential_logon` | account that acted | `target_account`, `target_server`, source IP, process name (no outcome: Windows does not record one) |
| 4740 account locked out | `account_locked_out` | locked account | `caller_computer`, `subject_account` |
| 4647 user-requested logoff (off by default) | `logoff_requested` | account | logon ID |

All of them are category `auth_events` and go to the Kafka topic `auth_events`.

**Activity metadata.** An interactive logon (4624) or logoff (4634) of a person also produces a
second record: `event_type` `user_session_started` / `user_session_ended`, category
`user_behavior` (also routed to `auth_events`), with `"record_kind": "activity_metadata"`,
`derived_from_event_uid`, logon type and logon ID, and, when the matching logon was collected
by the same running collector, `session_started_at` and `session_duration_seconds`. These
records only describe that a session started or ended; they are **not** threat detection.
Logon types 2, 7, 10, 11 count as interactive; service and system accounts (SYSTEM, DWM-*,
UMFD-*, machine accounts...) get no activity records.

**Permissions.** Reading the Security log needs an elevated PowerShell ("Run as
administrator") or membership of the local **Event Log Readers** group (an administrator
adds the account; then sign out and in). The collector never changes group membership or
audit policies. Without access it stops with exit code 3 and explains this.

**Audit policy.** Windows only writes these events if it audits them. Windows 11 defaults
normally cover them (Logon: success and failure; Logoff: success; User Account Management:
success). To check, read-only, in an elevated PowerShell:

```powershell
auditpol /get /category:"Logon/Logoff"
auditpol /get /subcategory:"User Account Management"
```

**Privacy.** Only the fields in the table are sent; placeholders such as `-` are treated as
not recorded. SIDs are left out (`include_user_sid`), logon GUIDs and message text are never
sent. A failed logon for a name that is not an account (status `0xc0000064`) does not include
the typed name, because it may be a password typed into the user name box. Events recorded on
another computer are skipped.

```powershell
# in an elevated PowerShell (or as a member of Event Log Readers)
.\.venv\Scripts\python.exe -m adis.collectors.windows_auth --dry-run --once --backfill-minutes 60
.\.venv\Scripts\python.exe -m adis.collectors.windows_auth --gateway-url http://127.0.0.1:8010/api/security-event
```

Alternative without keeping an elevated window open: export once (elevated), then read the
file as a normal user. `.\.venv\Scripts\adis-winauth.exe` is the same command.

```powershell
wevtutil epl Security C:\adis-exports\security.evtx
.\.venv\Scripts\python.exe -m adis.collectors.windows_auth --evtx C:\adis-exports\security.evtx --dry-run
```

Real test events you can create safely: lock the screen (Win+L) and unlock it (4624 type 7 and
4634); or run `runas /user:adis-no-such-user cmd` and type any password (4648, and a 4625 whose
name is withheld). Do not try to trigger 4740 with a real account: it locks that account.

## PCAP flow processor (offline)

Reads PCAP or PCAPNG files from your own lab, aggregates the packets into **directional
5-tuple flows** and sends one `network_flows` event per flow to the gateway (Kafka topic
`network_flows`). Only process captures you own or are authorized to analyze. Nothing is
captured live, scanned or sent on the network; the files are only read.

```powershell
.\.venv\Scripts\python.exe -m adis.collectors.pcap C:\lab-captures\day1.pcapng --gateway-url http://127.0.0.1:8010/api/security-event
.\.venv\Scripts\python.exe -m adis.collectors.pcap C:\lab-captures\day1.pcap --dry-run
```

`.\.venv\Scripts\adis-pcap.exe` is the same command. Several files can be given at once.

| Option | Meaning |
|---|---|
| `--sensor NAME` | Capture point, sent as `hostname` (default: this computer's name) |
| `--idle-timeout S` / `--active-timeout S` | Flow windows (default 30 s / 120 s of capture time) |
| `--allow-network CIDR` | Only report flows touching this network (repeatable) |
| `--max-packets N` | Read at most N packets per file |
| `--give-up-after S` | Stop if the gateway/Kafka does not accept a flow for S seconds (default 300) |
| `--dry-run` | Print the flow events instead of sending them |
| `--allow-validated-only` | Count `validated_only` gateway answers as delivered (testing without Kafka) |

How it works:

- **Parser:** Scapy (maintained) reads PCAP and PCAPNG one packet at a time. Its decoding is
  limited to link, IP and TCP/UDP headers, so application payloads are never parsed; their
  bytes are only counted. Ethernet, VLAN, Linux cooked, loopback and raw-IP captures, IPv4 and
  IPv6 (including extension headers) are supported.
- **Per packet:** timestamp, source/destination IP and port, protocol, IP length, frame length,
  TCP flags. MAC addresses and payloads are not kept.
- **Flows:** one flow per direction of (source IP, destination IP, protocol, source port,
  destination port), as in NetFlow. A flow ends after `idle_timeout_seconds` without packets,
  after `active_timeout_seconds` (long flows are reported in pieces), when the flow table is
  full (`max_active_flows`), or at the end of the file. Times are the capture's own.
- **Per flow:** first/last seen, duration, packets, bytes (IP lengths, like NetFlow octets),
  frame bytes, TCP flags seen and how often, end reason.
- **Robustness:** non-IP frames (ARP...) and malformed packets are counted and skipped;
  protocols without ports (ICMP, GRE...) and later IP fragments become flows without ports; a
  damaged file is read up to the damage.
- **Large files:** packets are streamed and flows sent as they end, so memory stays bounded
  (a test processes an 11 MB capture with a peak below a quarter of its size). Speed is about
  10,000 packets per second.

Each event has `"source": "pcap"`, `"event_type": "pcap_flow"` and
`metadata.flow_source = "pcap_derived"` with a note saying it was built by ADIS from a packet
capture. **It is not a NetFlow/IPFIX exporter record**; a future NetFlow/IPFIX collector will use
`"flow_source": "exporter"`. The `event_uid` is derived from the capture point and the flow, so
processing the same file again produces the same IDs (recognisable duplicates). No severity is
set: a capture does not report one.

The test capture `tests/pcap_flows/fixtures/lab_sample.pcap` (and `.pcapng`) is built by
`tests/pcap_flows/build_fixtures.py`: 24 packets with documentation addresses and zero-byte
payloads, including IPv6, VLAN, ICMP, GRE, a fragment, ARP and two malformed packets.

## Live capture (Npcap)

Captures packet **headers** on one interface you choose, aggregates them with the same flow
logic as offline PCAP processing and streams the flows to the gateway (Kafka topic
`network_flows`). Settings: `config\live_capture.toml`.

**Requirement: Npcap**, installed by you from https://npcap.com (administrator rights needed).
ADIS never installs drivers or asks for elevation. TShark/Wireshark is not needed. If you install
Npcap with "Restrict Npcap driver's access to Administrators only", capture needs an elevated
PowerShell. Without Npcap, the command explains this and stops; offline PCAP processing keeps
working. **Npcap is not installed on the development computer, so live capture itself has not
been run yet** (see the verification report).

```powershell
.\.venv\Scripts\python.exe -m adis.collectors.livecapture --list-interfaces
.\.venv\Scripts\python.exe -m adis.collectors.livecapture --interface "Ethernet 3" --duration 60 --gateway-url http://127.0.0.1:8010/api/security-event
```

`.\.venv\Scripts\adis-live-capture.exe` is the same command.

Safeguards:

- **Explicit interface**: `--interface` must name an interface exactly (name, `#index` or
  description from `--list-interfaces`); there is no default. `allowed_interfaces` can restrict
  the choice further.
- **Explicit confirmation**: the plan (interface, mode, filter, duration, destination) is shown
  and capture starts only after you type `YES`; scripts must pass `--yes`.
- **Own traffic only by default**: promiscuous mode is off, and a capture filter in the driver
  keeps only packets to or from the interface's own addresses (checked again in Python).
  `--promiscuous` is for lab networks you are authorized to monitor and requires
  `--allow-network CIDR`, which then limits the capture to those networks.
- **Bounded**: `--duration` (default 60 s, never more than `max_duration_seconds`, 3600 s),
  optional `--max-packets`, Ctrl+C at any time.
- **Headers only**: only the first 160 bytes of each packet are captured (`snaplen`), Scapy
  decodes only link/IP/TCP/UDP headers, payloads are never parsed or stored, MAC addresses are
  not kept. ADIS's own gateway and Kafka traffic is excluded from the capture.
- **Passive**: nothing is sent on the captured network; no scanning, no interception.

While capturing, a status line is logged every 10 s and written to
`.adis\live_capture_status.json` (packets, not-local, malformed, queue drops, active flows,
flows delivered/pending/rejected). Flows end after 30 s idle (on the clock, even without new
packets), after 120 s active, or when the capture stops (`end_reason: capture_stopped`). If the
gateway or Kafka is down, finished flows wait (bounded) and are retried; after 120 s the capture
stops and reports how many flows could not be delivered. Exit codes: 0 done, 2 usage or
safeguard refusal, 3 capture not possible (Npcap missing, access denied, bad filter),
4 flows not delivered, 5 capture error.

Live flows use `"source": "live_capture"` with `capture_mode: live_interface`,
`capture_interface`, `promiscuous` and `snaplen` in the metadata; like PCAP files they are
`event_type: pcap_flow` with `flow_source: pcap_derived`.

## Centralized flow collector (NetFlow v5/v9, IPFIX)

Receives flow exports from **authorized** routers, switches and firewalls, decodes them with
GoFlow2, normalizes every record (`source: network_flow_collector`, `event_type: network_flow`,
`flow_source: exporter`) and sends batches to `POST /api/security-events/batch`. Full design,
visibility limits (VLANs, NAT, sampling, encryption) and scaling notes:
[docs/NETWORK_FLOW_MONITORING.md](docs/NETWORK_FLOW_MONITORING.md).

```powershell
powershell -ExecutionPolicy Bypass -File deploy\goflow2\windows\goflow2-setup.ps1   # once
.\.venv\Scripts\adis-flow-collector.exe --config config\flow_collector.toml
.\.venv\Scripts\adis-flow-simulate.exe --collector 127.0.0.1:2055 --edge-cases       # SYNTHETIC test exports
```

* Only exporters listed in `config\flow_collector.toml` are accepted (the shipped entries are the
  four simulated lab exporters, marked `synthetic = true`); records from other addresses are
  counted and refused.
* It listens on `127.0.0.1` unless an approved management interface is configured
  (`allow_non_loopback = true`); never `0.0.0.0`. ADIS does not touch firewalls or devices.
* Counters as exported; sampling kept separate (`sampling_interval`, `counts_are_sampled`);
  bidirectional records keep reverse counters; missing fields are not invented.
* Duplicate records skipped, sequence gaps / reordering / restarts reported, bounded queue with
  backpressure, undelivered flows written to a file at shutdown (`--replay`), status in
  `.adis\flow_collector_status.json`.

## Network flow summaries

```powershell
.\.venv\Scripts\adis-flow-summary.exe --from-beginning --pretty            # from Kafka network_flows
.\.venv\Scripts\adis-flow-summary.exe --input events.jsonl --anonymize truncate
```

1- and 5-minute windows: overview, device communication, segments (VLAN, configured subnets,
between subnets, internal/external), top talkers, protocols, coverage and counting notes.
Overlapping observations of several exporters are counted once; sampled counts are scaled only
in "estimated" fields. Settings: `config\flow_summary.toml`. Example output (synthetic):
[docs/examples/network_summary.example.json](docs/examples/network_summary.example.json).

## PostgreSQL storage

`adis-db-writer` consumes the three Kafka topics and stores events in PostgreSQL (`adis_db`,
schema `adis`): network flows, Windows system events, authentication and user-activity
metadata, inventory (segments, assets, exporters), flow summaries, ingestion history, collector
health and processing errors. One transaction per batch, Kafka offsets committed afterwards,
idempotent writes (at-least-once, duplicates recognised by `event_uid`). Read-only API
(`ADIS_DB_API_ENABLED=true`, header `X-ADIS-API-Key`): `/api/database/health`,
`/api/network/flows`, `/api/network/summary`, `/api/network/assets`, `/api/network/segments`,
`/api/security/system-events`, `/api/security/auth-events`, `/api/security/user-activity`,
`/api/collectors/status`.

```powershell
.\.venv\Scripts\adis-db.exe check                 # logins, revision, tables, partitions
.\.venv\Scripts\adis-db.exe summarize --hours 1    # flow_summaries
.\.venv\Scripts\adis-db.exe backup                 # pg_dump + SHA-256
.\.venv\Scripts\adis-db.exe restore-test <dump>    # verify in a temporary database
.\.venv\Scripts\adis-db.exe retention report       # nothing is deleted without approval
.\.venv\Scripts\adis-db.exe seed-synthetic --yes   # SYNTHETIC development data only
```

Everything about the schema, ERD, roles, migrations, delivery guarantees, performance, retention,
backups and troubleshooting: [docs/DATABASE.md](docs/DATABASE.md).

## Tests

```powershell
.\.venv\Scripts\python.exe -m pytest
.\.venv\Scripts\python.exe -m ruff check .
```

The default run (713 tests, of which 63 are opt-in and skipped) needs no broker, no database, no
Npcap and no administrator rights. Unit tests use an in-memory Kafka fake (`tests/conftest.py`), a simulated
event log and a simulated capture source. `tests/test_phase1_contract.py` sends every collector's
fixture output through the real FastAPI app and producer into the fake Kafka and checks routing,
the shared schema, duplicates, malformed events and an unavailable Kafka.

Opt-in tests against real systems:

```powershell
# needs Kafka running on localhost:9092
$env:ADIS_KAFKA_INTEGRATION = "1"; .\.venv\Scripts\python.exe -m pytest -m kafka

# reads this computer's real event logs (read-only, nothing is sent); the Security log
# tests that need access are skipped in a non-elevated window
$env:ADIS_WINEVT_LIVE = "1"; .\.venv\Scripts\python.exe -m pytest -m windows_eventlog

# runs the real GoFlow2 binary on 127.0.0.1 with simulated exporters
$env:ADIS_GOFLOW2_LIVE = "1"; .\.venv\Scripts\python.exe -m pytest -m goflow2

# needs the local PostgreSQL; every test uses a temporary database (adis_db is never touched)
$env:ADIS_DB_INTEGRATION = "1"; .\.venv\Scripts\python.exe -m pytest -m postgres

# write throughput, storage and query plans on 100 000 synthetic flows (temporary database)
.\.venv\Scripts\python.exe -m adis.db.benchmark --rows 100000
```

The Windows Event Log and authentication tests use XML fixtures in
`tests/windows_eventlog/fixtures/` (made-up lab data in the real Windows format). The PCAP tests
use `tests/pcap_flows/fixtures/`. All fixtures use made-up names and documentation IP ranges.

## Configuration

Gateway settings come from `ADIS_*` environment variables or a `.env` file (see `.env.example`).
Collector settings are in the TOML files under `config\` (the shipped files equal the built-in
defaults; a test checks this).

| Variable | Default | Meaning |
|---|---|---|
| `ADIS_HOST` / `ADIS_PORT` | `127.0.0.1` / `8000` | Listen address |
| `ADIS_RELOAD` | `false` | Auto-reload on code changes |
| `ADIS_LOG_LEVEL` | `info` | `debug`, `info`, `warning`, `error`, `critical` |
| `ADIS_DOCS_ENABLED` | `true` | Serve `/docs`, `/redoc`, `/openapi.json` |
| `ADIS_MAX_BODY_BYTES` | `65536` | Larger request bodies get HTTP 413 |
| `ADIS_MAX_METADATA_BYTES` | `16384` | Size limit of `metadata` as JSON |
| `ADIS_MAX_METADATA_DEPTH` | `5` | Nesting limit of `metadata` (the object itself is level 1) |
| `ADIS_MAX_FUTURE_SKEW_SECONDS` | `300` | How far in the future a timestamp may be |
| `ADIS_KAFKA_ENABLED` | `true` | `false` = validate only (`"status": "validated_only"`) |
| `ADIS_KAFKA_BOOTSTRAP_SERVERS` | `localhost:9092` | Kafka address |
| `ADIS_KAFKA_CLIENT_ID` | `adis-gateway` | Producer client id |
| `ADIS_KAFKA_PUBLISH_TIMEOUT_SECONDS` | `10` | Wait this long for the acknowledgement |
| `ADIS_KAFKA_CONNECT_TIMEOUT_SECONDS` | `5` | Wait this long when connecting |
| `ADIS_KAFKA_RECONNECT_BACKOFF_SECONDS` | `2` | Pause between connection attempts while Kafka is down |
| `ADIS_GATEWAY_URL` | (none) | Read by the collectors, `adis-demo` and `adis-doctor` from the environment (not from `.env`); `--gateway-url` wins |
| `ADIS_MAX_BATCH_BODY_BYTES` / `ADIS_MAX_BATCH_EVENTS` | `4194304` / `1000` | Limits of `POST /api/security-events/batch` |
| `ADIS_DB_HOST` / `ADIS_DB_PORT` / `ADIS_DB_NAME` | `127.0.0.1` / `5432` / `adis_db` | PostgreSQL |
| `ADIS_DB_SUPERUSER_PASSWORD`, `ADIS_DB_MIGRATOR_PASSWORD`, `ADIS_DB_INGEST_PASSWORD`, `ADIS_DB_READONLY_PASSWORD` | (none) | Only in `.env` (git-ignored) or the environment |
| `ADIS_DB_POOL_SIZE` / `ADIS_DB_MAX_OVERFLOW` / `ADIS_DB_CONNECT_TIMEOUT_SECONDS` / `ADIS_DB_STATEMENT_TIMEOUT_MS` | `5` / `5` / `5` / `15000` | Connection pool and timeouts |
| `ADIS_DB_API_ENABLED` | `false` | Read-only database API |
| `ADIS_API_READ_KEY` / `ADIS_API_AUTH_READ_KEY` | (none) | API keys; the second one also reads authentication data |
| `ADIS_DB_ACCOUNT_PSEUDONYMIZATION` / `ADIS_DB_PSEUDONYMIZATION_KEY` | `off` | `hmac`: store account names as keyed pseudonyms |

No secrets are needed; nothing listens on anything but 127.0.0.1.

## Event schema

| Field | Required | Notes |
|---|---|---|
| `event_uid` | output: always | UUID. Optional on input; generated when missing |
| `timestamp` | yes | ISO 8601 with a UTC offset; normalized to UTC (`...Z`) |
| `source` | yes | Collector name, e.g. `windows_eventlog`, `pcap`, `syslog` |
| `hostname` | yes | Lower-cased |
| `event_type` | yes | snake_case, e.g. `logon_failure` |
| `category` | yes | `system_logs`, `auth_events`, `network_flows`, `user_behavior` |
| `source_ip`, `destination_ip` | no | IPv4 or IPv6 |
| `username` | no | As reported by the source |
| `severity` | no | `informational`, `low`, `medium`, `high`, `critical` |
| `metadata` | no (defaults to `{}`) | Source-specific JSON object |

Rules:

- **Windows Event IDs are not identifiers.** Send them as `metadata.windows_event_id`
  (integer 0-65535) and the record number as `metadata.windows_record_id`. `event_uid` is the
  only unique identifier; `"4625"` there is rejected.
- **No secrets.** Metadata keys that look like passwords, tokens, API keys or other secrets are
  rejected. Error responses never echo submitted values.
- Unknown top-level fields are rejected; put extra details in `metadata`.

The schema version travels in the `adis-schema` Kafka header (`adis.security_event.v1`).
Example events are in `src/adis/examples/events/` (`valid/` and `invalid/`). They use only
documentation IP ranges and made-up lab names.

## Known limitations

- **Single-node development Kafka**: no replication, TLS or authentication; localhost only.
  Records are kept for 7 days (`log.retention.hours=168`).
- **At-least-once, not exactly-once**: duplicates are possible after retries or re-runs and are
  recognisable by `event_uid`; nothing removes them in Phase 1.
- **Authentication events need access you grant**: elevated PowerShell or Event Log Readers.
- **Live capture needs Npcap**, which you install yourself; until then only offline PCAP works.
- **Docker path needs WSL 2**; the native Kafka script is the verified alternative.
- **NetFlow/IPFIX collection is verified with simulated exporters only**; no real network device
  was available. sFlow is supported by GoFlow2 but untested.
- **PostgreSQL runs natively** (EnterpriseDB zip, SHA-256 pinned); the Docker Compose file is
  prepared but untested until WSL 2 is installed.
- **Linux collectors** (syslog/auditd) are optional in the specification and not implemented.
- Kafka on Windows is not officially supported by Apache; use it for development only.

## Layout

```
deploy/kafka/compose.yaml       local Kafka (KRaft) + topic creation (Docker)
deploy/kafka/windows/           kafka-native.ps1: the same Kafka without Docker
config/windows_eventlog.toml    Windows Event Log collector settings
config/windows_auth.toml        authentication collector settings
config/pcap.toml                PCAP flow processor settings
config/live_capture.toml        live capture settings and safeguards
config/flow_collector.toml      flow collector: listen address, exporters, buffering
config/flow_summary.toml        flow summaries: windows, networks, priorities, anonymization
deploy/goflow2/                 GoFlow2 setup script and output mapping
deploy/postgres/                PostgreSQL: compose.yaml, roles.sql, native Windows script, secrets
docs/PHASE1_VERIFICATION_REPORT.md   what was tested and verified, and what was not
docs/NETWORK_FLOW_MONITORING.md flow collector design, visibility, scaling
docs/DATABASE.md                database architecture, ERD, operations, verification
docs/sql/example_queries.sql    example queries
docs/examples/                  example JSON (SYNTHETIC data)
alembic.ini                     Alembic (migrations in src/adis/db/migrations)
requirements-lock.txt           exact package versions used for the verification
src/adis/
  collectors/gateway_client.py  POST to the gateway, classify the answer
  collectors/checkpoint.py      per-channel checkpoint file
  collectors/cli.py             command-line plumbing shared by the collectors
  collectors/windows_eventlog/  reader (pywin32), parser, system mapping, shared collector loop
  collectors/windows_auth/      Security log mapping, activity records, adis-winauth command
  collectors/pcap/              PCAP reader (Scapy), flow aggregator, mapping, adis-pcap command
  collectors/livecapture/       interfaces, Npcap capture source, live loop, adis-live-capture
  common/config.py              settings (ADIS_* variables)
  common/schema/                SecurityEvent / NormalizedSecurityEvent, metadata rules
  common/normalize.py           configurable limits, event_uid assignment
  gateway/main.py               FastAPI app factory and producer lifecycle
  gateway/routes/               /api/security-event, /health
  gateway/errors.py             structured error responses
  gateway/middleware.py         request body size limit
  kafka/topics.py               topics and category routing
  kafka/records.py              record value, key and headers
  kafka/publisher.py            KafkaEventPublisher (acks=all, failure handling)
  kafka/consume.py              adis-consume verification consumer (and --summary)
  collectors/flowcollector/     GoFlow2 process, normalization, exporters, pipeline, adis-flow-collector
  flowsummary/                  windowed traffic summaries, adis-flow-summary
  flowsim/                      SYNTHETIC NetFlow/IPFIX encoders and adis-flow-simulate
  db/                           models, engines, mapping, writer, consumer (adis-db-writer),
                                summaries, maintenance, backup, seed, benchmark, adis-db
  db/migrations/                Alembic environment and revisions
  gateway/routes/query.py       read-only database API
  diagnostics.py                adis-doctor read-only environment checks
  demo.py                       adis-demo end-to-end demonstration with safe fixtures
  examples/events/              example events
tests/                          unit and contract tests (Kafka and event log faked)
tests/windows_eventlog/         collector tests with XML fixtures
tests/pcap_flows/               PCAP tests, fixture captures and their generator
tests/live_capture/             live capture tests with a simulated capture source
tests/flow_collector/           flow collector, summaries, simulator; recorded GoFlow2 output
tests/database/                 PostgreSQL tests in temporary databases (opt-in)
tests/integration/              real-broker, GoFlow2 and live event log tests (opt-in)
```
