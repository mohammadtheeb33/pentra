# ADIS centralized network flow monitoring (Phase 1)

Network-wide flow **metadata** collection from authorized NetFlow v5/v9, IPFIX (and optionally
sFlow) exporters, normalized to the ADIS `SecurityEvent` schema and stored through FastAPI and
Kafka. It is telemetry collection only: no detection, classification or response.

**Documented requirement** (adis.pdf, Phase 1): network flows from NetFlow/IPFIX and PCAP, sent
through FastAPI to the Kafka topic `network_flows`. Everything else here (GoFlow2, the batch
endpoint, the summaries, the counting rules) is a design decision of this implementation.

## Architecture

```
routers / switches / firewalls (authorized exporters, NetFlow v5/v9, IPFIX, optional sFlow)
   │  UDP to the approved collection address only
GoFlow2 2.2.7 (decoding, templates, sampling options)  --JSON lines-->  adis-flow-collector
   exporter allowlist · normalization · duplicate skip · sequence/restart/gap tracking
   bounded queue (backpressure) · batches · retries · undelivered file · status file
   │  POST /api/security-events/batch  (same validation as /api/security-event)
FastAPI gateway ──► Kafka network_flows (acks=all) ──► adis-db-writer ──► PostgreSQL
                                                   └─► adis-flow-summary (1 / 5 min windows)
```

| Component | Code | Command |
|---|---|---|
| Decoder (external, maintained: github.com/netsampler/goflow2, BSD-3) | `deploy/goflow2/` | `goflow2-setup.ps1` (download + SHA-256 check) |
| Collector service | `src/adis/collectors/flowcollector/` | `adis-flow-collector` |
| Flow normalization | `src/adis/collectors/flowcollector/normalize.py` | — |
| Batch ingestion endpoint | `src/adis/gateway/routes/events.py` | `POST /api/security-events/batch` |
| Network flow summary | `src/adis/flowsummary/` | `adis-flow-summary` |
| Synthetic exporters (tests) | `src/adis/flowsim/` | `adis-flow-simulate` (loopback only) |

Why GoFlow2 instead of a Python decoder: Scapy ignores IPFIX enterprise numbers (RFC 5103
reverse counters would be mislabelled), has no variable-length fields and keys templates by ID
only; the `netflow` package was last released in August 2023. GoFlow2 is actively maintained,
handles templates per exporter and observation domain, reads sampling from options templates,
supports private enterprise fields through a mapping file and is built for high throughput.

## Normalized flow event

`category: network_flows`, `source: network_flow_collector`, `event_type: network_flow`,
`hostname` = `metadata.exporter_id` (the configured exporter name; the schema has no top-level
exporter field, so the shared schema is unchanged). Metadata, only when the exporter sent it:

| Field | Meaning |
|---|---|
| `flow_source` | `exporter` (never confused with `pcap_derived` capture flows) |
| `exporter_id`, `exporter_address`, `exporter_type`, `exporter_site` | the authorized exporter |
| `export_protocol`, `observation_domain_id`, `export_sequence`, `sequence_unit` | export header |
| `observation_time` | when the collector received the export (UTC) |
| `flow_start`, `flow_end`, `duration_seconds`, `flow_times_reported` | flow times (UTC); absent if not exported |
| `ip_version`, `protocol_number`, `transport`, `source_port`, `destination_port`, `icmp_type/code` | 5-tuple |
| `packets`, `bytes` | counters **as exported** |
| `sampling_interval`, `sampling_source`, `counts_are_sampled` | sampling (announced, configured or unknown) |
| `ingress_interface`, `egress_interface`, `vlan_id`, `post_vlan_id`, `dot1q_vlan_id`, `tcp_flags` | when exported |
| `direction_model` | `unidirectional` or `bidirectional` |
| `reverse_packets/bytes`, `initiator_*`, `responder_*`, `biflow_direction` | bidirectional records |
| `flow_direction`, `flow_end_reason`, `exporter_flow_id` | IPFIX elements 61, 136, 148 |
| `synthetic_test_data` | `true` only for simulated exporters (`synthetic = true` in the config) |

`event_uid` is a UUIDv5 of the exporter, observation domain, sequence and record content: the
same exported record always gets the same ID (duplicates are recognisable end to end).
Example (synthetic): [examples/network_flow_event.example.json](examples/network_flow_event.example.json).

## Collector behaviour

* **Authorization**: only `[[exporters]]` listed in `config/flow_collector.toml` are accepted;
  other sources are counted (`records_unauthorized`) and logged once, never forwarded.
* **Listening**: `127.0.0.1` by default. A management/monitoring interface address needs
  `allow_non_loopback = true`; `0.0.0.0`/`::` is refused. GoFlow2's metrics port is loopback only.
  ADIS never opens the Windows firewall: an administrator adds a rule limited to exporter IPs.
* **Templates, restarts, reordering**: GoFlow2 keeps templates per exporter/domain; data for an
  unknown template is dropped by GoFlow2 and counted in its metrics; ADIS tracks export sequence
  numbers per (exporter, protocol, domain) and reports estimated missing records (v5/IPFIX:
  records; v9: packets, an upper bound because template-only packets are invisible), late
  (reordered) exports and restarts (large step back, or a v9 uptime reset).
* **Duplicates**: a bounded cache of recent `event_uid`s skips records that arrive twice.
* **Backpressure, no silent loss**: a bounded queue; when full the reader waits, so GoFlow2's own
  queue fills and GoFlow2 drops and counts packets (`packets_dropped`, reported). Gateway or
  Kafka down: batches are retried with backoff; at shutdown, undelivered flows are written to
  `.adis/flow_collector_undelivered.jsonl` (`adis-flow-collector --replay` sends them).
* **Status**: `.adis/flow_collector_status.json` every 10 s: counters (lines read, accepted,
  invalid by reason, unauthorized, duplicates, published, rejected, queued), per-exporter state
  (active/stale/never seen), streams, sampling and GoFlow2 per-exporter metrics.

## Network summary

`adis-flow-summary` (and `adis-db summarize` for PostgreSQL) produce, per 1- and 5-minute
window: A overview, B device communication, C segments (VLAN, configured subnets, between
subnets, internal/external), D top talkers, E protocols, plus `coverage` and `counting`.
Example (synthetic): [examples/network_summary.example.json](examples/network_summary.example.json).

Counting rules: each event once (event_uid); the same directional 5-tuple seen by several
exporters in one window is counted once (configured `exporter_priority`, then unsampled, then
most bytes; the others are reported as `overlapping_observations_suppressed`); `observed` counts
are as exported, `estimated` = observed × sampling interval (unknown sampling counted as
observed); flow counts are never scaled; bidirectional records count both directions.
IP addresses can be truncated or HMAC-pseudonymized (`[anonymization]`).

## What an exporter can see (visibility)

A flow record exists only for traffic that crosses an interface where flow export is enabled.

| Traffic | Visible when |
|---|---|
| Between two hosts in the **same VLAN** | only an exporting switch (or access point) on that VLAN, with flow export on the access ports or VLAN; a router never sees it |
| **Between VLANs** / subnets | the layer-3 device that routes between them (core switch, router, firewall) exports on its SVIs/interfaces |
| **Internet-bound** | the edge router or firewall; with NAT, inside addresses are visible only on the inside interface |
| **Asymmetric routing** | each direction may pass a different device: one exporter may see only one direction; summaries then show one-sided conversations |
| **NAT** | inside and outside records of one conversation have different 5-tuples; they cannot be matched automatically and are both counted (documented limitation) |
| **Sampled exports** (1-in-N) | small flows are often missed entirely; byte/packet estimates scale by N, flow counts cannot be corrected |
| **Encrypted traffic** (TLS, VPN, IPsec) | addresses, ports, sizes and timing only; inside a VPN tunnel only the tunnel endpoints are visible |
| Wireless clients to each other | only if the controller/AP exports flows |

Placement guidance for a university: export at the distribution/core layer (inter-VLAN), at the
internet edge (both inside interfaces of NAT devices), and at data-centre firewalls; add access
layer export only for VLANs that need intra-VLAN visibility. Never assume full coverage: the
summary lists which exporters reported and which expected ones are missing.

## Scaling towards a university network

* **Throughput**: GoFlow2 decodes well beyond what one Python process normalizes; scale the
  ADIS side horizontally: several collector instances, each with its own subset of exporters
  (separate configs/ports), all posting to the gateway; Kafka partitions spread the load.
* **Batching**: up to `ADIS_MAX_BATCH_EVENTS` (1000) per request, one result per event.
* **Bounded memory**: queue size, dedup cache size and GoFlow2 queue are configurable.
* **Storage**: see [DATABASE.md](DATABASE.md) (about 1.1 KB per stored flow including indexes;
  monthly partitions; summaries for long-term views; retention policies).
* **Not yet**: TLS between components, authentication of collectors to the gateway, Kafka ACLs;
  needed before running beyond one trusted host.

## Windows development

```powershell
powershell -ExecutionPolicy Bypass -File deploy\goflow2\windows\goflow2-setup.ps1   # once
$env:ADIS_PORT = "8010"; .\.venv\Scripts\python.exe -m adis.gateway                   # window 1
$env:ADIS_GATEWAY_URL = "http://127.0.0.1:8010/api/security-event"                      # window 2
.\.venv\Scripts\adis-flow-collector.exe --duration 300
.\.venv\Scripts\adis-flow-simulate.exe --collector 127.0.0.1:2055 --edge-cases           # window 3
.\.venv\Scripts\adis-flow-summary.exe --from-beginning --pretty
```

Docker (optional, once WSL 2 works): `deploy/goflow2/compose.yaml` is not provided on purpose:
on Windows the collector starts GoFlow2 itself; on Linux run the same binary or the official
`netsampler/goflow2` image with the same flags (`adis-flow-collector --print-command`) and feed
its output with `adis-flow-collector --input -`.

## Security principles

No credential collection, no payload inspection (flow metadata only), no interception, no
probing (the collector only receives), exporters must be authorized and listed, collection
bound to an approved interface, loopback-only metrics, configurable anonymization for
reports, synthetic data labelled. Real router/switch configuration needs your explicit
approval and the device details; ADIS never connects to or reconfigures network equipment.

## Verification status

Verified on 2026-10-10/11 on this computer with the four **simulated** exporters (no real
network device was available): real GoFlow2 2.2.7 decoding, 18 normalized flows per scenario,
duplicates/unauthorized/invalid handling, sequence gaps (2 missing IPFIX records detected),
reordering and a v9 restart detected, batches through FastAPI into Kafka and PostgreSQL, and a
PostgreSQL outage survived without loss. Not verified: real NetFlow/IPFIX devices, sFlow, high
traffic volumes on the collector side, a non-loopback collection interface.
