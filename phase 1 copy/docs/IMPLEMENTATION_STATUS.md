# Phase 1 extracted copy status

Updated 2026-10-23. Scope: pentra.pdf section 2, pages 4-5.
Only the collector agent, ingestion API, normalizer and six ingestion support packages remain.
The existing Phase 1 collector behavior is retained from the current primary project; shared configuration,
database registration, Kafka catalogue, deployment, dependencies and tests are narrowed to Phase 1.

Validation: 1665 passed, 67 skipped (65 require service configuration/opt-in E2E; 2 POSIX permissions).
Ruff lint and format checks pass. Strict mypy passes in 208 files. Wheel build and Compose validation pass.
The local import closure is complete, and the ORM registers only agents and security_events.
The historical 17/19 score belongs to the source report, not a new performance evaluation of this extraction.
PostgreSQL rows have not been exported; the complete Phase 1 migration schema and original local evidence are included.

Second audit: 101 local modules imported independently from the built wheel; Docker build and bind sources all present. See ../PHASE1_FILE_AUDIT_AR.md.

## Demo network (2026-10-26)

`infrastructure/demo/compose.yaml` + `scripts/demo_network.py` run a simulated company network on Docker
(office and server segments behind one gateway, plus a SOC segment with the Phase 1 pipeline and read-only viewers).
The Phase 1 agent runs inside the gateway: live capture of the server side, syslog from nginx, dnsmasq and sshd,
and IPFIX from softflowd through GoFlow2; the gateway also writes rotating PCAP files. No collector, API, normalizer,
schema or topic changed. Guide (Arabic): [DEMO_NETWORK_AR.md](DEMO_NETWORK_AR.md).
Verified live: 1278 events from 5 hosts across live_capture, netflow, syslog and authentication; 0 dead letters;
the simulated hosts cannot reach the internet or the SOC segment. 11 new unit tests (tests/unit/demo); unit suite 1678 passed, 2 skipped.
