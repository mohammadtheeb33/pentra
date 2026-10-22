# ADIS — Adaptive Digital Immune System

ADIS is a **defensive** cybersecurity research platform for autonomous cyber defense,
modeled on the biological immune system. It collects security telemetry, detects
anomalous behavior, recognizes previously observed threats, learns defensive policies,
and measures the quality and safety of every automated decision it makes.

> **Safety first.** Automated response actions run with `DRY_RUN=true` by default. Actions
> that change networks or hosts (blocking addresses, isolating machines, firewall changes,
> honeypot orchestration) are only ever allowed against an explicitly configured, isolated
> laboratory environment. ADIS must never be used against systems you do not own or are not
> explicitly authorized to test.

## Status

**Phase 1 (foundations and ingestion pipeline) passes on PostgreSQL 17 and on the
Supabase Postgres image**, after the Phase 0–1 audit and its remediation
([audit](docs/PHASE_0_1_AUDIT.md), [remediation](docs/PHASE_0_1_REMEDIATION.md),
[verification report](docs/PHASE1_VERIFICATION_REPORT.md)). Hosted verification and
current deployment limits are recorded in [implementation status](docs/IMPLEMENTATION_STATUS.md).
In place:

- centralized configuration (`packages/config`);
- database infrastructure with Alembic migrations (`packages/database`);
- the event envelope and the versioned canonical security event schema
  (`packages/events`);
- the Kafka transport with dead-letter handling (`packages/kafka`);
- Redis access for cache, transient state and rate counters (`packages/redis`);
- structured JSON logging with request and trace correlation, and Prometheus metrics
  (`packages/observability`);
- the ingestion API (`apps/api`), which validates events and enqueues them to Kafka;
- the endpoint agent (`apps/agent`), which tails log files (and, in development, simulates
  authentication and network telemetry), buffers events durably and sends them to the API;
- the normalization pipeline (`apps/normalizer`), which normalizes and deduplicates
  accepted telemetry, keeps the agent registry, stores events in PostgreSQL and
  publishes them to `adis.security.events`.

Phase 2 implements the complete anomaly-detection pipeline:

- the behavioral feature extraction architecture (`packages/features`): versioned
  feature definitions, the `FeatureVector` model and leakage-safe extraction
  functions shared by the stream and training;
- streaming feature generation (`apps/feature_generator`), which scores every event
  of `adis.security.events` with rolling per-host state, and stores and publishes
  one deterministic vector per event (`adis.feature_vectors`, `adis.features`).

Step 2.3 adds the Isolation Forest detector, reproducible training/evaluation and
versioned local artifacts ([guide](docs/ISOLATION_FOREST.md)). It consumes existing
feature vectors and returns normalized component anomaly scores.
Step 2.4 adds one [Model Registry](docs/MODEL_REGISTRY.md), private Supabase artifacts,
explicit activation/rollback and database-enforced deployment uniqueness. The detector
now loads the approved active version; training stops at candidate status.
Step 2.5 adds an independent [statistical detector](docs/STATISTICAL_DETECTOR.md):
host-specific historical baselines, explainable bounded deviation scores and explicit
warm-up metadata. Run it with `python -m apps.detector --statistical`.
Step 2.6 adds a [PyTorch Autoencoder](docs/AUTOENCODER.md) with explicit normal-data
selection, persisted scaling, best-checkpoint training, validation calibration and the
existing private Model Registry. Run `python -m apps.detector --autoencoder` after
training and explicit activation.
Step 2.7 adds the [Anomaly Fusion Engine](docs/FUSION.md). Run
`python -m apps.detector --fusion` to combine the three public result contracts using
configurable weights, persist authoritative `anomaly_results`, and publish versioned
final events with durable recovery. Strict availability is default; degraded scoring
is explicit and fully recorded. See the [Phase 2 verification report](docs/PHASE2_7_VERIFICATION_REPORT.md).
Phase 3 adds the [immune engine](docs/IMMUNE_ENGINE.md). `python -m apps.immune_engine run`
turns final anomalies into threats with lineage, and stores an authoritative
rule-policy recommendation per anomaly, plus an optional shadow recommendation from an
explicitly activated DQN. It executes nothing. Offline, it adds DBSCAN threat
clustering, an RL environment, DQN training and gated rule-vs-DQN evaluation (see the
[Phase 3 audit](docs/PHASE_3_AUDIT.md) and [remediation](docs/PHASE_3_REMEDIATION_REPORT.md)).
Phase 4 adds the [response engine](docs/RESPONSE_ENGINE.md). `python -m apps.response_engine run`
turns authoritative recommendations into controlled responses, read from PostgreSQL:
- it validates and plans each response, and records the safe effects (defensive journal,
  alert, operator notification, monitoring request);
- a high-impact action (rate limit, block, isolation, honeypot) reaches the simulated lab
  controller only through one central safety gate: `DRY_RUN=false`, lab mode, an
  allowlisted lab target, the action enabled, an eligible decision, authorization and a
  human approval;
- every execution and rollback is verified against observed state;
- every step is written to an append-only audit log (`packages/security`);
- operators approve, reject, cancel and roll back with the same command.

With the defaults nothing outside ADIS's own database can change. See the
[Phase 4 audit](docs/PHASE_4_AUDIT.md) and its
[fix verification](docs/PHASE_4_FIX_VERIFICATION.md).
Phase 5 adds [immune memory](docs/IMMUNE_MEMORY.md) to the immune engine:
- deterministic, versioned and privacy-safe behavior fingerprints of threats;
- memory learned only from analysts' classifications and verified Phase 4 outcomes, kept
  in Supabase as append-only evidence and revisioned aggregates, with an optional Redis
  cache;
- a known-threat lookup for every new decision: the rule policy sees recognition and
  false-positive history as visible reason codes, and the shadow DQN its trained
  `known_threat` component.

Memory is advisory: it never executes, approves or authorizes a response, and Phase 4's
gates do not read it. `python -m apps.immune_engine memory learn|rebuild|show` inspects
and repairs it. Phases 4 and 5 were validated together with Phases 0 to 3 in the
[Phase 4 + 5 full system validation](docs/PHASE_4_5_FULL_SYSTEM_VALIDATION.md), which is
also the Phase 5 audit and fix verification.
The current Phase 6 work adds a Next.js operator console and a separate
JWT-protected operator API. **Phase 6 remains partial**: the dashboard does not yet
read Phase 5 immune memory, and the real Supabase browser E2E fixture is absent. See
the [Phase 6 audit](docs/PHASE_6_AUDIT.md),
[completion report](docs/PHASE_6_COMPLETION_REPORT.md) and
[implementation status](docs/IMPLEMENTATION_STATUS.md).
To try the dashboard without a hosted Supabase Auth project, use the
[loopback-only viewer demo](docs/LOCAL_DASHBOARD_DEMO.md).

## Pipeline

```
telemetry → normalization → Kafka → features → anomaly detection → threat scoring
          → threat recognition (immune memory) → policy → response (dry-run) → dashboard
```

Supabase PostgreSQL is the source of truth. Kafka is the event transport. Redis is only
used for caching, fast immune-memory lookup, transient state and rate counters.

## Repository layout

```
apps/            Deployable services: api, detector, immune_engine, response_engine, agent
packages/        Shared libraries: config, events, kafka, database, redis, observability, security
ml/              Offline ML: datasets, training, evaluation, models (artifacts), experiments
frontend/        Next.js realtime dashboard
infrastructure/  Docker, Kafka, Prometheus and Grafana configuration
supabase/        Supabase migrations
tests/           unit, integration and e2e suites
docs/            Architecture, development guide, implementation status
scripts/         Operational and developer scripts
```

## Quick start

Requires Python 3.12, pip ≥ 25.1 and Docker with Compose v2.

```bash
python -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\Activate.ps1
python -m pip install --upgrade "pip>=25.1"
python -m pip install "torch>=2.14,<2.15" --index-url https://download.pytorch.org/whl/cpu
python -m pip install --editable . --group dev
cp .env.example .env             # then fill in the blank secrets (docs/DEVELOPMENT.md)
make check                       # lint, type check, tests, compose validation
make infra-up                    # Kafka, Redis, Prometheus, Grafana
```

To run the whole pipeline locally (agent → API → Kafka → normalizer → PostgreSQL), see
[Run the pipeline locally](docs/DEVELOPMENT.md#run-the-pipeline-locally).

Without GNU make, see [docs/DEVELOPMENT.md](docs/DEVELOPMENT.md) for the equivalent commands.

## Documentation

- [Architecture](docs/ARCHITECTURE.md)
- [Canonical security event schema](docs/EVENT_SCHEMA.md)
- [Data model](docs/DATA_MODEL.md)
- [Ingestion API](docs/API.md)
- [Endpoint agent](docs/AGENT.md)
- [Normalization pipeline](docs/NORMALIZER.md)
- [Behavioral features](docs/FEATURES.md)
- [Streaming feature generation](docs/FEATURE_GENERATOR.md)
- [Isolation Forest training and detection](docs/ISOLATION_FOREST.md)
- [Model Registry, deployment and rollback](docs/MODEL_REGISTRY.md)
- [Statistical host baselines and independent scores](docs/STATISTICAL_DETECTOR.md)
- [Autoencoder training, calibration and inference](docs/AUTOENCODER.md)
- [Anomaly fusion, durable results and recovery](docs/FUSION.md)
- [Immune engine: threats and recommendations](docs/IMMUNE_ENGINE.md) and the [execution eligibility interlock](docs/EXECUTION_ELIGIBILITY.md)
- [Response engine: safety gate, lab actions, rollback and audit trail](docs/RESPONSE_ENGINE.md)
- [Immune memory: fingerprints, learning from verified outcomes, known-threat lookup](docs/IMMUNE_MEMORY.md)
- [End-to-end verification](docs/VERIFICATION.md) and the latest [Phase 1 report](docs/PHASE1_VERIFICATION_REPORT.md)
- [Phase 0–1 audit](docs/PHASE_0_1_AUDIT.md) and its [remediation](docs/PHASE_0_1_REMEDIATION.md)
- [Phase 4 audit](docs/PHASE_4_AUDIT.md) and its [fix verification](docs/PHASE_4_FIX_VERIFICATION.md)
- [Phase 4 + 5 full system validation (Phase 0→5)](docs/PHASE_4_5_FULL_SYSTEM_VALIDATION.md)
- [Development guide](docs/DEVELOPMENT.md)
- [Implementation status](docs/IMPLEMENTATION_STATUS.md)
- [Engineering rules for contributors and AI agents](CLAUDE.md)
