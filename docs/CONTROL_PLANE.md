# Operator control plane

The operator console does more than read. An administrator can:

- connect a monitored network and run its sensor (or download its agent configuration);
- check whether stored telemetry can train a model, then train an Isolation Forest, an
  Autoencoder or a novelty baseline, and check a baseline for drift;
- activate or retire a model version, and restart fusion to load it;
- start, stop or restart the pipeline services.

All of it goes through one audited path, built like the Phase 4 response engine: the API
**records** a request, a separate **control worker** on the deployment host **executes** it.

## Components

| Piece | Where | Role |
|---|---|---|
| Control endpoints | `apps/operator_api/control.py` | Validate and record requests; reads for every role |
| Contracts | `packages/control/contracts.py` | Closed request models (job parameters, network profiles), allowlists |
| Sensor configuration | `packages/control/sensors.py` | Profile → `AGENT_*` environment, validated by the agent's own `AgentSettings` |
| Readiness | `packages/control/readiness.py` | Split rules applied in SQL before training is queued |
| Storage | `packages/control/repository.py`, migration `b3d71c5e9f20` | `control_jobs`, `network_profiles`, `control_workers`, audit entries |
| Control worker | `apps/control_worker` | Heartbeat and host report, job execution, sensor supervision |
| Console pages | `frontend/app/(console)/networks`, `networks/[id]`, `setup`, `training`, `operations`, `models` | Setup, each network's page (Journey, Sensors, Incidents, Activity, Settings), readiness, jobs with live output, service control |

## Workspaces: each account sees only its own networks

Every monitored network belongs to one **workspace** (migration `e8c41f7a2d63`,
`packages/workspaces`). An operator sees a workspace's networks, events, detections,
threats, responses, agents and sensor jobs only as one of its members:

| Kind | Who is in it | What it holds |
|---|---|---|
| `personal` | Created for each provisioned operator on first use; they are its admin | That operator's networks and their telemetry |
| `shared` | Created by a platform admin; its admins add provisioned operators | A team's networks |
| `lab` | Platform admins (the `admin` operator role) | Telemetry no network claims: replayed datasets, simulators, clients not bound to a network |

How data reaches its workspace: registering a network gives it an agent identity
(`network_profiles.agent_id`). The control worker writes that id into the sensor's
`agent_id` file before the first start, so the agent registers under it. Trigger
`assign_event_network` then sets `security_events.network_id` from the event's agent on
insert; the pipeline itself is unchanged. Detections, threats and responses belong where
their event belongs (`packages/workspaces/scope.py`). A sensor installed by hand on another
computer must be given the same id: the downloaded `.env` starts with it.

The console names the workspace in the `X-ADIS-Workspace` header (the live stream sends it
in its first message); without one, a request acts in the caller's personal workspace, so
older clients see only their own data. Each request re-checks membership. The workspace
selector is at the top of the sidebar, and members are managed under **Settings**.

Platform-wide things stay with platform admins: the host report, platform jobs (training,
models, services), the shared immune memory (learned from every workspace) and the whole
audit journal. Other operators see their own audit entries.

### Connecting the network of this computer (one click)

`POST /networks/this-device` (`{"name": "home", "authorized": true}`) registers the
network this ADIS host reaches the internet through and queues its sensor in one request.
The worker's host report supplies it: `python -m apps.agent interfaces` reads the default
route from the routing table (nothing is sent) and reports the interface, address, router
and private subnet. With Npcap/libpcap the sensor records this computer's flows on that
interface (headers only, promiscuous mode off); without it, its Windows System and
Application logs, and the console explains how to add Npcap. The console shows this as
the first step of an empty workspace and at the top of **Networks**, then follows the
sensor until the first events arrive.

## Who may do what

Every operator role reads (networks, jobs, worker reports, readiness). Every mutation needs
the new permission `control:manage`, granted only to `admin`, and a 10–1000 character
reason. Requests are refused when the worker could only fail (unknown model version, a
version already taken, an archived network, a remote sensor, a duplicate pending request),
with the reason shown in the console.

## Jobs

| Kind | What the worker runs | Result |
|---|---|---|
| `train_isolation_forest` | `python -m ml.training` in the fusion image, split plan from the request | Registry **candidate** + evaluation report |
| `train_autoencoder` | `python -m ml.training.autoencoder_cli` with a `reviewed_normal` policy of the chosen hosts | Registry **candidate** + report |
| `learn_novelty_baseline` | `python -m ml.training.novelty_baseline learn` | Baseline file, its SHA-256, the settings to pin |
| `check_novelty_drift` | `... novelty_baseline check` against a learned baseline | Drift report |
| `activate_model` / `retire_model` | `python -m packages.model_registry activate|retire` with the requester and reason | Registry change (revalidated) |
| `service_action` | `docker compose start|stop|restart` (`up -d` to create) | Container state after the action |
| `start_sensor` / `stop_sensor` | `python -m apps.agent run` with the profile's collectors | Process id, log |
| `train_network_detectors` | `python -m ml.training.network_lifecycle` (all lifecycle kinds): split from the network's data, clean selection, novelty baseline, Isolation Forest, Autoencoder. With `feature_set` 5.0: the network's entity windows, the network's pair and one pair per role with enough data (no novelty baseline; `ml/training/role_detectors.py`) | Network **candidates**, one bundle (not active), the exclusion report; for 5.0 also each role's models or the reason it uses the network's |
| `calibrate_network_fusion` | Joint calibration on the active bundle's shadow results of a period | `fusion_calibration` candidate, a calibrated bundle, the grid |
| `activate_detector_bundle` | The network decides with the bundle (an enforcing network returns to shadow first) | Members, mode |
| `start_detection_test` | A TEST attempt starts now with the pre-registered designs | Attempt, plan, earliest start |
| `evaluate_detection_gates` | The single-look gates of the current attempt; a passed critical gate is recorded | Verdicts, bounds, coverage |
| `set_detection_mode` | `learning`, `shadow`, or `enforcing` (only through passed gates) | From, to |
| `monitor_detection` | Budgets of an enforcing network's last days, novelty drift, optional demotion | Days, exceedances, recommendation |
| `train_known_threat` | The network's known-threat classifier from its graded labels (annex F) | Candidate, label card, confirmed and synthetic TEST results, eligibility, a new bundle |
| `retention_run` | One retention pass in the worker's process (`packages/database/retention.py`); `dry_run` (default true) only counts | Per table: cut-off, rows deleted or counted, batches, the foreign keys that protected rows; the protected networks |
| `build_profiles` | One closed day's entity profiles of an entity-scoped network (`packages/database/profiles.py`); refused for a day already built. Queued automatically for the day just closed (`PROFILES_SCHEDULE_ENABLED`) | Entities, records read, skipped rows, days covered, checksum |
| `set_range_roles` | Replace the roles of an entity-scoped network's address ranges (`packages/database/range_roles.py`, [MODEL_REGISTRY.md](MODEL_REGISTRY.md#role-models-step-221-a)): each range inside the network's, at most once, an empty list removes every role. An active bundle trained for other roles keeps the network out of `enforcing` (`SCOPE_DEFINITION_CHANGED`) until it is trained again | The assignments, the roles in use, the new and previous scope fingerprints |
| `manage_context_entry` | Create, extend or revoke one detection context entry of an entity-scoped network (`packages/database/detection_context.py`, [FUSION.md](FUSION.md#detection-context-entries-step-221-e)). `create` needs the entity (an address inside the network's ranges), the evidence class, the owner and an expiry within 180 days; `extend` moves an expiry (within 180 days of creation); `revoke` ends an entry now. The job's reason is stored with a new entry | The entry id and what changed |

The control worker also checks sensor health every `SENSOR_HEALTH_INTERVAL_SECONDS`
(Step 2.21-f). When an active entity-scoped network's newest event is older than
`SENSOR_SILENT_SECONDS`, it opens a `SILENT` gap in `sensor_gaps` and logs
`detection_capability_reduced`; when events arrive again, it closes the gap. A network
whose sensor never delivered gets no gap.

Training and registry commands run in the **fusion image** (`docker compose run --rm
--no-deps fusion …` with the checkout mounted): the detector rejects artifacts trained with
other library versions. Nothing activates a trained model; activation is its own job, and
detectors load the new version when fusion restarts (the Models page offers it).

Job lifecycle: `queued → running → succeeded | failed | cancelled`. A queued job can be
cancelled at once; a running one is stopped by the worker at its next check (2 s).
Output is redacted and the newest 64 KiB is kept. The request columns never change and
finished jobs are final (trigger `guard_control_jobs`); jobs are never deleted, so the
table is also the journal of what was asked. The shared audit log records
`control.requested`, `control.started`, `control.succeeded|failed|cancelled`,
`control.cancel_requested`, `network.registered|archived|activated`.

### The detection lifecycle (Step 2.12)

A network goes `learning → shadow → enforcing`, each step an administrator's job with a
written reason, requested by an administrator of the network's workspace
(`packages/detection_lifecycle`, [PHASE2_DEVELOPMENT_PLAN.md](PHASE2_DEVELOPMENT_PLAN.md)
2.12):

1. `train_network_detectors` once TRAIN, VAL and the held-out day exist (about 11 days of
   data). It stops with `BASELINE_NOT_REPRESENTATIVE` and the exclusion report when the
   clean TRAIN data would not represent the network (too much excluded, a weekday-hour
   slot lost, a vouched host losing most of its data, one rule excluding a large share),
   unless the request carries a written `override_reason`. Earlier detectors' scores only
   order the report's review list; they exclude nothing.
2. `activate_detector_bundle`, then `set_detection_mode shadow`: the bundle scores every
   vector, the published levels stay model-free.
3. After at least two days of shadow results (`CAL`, one embargo after the training
   data): `calibrate_network_fusion`, then `activate_detector_bundle` with the calibrated
   bundle.
4. One embargo after `CAL`: `start_detection_test`. The designs are the pre-registered
   ones (`DETECTION_GATE_*`); after a failure the failed level's next longer design is
   forced, and no second attempt starts while one is running or passed.
5. `evaluate_detection_gates` any time (verdicts are `pending` until each look);
   `set_detection_mode enforcing` succeeds only when the medium and high gates passed (and
   critical under `FUSION_CRITICAL_GATE=required`).
6. The worker queues `monitor_detection` for every enforcing network once per
   `DETECTION_MONITOR_INTERVAL_SECONDS`; with `DETECTION_AUTO_DEMOTE=true` a sustained
   budget excess returns the network to shadow. Nothing is ever promoted, trained or
   activated automatically.

A refused lifecycle job keeps its report (the reason and what was measured) as its result.

The **Journey** tab of each network's page (`frontend/app/(console)/networks/[id]`; the
old `/lifecycle` address opens the current network there, UX milestone 1 in
[CONSOLE_UX.md](CONSOLE_UX.md)) shows the network's mode, the next step and every condition met or not, its weekday-hour
data coverage, the active bundle (with the known-threat model's role), the current TEST
attempt and its gates, and the journal; administrators request each job above from it,
with a written reason. Its incidents list opens an incident with its activities and member
results; an analyst's verdict labels the incident's events for the known-threat layer.
Read through (`apps/operator_api/detection.py`, one read-only session per request):

| Endpoint | Who | What |
|---|---|---|
| `GET /networks/{id}/detection` | workspace members | Mode, bundle and members, TEST attempt and gates, data and coverage, journal, steps |
| `GET /networks/{id}/incidents` | workspace members | Incidents with activities, newest first (`status`, `page`, `size`) |
| `GET /incidents/{id}` | workspace members | Incident, activities and the first 500 member results with their labels |
| `POST /incidents/{id}/verdict` | `detections:label` (analyst, admin) | `malicious` or `benign` with a reason: `event_labels` of source `analyst`; an event already labelled keeps its label; audited `network.incident_labelled` |

## Connecting a network

The wizard has four steps: network and authorization, telemetry source, source settings,
review. The administrator must name the monitored networks (CIDR), describe who owns them
and who approved monitoring, and confirm the authorization; the note is stored and
audited.

| Source | Collector | Notes |
|---|---|---|
| Live packet capture | `AGENT_LIVE_CAPTURE_*` | Needs Npcap (Windows, WinPcap compatibility) or libpcap. Promiscuous mode only with listed networks. Headers only (snap length 160 by default) |
| NetFlow / IPFIX | `AGENT_NETFLOW_*` | Only the listed exporters; listen on the host's interface address, never 0.0.0.0 |
| Syslog | `AGENT_SYSLOG_*` | Allowed senders default to the monitored networks |
| Windows Event Logs | `AGENT_WINDOWS_*` | System/Application, optionally Security (session vectors) |
| PCAP files | `AGENT_PCAP_FILES` | Files on the sensor host |
| Log files | `AGENT_LOG_FILES` | Files on the sensor host |

A sensor runs either **on the ADIS host**, managed by the worker (start/stop in the
console, restored after a worker restart, its output on the card), or **on another host**:
the console generates its `.env` (`GET /networks/{id}/agent-env`, no token inside) and the
agent appears once it registers. Each sensor's agent name is the network name, so the card
shows its registration and event counts.

## Training readiness

`POST /training/readiness` applies the split rules of `ml.training.split` in SQL: a vector
belongs to a partition by its window end, only if its event was *received* before that
partition's cutoff, with a one-day embargo between partitions; by default training must
cover every weekday and hour. The console shows partition sizes, vectors received too
late, calendar coverage and the problems, and enables **Start** only when ready. A
bulk-replayed dataset (all received at once) fails visibly; telemetry from a connected
network passes as days go by. Baselines need at least 200 feature set 3.0 vectors.

## Running the worker

```bash
python -m apps.control_worker
```

Run it on the deployment host from the checkout (it needs Docker and the host's
interfaces). It reads the database settings from `.env` like the pipeline, and the sensor
ingest token from `CONTROL_SENSOR_TOKEN` or else `AGENT_TOKEN`.

| Variable | Default | Meaning |
|---|---|---|
| `CONTROL_WORKER_ID` | `control-<hostname>` | Identity in `control_workers` and on claimed jobs |
| `CONTROL_PROJECT_ROOT` | current directory | The checkout (mounted into the fusion image) |
| `CONTROL_COMPOSE_FILE` | `docker-compose.yml` | Compose file of the pipeline |
| `CONTROL_WORK_DIR` | `.verification/control` | Job files, baselines, sensor data and logs |
| `CONTROL_RUNTIME_SERVICE` | `fusion` | Image that runs training and registry commands |
| `CONTROL_SENSOR_SERVER_URL` | `http://127.0.0.1:8000` | Ingestion API the sensors send to |
| `CONTROL_SENSOR_TOKEN` | `AGENT_TOKEN` | Ingest token of managed sensors |
| `CONTROL_POLL_SECONDS` / `CONTROL_HEARTBEAT_SECONDS` | 2 / 15 | Job polling and host report interval |
| `CONTROL_TRAINING_TIMEOUT_SECONDS` / `CONTROL_COMMAND_TIMEOUT_SECONDS` | 7200 / 600 | Limits per job |

The operator API's `OPERATOR_SENSOR_SERVER_URL` is the ingest URL written into generated
agent files. The local demo starts everything with
`scripts\run_local_dashboard_demo.ps1 -Database configured -Role admin -ControlWorker`.

## Safety

- The API executes nothing; the worker re-validates every stored request.
- Services are an allowlist (`api`, `normalizer`, `feature-generator`, `fusion`,
  `immune-engine`, `response-engine`); infrastructure and test databases are not.
- The response engine is started only with `DRY_RUN=true` and lab mode off in `.env`.
- Commands are argument vectors, never shell strings.
- Sensors are passive collectors. They read only their profile's environment (not the
  checkout's `.env`), and the ingest token never enters the database or the browser.
- The host report shows an allowlist of switches (`DRY_RUN`, lab mode, fusion algorithm,
  feature set, …), never URLs or credentials.

## Known limits

- Applying a learned novelty baseline (`weighted-mean-v5`) is still a configuration step:
  mount the file into the fusion container, set `FUSION_ALGORITHM`,
  `FUSION_NOVELTY_BASELINE_PATH` and `_SHA256` in `.env`, then restart fusion. The job
  result lists these values.
- A briefly unreachable database pauses the worker instead of ending it: the job loop
  retries after the poll interval, and a finished job's outcome is recorded with up to five
  attempts. A job still `running` after that is failed as abandoned at the next start.
- Workspaces separate what operators *see*; the pipeline itself is shared. Detectors,
  models and immune memory learn from all networks together, and two sensors whose hosts
  have the same host name share feature windows. Per-workspace models would need a
  detector per workspace.
- Only platform admins connect this computer's network, since the sensor runs on the ADIS
  host. A sensor on another computer needs the platform ingest token; per-network
  enrollment tokens are not implemented yet.
- One worker per host is the tested setup; several workers would share the queue safely
  (`SKIP LOCKED`) but each supervises only its own sensors.
- Live capture is unverified on the development machine (Npcap is not installed there).
