# Implementation status

Last updated: 2026-11-18

## Phase 2 for the university pilot, Steps 2.17–2.21 and parts of 2.22–2.23 (2026-11-16/18)

The plan approved after the level-3 results: [PHASE2_UNIVERSITY_PLAN.md](PHASE2_UNIVERSITY_PLAN.md),
Steps 2.17–2.26 (a pilot in one building through NetFlow, a server inside the university).
Done so far:

- **2.17 Governance** ([UNIVERSITY_PILOT.md](UNIVERSITY_PILOT.md)): scope, what is and is not
  collected (no content, no MAC, no user names), roles, approval stored in the network
  profile, retention proposal, server specification (8 cores / 32 GB / 1 TB minimum),
  exporter requirements (NetFlow v9/IPFIX, 1:1 sampling, 60 s / 15 s timeouts), the
  inventory form. Every item is marked existing or planned.
- **2.18 Campus bundle** ([CAMPUS_DEPLOYMENT.md](CAMPUS_DEPLOYMENT.md)):
  - `infrastructure/docker/campus/` (compose override joining a self-hosted Supabase
    stack, `campus.env.example`, `constraints.txt`); the Dockerfile takes a `CONSTRAINTS`
    build argument (default constrains nothing);
  - `scripts/campus_sizing.py` (24-hour measurement and the disk decision);
  - **retention** (`packages/database/retention.py`, job `retention_run`, migration
    `a3f9c2e7b415`, `RETENTION_*` settings): old unreferenced results, vectors and events,
    references read from the catalog, open learning cycles and unfinished TESTs protected,
    off and dry by default. OD-15 updated.
  - Not built: the training reservoir (vectors are kept 90 days, longer than the pilot;
    nothing would read it yet). Not rehearsed: the installation on a clean server.
- **2.19 Entity scope** (OD-50, migration `b5d2e8f1c637`, `packages/features/entity.py`):
  `network_profiles.scope_mode` (`host` for every existing network; `entity` by default for
  new NetFlow, capture and PCAP networks with ranges). In entity scope the feature generator
  orients unidirectional records (replies counted and left out), keys flows by their
  internal endpoints (`ip:<address>`), lets an internal responder's state see the flow, and
  warms an entity from the events naming its address (two new partial indexes). The
  provenance checks of training, of the statistical baseline and of Phase 3 evidence accept
  an entity at one of the event's endpoints. The console shows the detection unit.
  - **Measured (CTU-13 scenario 48, visible, development only; 114,077 flows, every 6th
    flow decided, 575 internal entities of 147.32.0.0/16):** the host-level rules
    (`PORT_SCAN`, `HOST_SWEEP`, `CONNECTION_FLOOD`) fired on **290 of 291** confirmed-benign
    (`Normal`) vectors in one sensor state, and on **0 of 291** in entity scope. On the
    unlabelled `Background` traffic they still fire on 9,068 of 18,655 entity vectors
    (48.6 %; 99.2 % as one sensor). Most `Background` traffic is CTU infrastructure, where a
    server's fan-out looks like a sweep. Per-network calibration of those rules, role
    baselines and context entries (2.21) address it; not measured yet. Script:
    `entity_danger.py` in the session scratchpad (not part of the repository).
- **2.21 (part) Fusion `weighted-mean-v7`** (OD-51, [FUSION.md](FUSION.md),
  `packages/fusion/corroboration.py`): the `v6` decision, then corroboration and
  accumulated risk.
  - **Corroboration:** a lone evidence class at medium or above is published low unless it
    repeats (3 of 5 windows), a second class agrees, or a calibrated danger rule reaches
    high.
  - **Accumulated risk:** decayed, per-class capped evidence since the entity's last alert
    raises a decision to medium or high.
  - **Plumbing:** settings `FUSION_CORROBORATION_*` and `FUSION_RISK_*`; earlier windows read
    from stored results (`CorroborationHistoryRepository`); the evidence is re-checked by the
    result validator, and the calibration replays it.
  - Opt-in: `v4` stays the default, and `v6` versions and payloads are unchanged.
  - **Synthetic measurement:** clean traffic of 30 hosts over two days gave 0.8 % medium
    vectors and 6 incidents/day under `v6`, none under `v7`. With an hour-long scan added,
    both open the one critical incident.
  - Found and fixed on the way: risk at first kept raising an attacked host after its
    incident (about 10 extra medium incidents in that test); it now counts only evidence
    since the latest alert.
  - Not built yet in that part: role models, the seasonal detector, context entries,
    sensor gaps (all but role models came in the next part).
- **2.21 (second part) Fusion of entity windows, context entries, sensor gaps** (OD-53,
  [FUSION.md](FUSION.md#entity-windows-fusion_inputwindows-step-221), migration
  `e4b8d1f6a372`).
  - **Window decisions:** a fusion worker with `FUSION_INPUT=windows` (its own consumer
    group, `adis.features.windows`) decides feature set 5.0 windows under `v7`.
    - It is model-free: the network is `learning` for windows until 5.0 bundles exist,
      so window decisions never enforce.
    - Its statistics are seasonal, its danger rules are those of set 5.0, then
      corroboration and risk apply.
    - The store checks that the stored window equals the published one and that its
      anchor is committed. Incidents belong to the address; a level raised by risk adds
      `slow_burn`.
  - **Window danger rules** (2.21-c): second conditions (the scan rules need mostly
    unanswered flows unless the shape is very wide). Four `evidence_only` rules
    (`BEACONING`, `DNS_TUNNEL`, `LATERAL_MOVEMENT`, `NEW_EXPOSED_SERVICE`) corroborate and
    add risk but never raise a level alone. New fields are not serialized at their
    defaults, so every earlier policy version is unchanged.
  - **Seasonal statistics** (2.21-b, `entity-seasonal-v1`): the address's own complete
    windows at the same time of week over 4 weeks, robust z (median, MAD), rises only,
    with warm-up as an expected abstention.
  - **Context entries** (2.21-e): mute one evidence class of one address until they
    expire (at most 180 days), by event time. `internal_only` holds only without external
    targets. Muted evidence is stored with the result and re-checked by the validator.
    They are managed by the control job `manage_context_entry` (admin, audited, the entity
    must be inside the network's ranges).
  - **Sensor gaps** (2.21-f): the control worker opens and closes `SILENT` gaps of
    entity-scoped networks (`SENSOR_*`) and logs `detection_capability_reduced`.
  - **Behavior classes** `beaconing` and `slow_burn` (annex A correction, §8 of the
    pre-registration, before any F1 on the new path).
  - **Not built (debts):**
    - role models and 5.0 bundles (2.21-a): built next, see below;
    - the calibration of window decisions, and promotion of evidence-only rules once
      validated;
    - role quantiles as the seasonal fallback, and calendar periods;
    - the context share alert, and entries in the calibration fingerprint;
    - the gap reasons other than `SILENT`, and the exclusion of gaps from training,
      calibration and gates;
    - the console views (2.25);
    - a compose service for the window worker (it runs as the fusion image with
      `FUSION_INPUT=windows`).
- **2.23 Evaluation protocol, first part** (OD-56, annex H of
  [PHASE2_DEV_PREREGISTRATION.md](PHASE2_DEV_PREREGISTRATION.md), `ml/evaluation/level3e/`).
  - **Calibration of window decisions** (a 2.21-a debt):
    - a window is decided at its 5.0 bundle's calibrated operating point; without a
      calibration `enforcing` still decides as shadow;
    - the joint calibration replays windows, with their incidents on the address;
    - a bundle with role models accepts a calibration measured with every role model
      (`family@role` in `calibrated_models`), and the provider checks the same mapping.
  - **Found and fixed:** the lifecycle gates counted a window's incident on its anchor
    event's source, which for an internal responder is the external peer. They now use
    the window's address, as fusion does.
  - **The entity path's evaluation** (`python -m ml.evaluation.level3e`):
    - feature set 5.0 windows from the offline path that equals the live generator;
    - `v7` through `FusionRuntime`'s window path: shadow over CAL, calibration, then
      enforcing over TEST;
    - periods by annex G's time rule, else by window quotas, else an explicit
      `PERIOD_TOO_SMALL` refusal; a TEST under a day reports raw counts only;
    - attack episodes per internal address; false incidents with those on confirmed
      benign traffic apart;
    - the frozen level-3 `v6` sensor path run unchanged on the same flows and periods.
  - **Freeze:** `python -m ml.evaluation.level3e.freeze` writes the design and code
    fingerprints (`ml/experiments/level3e_freeze/manifest.json`). An independent dataset
    runs once, only while the tree matches it.
  - **Found before the TON_IoT run and fixed (refrozen, logged in annex H §8):** the
    window pass held every address's records at once, about 634 MB per million flows on
    CIDDS-001. TON_IoT's 20.7 million flows would have needed 13–26 GB on a 15.8 GB
    machine. The pass now holds row indices only and rebuilds one address at a time; a
    test proves every window equals the offline path over all events. Decisions keep only
    what the measures read, and `windows_max` is 300,000.
  - **Run so far** (synthetic flows in tests, and visible CIDDS-001 only, to try the path):
    - CIDDS-001, the first 300,000 flows of week 2 (all benign, 34 addresses, 14,108
      windows, split by time);
    - `v7` by address: 28 false incidents in 2.9 hours of TEST, 19.6 % of benign windows at
      medium; the frozen `v6` by sensor on the same flows and periods: 1,184 incidents,
      99.6 % at medium;
    - the 19.6 % is the calendar: TRAIN covered hours 0–4 only, and the share grew with the
      distance from them (hour 6: 9 %, 7: 23 %, 8: 30 %). The deployment requires every
      hour; a short capture cannot give it. Annex H reports it as a diagnostic (`calendar`),
      not by changing the models.
  - **The one run on TON_IoT** (independent; `ml/experiments/level3e_ton_iot/`, 3.3 hours):
    - 20.7 million flows, 357 internal addresses, 95,488 windows (48.5 % labelled
      malicious); periods by quotas (the time split had failed annex G);
    - `v7`, both arms: **`CALIBRATION_INFEASIBLE`**. At the strictest point CAL had 0.27 %
      of windows at medium (within budget) but 0.23 % at high, 0.19 % at critical and 2.6
      high or critical incidents per day (budgets 0.05 %, 0.2/day and 0). No rule fired on
      more than 1 % of CAL, so the one demotion step did not apply; no TEST was measured;
    - frozen `v6` on the same periods: calibrated after demoting the three scan and flood
      rules; 6 of 12 attack episodes found, 9.9 false incidents per day (6.2 high), 23.4 %
      of benign vectors at medium;
    - **insufficient sample** (12 episodes, fewer than 300); the reduction against `v6`
      cannot be measured.
  - **Post-hoc diagnosis of the refusal** (does not change the result; scratch, not in the
    repository):
    - two thirds of CAL's 7,303 windows are labelled malicious;
    - at the strictest point, no benign window alerted. All 20 high or critical windows
      were real attacks (`PORT_SCAN`, two attacker addresses), and so were the 3 incidents;
    - the cause is CAL not being cleaned of attacks (annexes G and H), so correctly
      detected attacks counted against the false-alarm budget. Live, confirmed threats
      leave CAL and the operator reviews its incidents (2.24);
    - counterfactually, CAL without the malicious windows calibrates at scale 0.05;
    - recall warning: 4,847 malicious CAL windows got no level at the strictest point;
      only the scanning was seen;
    - annex H needs a pre-registered response to confirmed-malicious CAL incidents before
      any later independent dataset. It is not applied to TON_IoT.
  - **Training-contamination experiment** (`python -m ml.evaluation.contamination`,
    development only; report `ml/experiments/contamination_ton_iot_20261119/`). TON_IoT
    is visible since its one run. 20,000 benign TRAIN windows, malicious ones added at 0,
    1, 5, 20 and 50 %; TEST holds 15,511 benign and 8,805 malicious windows:
    - **even with clean training (0 %) the models barely separate the attacks:** the
      Isolation Forest reaches ROC AUC 0.73 and catches 10.6 % at a 1 % false positive
      rate; the Autoencoder reaches 0.61 and catches almost none. Per family, the forest
      reaches xss 0.83, ransomware 0.81, mitm 0.72 and backdoor 0.65;
    - contamination barely moves the forest (0.73–0.76 up to 50 %); the Autoencoder falls
      to 0.48 at 50 %;
    - the label-free cleanings recover little: the rules remove about a fifth of the
      injected windows, self-cleaning a few points, and the address cap backfires (it
      drops two thirds of the benign windows, because benign traffic sits on few
      addresses, and raises the residual share);
    - so the main problem on TON_IoT is separability (features and models), not
      contamination. Contamination still matters for the Autoencoder;
    - caveat: a window is labelled malicious for the hour after its address's malicious
      flow (annex H-d), so part of the "malicious" windows carry no attack in their short
      windows. This lowers both the AUC and the diagnosis's count of missed windows; a
      stricter label is the next measurement.
  - **Known lint debt:** one docstring line of `apps/detector/fusion.py` (336) is over the
    length limit. The file is in annex H's freeze, so it is fixed at the next refreeze,
    not before.
  - **Annex H, amendment 1: the CAL review** (for every independent dataset after TON_IoT
    only):
    - after a refused calibration, CAL is replayed at the strictest point;
    - an incident whose address has a window labelled malicious during it counts as
      confirmed, emulating the pilot's reviewer, who sees only the raised incidents;
    - that address's windows within the incident (± the merge gap) leave CAL, up to 5
      rounds, then annex G's one demotion step;
    - `protocol.review` and `fusion_calibration.decisions` (the replay, per window);
    - tested on synthetic flows: a scan inside CAL broke the first calibration; the review
      removed the scanner's and its target's incidents; calibration succeeded with no rule
      demoted, and the TEST scan was still found;
    - refrozen: `ml/experiments/level3e_freeze/manifest.json` (design `8366ba94…`); the
      TON_IoT run's manifest is kept as `manifest.ton_iot-20261117T2359Z.json`.
  - **Not done:**
    - LITNET-2020 and UGR'16 (not downloaded: needs the owner's approval, then readers
      registered in annex H before any row is read);
    - level-1 sealed scenarios (annex D) and Leave-One-Family-Out;
    - the live window-calibration job.
- **2.22 Performance and reliability, offline part** (OD-55,
  [CAMPUS_DEPLOYMENT.md](CAMPUS_DEPLOYMENT.md#10-load-and-failure-drills-step-222)).
  - **Measured offline** (`ml/experiments/sensor_cost.py`, report in
    `ml/experiments/sensor_cost_20261117/`):
    - the window state costs 36–48 µs per flow view and about 530 bytes per held record;
    - a scan burst of 5,000 flows/s for a minute costs 9.6 µs per record and stops at the
      entity's 100,000-record limit (incomplete windows);
    - a window decision without the database costs 1.8 ms model-free and 3.4 ms with IF
      and AE (p99 6 ms).
  - **Found and fixed:** window states were bounded per entity only. A sweep across many
    addresses could grow memory without limit. Now every state and pre-tick buffer shares
    `FEATURE_GENERATOR_WINDOW_MAX_RECORDS` (10,000,000, about 5.3 GB), with at most
    `FEATURE_GENERATOR_WINDOW_MAX_ENTITIES` (50,000) entities. Two new gauges.
  - **Scaling:** windows are keyed by address (tested), so window fusion scales out. One
    sensor stays on one generator; the re-keying stage is an expansion condition.
  - **First live run (2026-11-18)** of the sensor load matrix
    (`tests/e2e/test_phase2_sensor_load.py`), the first run of the whole window chain on
    real services, with no window lost
    ([CAMPUS_DEPLOYMENT.md](CAMPUS_DEPLOYMENT.md#10-load-and-failure-drills-step-222)):
    - one worker decides about 20 windows per second (mean 42–48 ms, p99 76–93 ms up to
      57 windows/s);
    - at 300 windows/s the backlog grew (9,104 at the end, drained in 530 s) and the mean
      reached 62 ms;
    - a 500-address pilot gives at most 8.3 windows/s; five times that needs about three
      workers.
  - **Not done:** the 24-hour soak and the failure drills on the campus bundle, process
    memory (not read on Windows), the batched store path for windows (only if the pilot's
    peak needs it), and the re-keying stage.
- **2.21-a Role models** (OD-54, [MODEL_REGISTRY.md](MODEL_REGISTRY.md#role-models-step-221-a),
  migration `f2c9a4e6b183`).
  - **Roles of ranges:** `network_profiles.range_roles` (`servers`, `lab`, `staff`, `wifi`,
    `infrastructure`), set by the admin job `set_range_roles` inside the network's ranges;
    the most specific range wins (`packages/features/roles.py`).
  - **Training on windows:** `train_network_detectors` with `feature_set` 5.0
    (`ml/training/role_detectors.py`) reads the network's stored windows, leaves out those
    without a ready profile, selects clean windows (the window rules that raise a level),
    and trains the network's Isolation Forest and Autoencoder plus one pair per role with
    enough data (`DETECTION_ROLE_MIN_ENTITIES`, `DETECTION_ROLE_MIN_VECTORS`, every weekday
    and hour, a vouched-for address). Other roles use the network's pair; the report says
    why. The existing version-aware preprocessing now accepts 5.0.
  - **Registry and bundles:** `model_versions.scope_role` (identity, one active per family,
    network and role); bundles record role models, feature set, ranges, roles and their
    fingerprint; activation switches role models too. Earlier bundle ids are unchanged.
  - **Fusion of windows:** outside `learning`, a window is scored by its role's models (the
    network's for an address without one); per-event vectors never use a 5.0 bundle.
    Changed ranges or roles keep the network out of `enforcing`
    (`SCOPE_DEFINITION_CHANGED`).
  - **Not built (debts):** the calibration of window decisions (built in 2.23 except the
    live job, so a network's windows still reach `shadow`, never `enforcing`); the automatic
    role suggestion and every console view of roles (2.25); the 5.0 known-threat layer;
    training on a real 5.0 history (not run: no pilot data yet).
- **2.20 Entity windows, feature set 5.0** (OD-52, [FEATURES.md](FEATURES.md#feature-set-50-entity-windows),
  [FEATURE_GENERATOR.md](FEATURE_GENERATOR.md#entity-window-ticks-step-220), migration
  `c7e4a9d2f851`).
  - **Contract:** 55 features of one internal address per tick (1 min, 5 min, 1 h windows
    and 6 h beaconing): outbound and inbound volume, fan-out and failures, scan shape,
    external volume and upload ratio, DNS and remote administration, novelty against
    14-day profiles, beaconing, completeness flags. Unidirectional replies now answer
    their requests (failed and answered flows) instead of being dropped.
    `EntityWindowVector` on `adis.features.windows`, stored in `feature_vectors` with
    `window_trigger = 'tick'`; sets 1.0–4.0 unchanged.
  - **Three paths, one definition:** the reference (`packages/features/windows.py`), the
    streaming state (`packages/features/window_state.py`, sliding aggregates) and the
    offline path (`ml/evaluation/detection/windows_v5.py`). The live generator equals the
    offline reference on 4 random sensor streams of two hours.
  - **Cost:** 65–83 µs per record amortized (target 200), after replacing a first version
    that recomputed each window per tick (284–715 µs).
  - **Profiles:** `packages/features/profiles.py` (daily sets, caps, snapshot, readiness
    rules as contract constants), `packages/database/profiles.py` and the control job
    `build_profiles`, queued for the closed day of every entity-scoped network.
  - **Generator:** `FEATURE_GENERATOR_ENTITY_CADENCE` (`event` default, `tick`, `both`);
    ticks close with the partition watermark; commits wait for unclosed ticks.
  - **Not built (debts):** the early `burst` trigger; the 5.0 backfill command (the offline
    function exists; `scripts/backfill_feature_vectors.py` is not extended); fusion and
    models on 5.0 (2.21); role quantiles of the plan's 2.20-d (moved to the seasonal
    detector, 2.21-b); popularity is derived from the daily profiles instead of its own
    table. A missing snapshot built within `FEATURE_GENERATOR_PROFILE_RETRY_SECONDS` is
    seen late live (a recompute differs).

Verification so far:
- **New unit tests:** retention predicate and contract, sizing, entity functions, the
  entity-scoped pipeline (each entity of one sensor equals its own reference on 8 random
  streams with history warm-up), corroboration rules, `v7` decisions, tampering, intake and
  calibration replay.
- **Full unit suite** with everything above: 5,458 passed, 2 POSIX skips. With 2.20:
  5,511 passed, 2 POSIX skips (after adding the new topic and tables to the two tests that
  list them); new tests: `tests/unit/features/test_feature_set_v5.py` (29),
  `test_profiles.py` (5), `tests/unit/feature_generator/test_entity_windows.py` (9),
  `tests/unit/database/test_profiles_job.py` (3); the schema test confirms migration
  `c7e4a9d2f851` matches the models. With the second part of 2.21: 5,600 passed, 2 POSIX
  skips; new tests `tests/unit/fusion/test_window_fusion.py` (15), `test_window_danger.py`
  (8), `test_context.py` (6), `tests/unit/statistical/test_seasonal.py` (10), one in
  `test_service.py`; the schema test confirms migration `e4b8d1f6a372`. mypy strict clean
  (825 files); console typecheck, lint and Vitest (24) pass.
  `tests/integration/database/test_detection_context.py` is written, not run. With 2.21-a:
  5,635 passed, 2 POSIX skips; new tests `tests/unit/features/test_roles.py` (9),
  `tests/unit/detection/test_window_models.py` (5), `tests/unit/fusion/test_window_models.py`
  (6), `tests/unit/training/test_role_detectors.py` (7), four in
  `tests/unit/detector/test_network_detectors.py`; the schema test confirms migration
  `f2c9a4e6b183`. mypy strict clean (835 files).
  `tests/integration/database/test_role_bundles.py` is written, not run.
- **Static checks:** strict mypy clean; ruff clean except two pre-existing Phase 1
  line-length errors; console typecheck, lint and Vitest pass.
- **Live run (2026-11-18)**, on a disposable test stack under its own compose project
  (`adis-test`, its own network), so the running live pipeline was not touched:
  - integration on plain PostgreSQL: 481 passed, 3 skipped (Supabase roles), without the
    10 Storage tests, which run in their harness;
  - Supabase Postgres with Storage: 327 passed in session mode; database and response
    engine suites 317 passed through the transaction pooler. Every migration up to
    `f2c9a4e6b183` ran up, down to base and up again on both;
  - end to end: 29 passed, 3 skipped (the frozen v2 simulation's one read is complete);
  - console: typecheck, lint, Vitest (24) and Playwright (13 journeys) pass.
- **Found and fixed by the live run:**
  - the integration cleanup did not empty five tables added in Steps 2.20–2.21-a, so
    every database test failed at setup;
  - two tests were stale (the 2.19 address indexes; a constant renamed in 2.21-a);
  - the Storage harness ignored `TEST_STORAGE_HOST_PORT` for its URL and always joined
    the live stack's network. It now takes both from `TEST_STORAGE_HOST_PORT` and
    `TEST_STORAGE_NETWORK`.

## Phase 2 level-3 evaluation: CTU-13 and TON_IoT (annex G, 2026-11-15)

The two independent datasets, run once each with the code frozen in annex G
(`ml/experiments/level3_freeze_20261114/manifest.json`; the four code hashes were checked
before the continuation). Code: `ml/evaluation/level3` (flows to canonical events of one
sensor, feature set 4.0 through `HostFeatureState`, TRAIN/CAL/TEST by receipt time, the
`label_free` and `benign_only` arms, fusion v6 calibrated per network). Tests:
`tests/unit/level3` (8).

- **CTU-13** (13 scenarios, 19,976,700 flows). The run was stopped after 7 networks and, at the
  owner's decision, completed for the other 6 with the same code (section 8 of the
  pre-registration). Reports: `ml/experiments/level3_ctu13/`, `ml/experiments/level3_ctu13_part2/`,
  pooled `summary_all_13.json`.
  - Evaluated networks: 7 of 13. Calibration infeasible after the pre-registered demotion:
    42, 44, 49. Too small for a purged split: 46, 48, 52.
  - Episode recall (both arms identical): **11 of 36 = 30.6%**, clustered Wilson 95% interval
    9.2%–65.7% (design effect 5.1). Sample below the 300 episodes required: **insufficient
    sample; criterion not met.** Ten of the 11 come from one network (50).
  - False incidents (pooled over 0.56 TEST days; include CTU-13's unlabelled Background
    traffic, so an upper bound, not FPR): 2,135/day `label_free`, 1,664/day `benign_only`;
    high+ 26.8/day. Budget medium+ ≤ 5, high+ ≤ 1: **not met.** Two networks had none (51, 54),
    with no detection either.
  - Confirmed-benign vectors at medium+: 11.6% (`label_free`), 10.4% (`benign_only`) of 722.
  - Drivers on non-malicious traffic: the model score `S` and `EXFILTRATION`.
- **TON_IoT** (20,706,499 flows): **not evaluable under annex G.** The command crashed before writing
  any report (`IndexError` in `pipeline._fit`: CAL held no decision vectors). The timestamps
  explain it (only `ts` read, no labels): the first ≈1% of flows spread over 2019-04-02…04-23
  and 99% fall in 04-23…04-29, so the split by time span gives TRAIN 200,898 flows, CAL 0 and
  TEST 20.5M. A rerun of the same code fails the same way. No TON_IoT label or result was read.
- **Finding (design, live too):** the host-level danger rules (`PORT_SCAN`, `HOST_SWEEP`,
  `CONNECTION_FLOOD`) fire on nearly every vector of a sensor that aggregates a whole network,
  so calibration demotes them and detection falls back to `S`, which also fires on benign
  traffic. Short captures (1–5 TEST hours) also leave the 7x24 coverage and per-day rates weak.
- **Debts:** an empty period should be a refusal, not a crash (`pipeline._fit`, frozen; to fix
  only with a new annex); per-entity (source address) scope for the danger rules on sensors;
  TON_IoT needs a pre-registered split by flow quantiles to be evaluated.

## Console UX milestones 2–5: setup, protection journey, overview, view mode (2026-11-14)

The rest of [CONSOLE_UX.md](CONSOLE_UX.md). Frontend only; no API changes.

- **M2 Guided setup** (`/setup`): four steps, one question each. (1) This computer's readiness
  from the worker report: the worker is required; core services, Npcap and `DRY_RUN` are warnings
  with their fix and a copyable command. (2) The company workspace (a platform admin can create
  it in place), the network's name, its address ranges (prefilled from the detected network) and
  who approved monitoring. (3) "From this computer" (recommended; `POST /networks` with the
  detected interface, or Windows logs without Npcap, so the written approval is kept), or another
  source through `NetworkWizard`, which now accepts those values and starts at the source step.
  (4) Live verification: registered → sensor started (or the remote sensor calling in, with
  numbered install steps) → first data, then "Open the network journey". A rail shows what happens
  over the following weeks.
- **M3 Protection journey** (Journey tab): `stations()` folds the nine lifecycle conditions into
  five stations; `nextMove()` picks the single next step with its parameters filled in (model
  version, the bundle a training or calibration job produced, the calibration period from the
  newest switch to shadow), or a wait with progress and days left, or a failed job with what
  happened and what to do (`BASELINE_NOT_REPRESENTATIVE` explained). The next-step sheet is the
  reason dialog with a prefilled, editable reason; enforcing stays a red confirmation and is still
  refused by the server without passed gates. The detailed lifecycle panel stays below it; its raw
  steps, bundle ids and "Other actions" show only in the Advanced view. A glossary explains each term.
- **M4 Overview**: "Needs your attention" (each network's ready or failed step, sensors that exited,
  responses awaiting approval) and "Your networks" (compact journey, current station, time left,
  events last hour) above the existing dashboard, for at most 6 networks; the empty-workspace hero
  links to `/setup`.
- **M5**: Simple/Advanced view (`lib/view-mode.tsx`, per browser, in the top bar); about 180 new
  strings in Arabic; `NEXT_PUBLIC_DETECTION_CALIBRATION_MIN_DAYS` (time estimate only) in
  `frontend/.env.example`; the browser stack seeds an admin account too, for two new journeys
  (the setup waits for the control worker; sidebar folding and the view toggle).

- **Backend fix found by the new journeys** (`packages/workspaces/access.py`): the personal and
  lab workspace insert named its partial unique index with a bound `kind`; from the sixth run of
  the prepared statement on a connection PostgreSQL's generic plan could not match the index and
  `/workspaces` failed ("no unique or exclusion constraint matching the ON CONFLICT
  specification"), so the console broke after a few page loads. The predicate is now a literal;
  `test_default_workspaces_survive_many_calls_on_one_connection` reproduces the error on the old
  code.

Verification: frontend typecheck, lint, Vitest 24 passed, `next build`; Playwright 13 of 13
against the browser stack (the 11 earlier journeys and the two new ones); the workspace
integration tests 5 passed; ruff, ruff format and mypy clean on the changed Python files.
On the owner's go-ahead the configured database was migrated from `b3d71c5e9f20` to head
`d81f3b6a2c45` (the six migrations from workspaces to the known-threat model); the console then
read its real data: network `adis-host-windows` at station 1, "0 of 11 days collected". The
pipeline there is idle for another reason: its `kafka` container is not running, so the API,
normalizer, feature generator and fusion only retry their connection, and no new telemetry
arrives.

Full system run (2026-11-15): `kafka`, `redis`, Prometheus and Grafana restarted; the immune and
response engines started for the first time on this host (`DRY_RUN=true`, lab mode off). The
`adis-python:local` image dates from 2026-10-28, older than the migrated schema, and a rebuild
could pull other patch releases than the ones the active models require (python, scikit-learn,
numpy, scipy, skops and torch must match exactly). So the six app services run the checkout's
code inside that image, mounted read-only at `/repo` with `PYTHONPATH=/repo` (a compose override,
the same way the control worker runs training). The sensor of `adis-host-windows` was started
from the console (audited job); its events went through ingestion, normalization, a feature
vector and fusion with no errors. Debt: rebuild the image with the versions pinned to the active
models', then drop the override.

With the immune and response engines added, the hosted session pooler (port 5432, 15 clients
in all) ran out (`EMAXCONNSESSION`) and the operator API failed. The six containers now use the
transaction pooler (port 6543, `DB_TRANSACTION_POOLER=true`: no pool, no prepared statements;
only transaction-scoped advisory locks are used), and the session pooler serves only the operator
API and the control worker (`DB_POOL_SIZE=4`, `DB_MAX_OVERFLOW=3`, at most 14). With all
requests of the Overview in parallel each answers in 3–7 s (round trips to the region), under
the console's 12 s limit. Not yet verified: a long run of the pipeline through the transaction
pooler (its use on the hosted project was still marked unverified).

Not verified: the setup's connect step, the remote-sensor install and the journey's later
stations against a live worker and real network data (the browser stack runs no worker and has
no network); they are covered by unit tests of `nextMove` and by the typecheck.

Backend gaps documented, not built (from the plan): a per-network enrollment token for remote
sensors, a one-command sensor installer, an aggregated per-network setup status, NetFlow/syslog
connection tests, a notification when a station is ready, and "run this station" as one composite
job (train + activate + shadow).

## Console UX milestone 1: navigation by the operator's work (2026-11-14)

The first of the five milestones in [CONSOLE_UX.md](CONSOLE_UX.md) (the plan, and the
design brief in its section 6). Frontend only; no API changes.

- **Sidebar**: Overview and Networks, then *Alerts* (threats, detections, live events),
  *Response* (responses, immune memory), and *System* (models, training, operations, agents,
  audit), folded by default and remembered per browser; Settings at the bottom. The System
  group stays visible to every role (it is read-only for non-admins) instead of being hidden
  as the plan said, so viewers and analysts keep their read access.
- **Current network** (`features/networks/network-context.tsx`, `lib/network-store.ts`):
  remembered per workspace. The top bar shows a network picker, the network's mode in plain
  words (Learning / Silent monitoring / Active protection), and a *Simulation mode* chip read
  from the worker's allowlisted `DRY_RUN` (or *Live responses* when it is false).
- **Network page** `/networks/[id]`, with tabs: Journey (the lifecycle panel), Sensors, Incidents,
  Activity (this network's lifecycle jobs) and Settings (authorization record, archive).
  `NetworkCard` and the start/stop/archive dialog moved to `features/networks/network-card.tsx`.
  `JobsPanel` gained an optional `networkId` filter (applied to the loaded page of jobs).
- **Setup** `/setup`: for now it holds the one-click connection and the source wizard, and
  finishes on the network's page. The guided wizard is milestone 2.
- `/lifecycle` redirects to the current network's Journey tab, or shows the empty state
  when there is no network. The Overview's "Other ways to connect" link opens `/setup`.
- The top bar adds one `/control/overview` read a minute and one detection-state read every
  15 s for the current network, both sharing the cache of the pages that already make them.

Verification: frontend typecheck, lint and Vitest (17 tests, including a new
`network-store.test.ts`) pass, and `next build` succeeds. The e2e journeys now unfold System
first and open `/lifecycle` by address: Playwright 11 of 11 passed against the browser stack.
Not committed.

## Phase 2 development, Steps 2.13–2.16: known threats, latency, console, acceptance (2026-11-14)

The plan's last four steps; the final report is
[PHASE2_DEVELOPMENT_REPORT_AR.md](PHASE2_DEVELOPMENT_REPORT_AR.md). Acceptance on the owner's
network is **not measured yet**: it needs the sensor's data (about 19 days for medium/high,
35 for critical) and the CTU-13 and TON_IoT datasets.

- **2.13 Known-threat layer** (`packages/known_threat`, `ml/training/known_threat.py`,
  `packages/fusion/known.py`): graded labels (confirmed from analyst labels and threat
  verdicts, synthetic from lab labels, weak danger hits with weight 0, presumed benign),
  time split with groups kept whole, weighted XGBoost, SELECT operating point, TEST measured
  separately for confirmed and synthetic labels, eligibility per annex F (enough confirmed
  threats, low TEST FPR, at least 10% found beyond the danger rules). An eligible model's
  evidence raises a `v6` level (`KNOWN_THREAT`, activity class `known_threat`, migration
  `d81f3b6a2c45`); an ineligible one is shadow evidence. Bundle member, runtime, calibration
  replay and registry validator included. **General path** (annex F-d, one run): F1 0.610 and
  0.150 across CICIDS-2017 and CSE-CIC-IDS2018: not met, no agent flow-feature path.
- **2.14 Latency and throughput** (`ml/experiments/load_20261114`): one prepared score-history
  statement, one-round-trip read-only transactions, autocommit receipts, `INSERT RETURNING`,
  one lookup and one receipt statement per batch (a batch equals its records one at a time).
  At 2 events/s: mean 40 ms (was 67), p95 52, p99 109, chain p95 69: every light-load target
  met. Sustained 10/s (5x base) with no loss; capacity about 20/s (was 12). Not run: the
  one-hour soak, the flood burst, the hosted database.
- **2.15 Console**: page **Detection lifecycle** (English and Arabic) with steps, coverage,
  bundle, TEST gates, journal, incidents and verdicts; API `apps/operator_api/detection.py`
  (permission `detections:label`, audit `network.incident_labelled`).
- **2.16 Acceptance tooling** (`ml/evaluation/acceptance`): stratified Horvitz-Thompson FPR
  with block bootstrap and both undetermined bounds (unbiased on a known population, about 95%
  coverage, the raw count biased), clustered Wilson recall with the sample floor, design freeze
  (annex C, design SHA-256 `d1ba7066…ce1f2`), review-sample design (annex E). The six frozen
  public evaluations recompute exactly. Weights: no consistent gain over 0.4/0.4/0.2
  (`ml/experiments/weights_20261114`).
- **Pre-registration**: annexes C, E and F frozen; annex A corrected with the `known_threat`
  class before any F1 (logged in its §8). SHA-256 of the file `23147567…fe51d0`.
- **Declared debts**: `windows_v4` (live-equivalent public-dataset path), level-1 scenario
  texts (annex D, after the freeze), the stored review queue, the training reservoir, the
  soak and flood runs, Overview panels of incidents per day.

Verification (Steps 2.13–2.16 together): unit 5,361 passed (2 POSIX skips) after two test updates (the offline-safety allowlist gained the known-threat trainer; a resilience test injects its crash into the batch receipt the pipeline now commits); integration 468 passed, 3 Supabase-role skips, 10 Storage tests deselected; mypy strict clean (778 files); ruff clean apart from the 2 known Phase 1 errors (an untracked `phase 1 copy/` folder is not code); frontend typecheck, lint, 13 Vitest; Playwright 11 of 11 against the browser stack (one journey timed out once in its last step and passed on the re-run; the engine had completed it). Migrations on the disposable database only. Not committed.

## Phase 2 development, Step 2.12: the per-network learning lifecycle (2026-11-14)

A network goes `learning → shadow → enforcing` through administrator jobs with written
reasons, each run in the fusion image (`ml/training/network_lifecycle.py`); nothing promotes,
trains or activates by itself. Not deployed: migration `c4a8e2f61d97` (seven job kinds) is
applied to the disposable test database only; the live pipeline still runs `v4`.
[CONTROL_PLANE.md](CONTROL_PLANE.md#the-detection-lifecycle-step-212), OD-47, plan §17.

- **Training job** (`ml/training/network_detectors.py`): the split is planned from the
  network's own data (`packages/detection_lifecycle/split.py`: TRAIN 7 days, VAL, a held-out
  day, embargoes); clean vectors come only from operator declarations, analyst-confirmed
  threats (`contained`/`resolved`) and the fixed danger rules (`clean.py`), never from model
  scores, which only order the review list. The exclusion report covers reasons, rules,
  168 weekday-hour slots, hosts and kept-against-excluded feature quantiles; stop conditions
  end the job (`BASELINE_NOT_REPRESENTATIVE`) unless a written override is given. Novelty
  baseline, Isolation Forest and Autoencoder are registered as candidates of the network and
  recorded as one bundle.
- **Calibration job** (`ml/training/network_calibration.py`): replays the whole `v6` decision
  from the stored shadow results' detector contributions over the grid; refused for another
  fusion version, a short or early period, or too many incomplete vectors. Targets follow the
  gate designs (pre-registration annex B).
- **Gates** (`packages/calibration/rare_events.py`, `packages/detection_lifecycle/gates.py`,
  `service.py`): exact Poisson bounds widened on overdispersion, a clustered vector-share
  bound that is never 0, single-look designs fixed before TEST, early failure only, hour
  coverage and fusion-version checks, no second attempt unless the first failed, the next
  longer design forced after a failure, a passed critical gate recorded for the bundle.
  Activating a new bundle on an enforcing network returns it to shadow.
- **Monitoring** (`monitor.py`): the worker queues `monitor_detection` for enforcing networks
  daily; sustained excess recommends recalibration and, with `DETECTION_AUTO_DEMOTE`, demotes.
- **Shared incident counting**: `packages/fusion/incidents.incident_spans`, used by fusion's
  rules, the calibration replay (refactored, same results) and the gates.
- **Control plane**: seven job kinds with closed parameter models, workspace-admin scoping
  and duplicate-version refusal in the API, the refusal report kept as the job result.
  27 `DETECTION_*` settings (`DetectionLifecycleSettings`).
- **Pre-registration**: annexes A (incidents) and B (calibration) written and frozen before
  any CAL data, SHA-256 of the file `e68022d4…3b37337d`; one declared deviation (a uniform
  grid, not logarithmic) and two stricter-only gate additions, logged in its §8.
- **Deferred**: the training reservoir and retention (2.12-f) wait for the 24-hour volume
  measurement of the sensor, which has not started.

Tests: `tests/unit/detection_lifecycle/` (gates and bounds 9, clean selection 10, split 4,
monitor 3), `tests/unit/control/test_worker_lifecycle.py` (3),
`tests/integration/detector/test_network_lifecycle.py` (a full cycle on PostgreSQL with real
training and calibration: a stop condition creates no model, training activates nothing,
embargoes refuse early starts, pending gates refuse promotion, the passed gates promote, no
restart; a failed high gate forces the 7-day design), `tests/integration/database/
test_lifecycle_jobs_migration.py` (2), two control-plane API and scheduling tests.
Verification: unit 5,285 passed and 1 failed (2 POSIX skips): the offline-safety guard listed the trainers allowed to mark candidates; the two new jobs (novelty baseline, fusion calibration, no DQN) were added and the guard re-run passes (16). Integration 462 passed, 3 Supabase-role skips, 10 Storage tests deselected (disposable PostgreSQL 17, isolated Kafka and Redis); mypy strict clean (753 files); ruff clean apart from the 2 known Phase 1 errors and an untracked `phase 1 copy/` folder that is not part of the code. Not run: end-to-end suites.

## Phase 2 development, Step 2.11: fusion v6, incidents, joint calibration (2026-11-13)

Opt-in (`FUSION_ALGORITHM=weighted-mean-v6`); the default stays `weighted-mean-v4` until the
Step 2.16 acceptance passes. Not deployed: migration `9e1c5a7b3d20` is applied to the
disposable test database only. DRY_RUN and every Phase 4 gate are unchanged; v6 adds one
more blocker. [FUSION.md](FUSION.md#per-network-decisions-weighted-mean-v6-opt-in-step-211),
OD-43, OD-44.

- **Decision** (`packages/fusion/network.py`, `engine.fuse_network`): full and model-free
  paths side by side; `learning`, `shadow`, `enforcing` with explicit mode reasons; every
  detector abstains on incomplete vectors (statistics too), danger rules stay, and capped
  surge evidence comes from the exact ingest counters. The published severity is never
  lowered; `automated_response_eligibility` and its reasons are separate.
- **Contract**: `FusionResult.decision` (v6 only), event version 3, new missing reasons
  (`network_learning`, `feature_state_incomplete`, refused for any other algorithm) and
  reason code `SURGE_SIGNAL`. The validator recomputes the decision; v1–v5 evidence,
  versions and serialization are unchanged (one test's expected legacy form updated for
  the new `network` field).
- **Phase 3 and 4**: intake accepts version 3 (shipped with it, as 2.8 required); response
  eligibility adds the blocker `DETECTION_RESTRICTED`, read from the stored result.
- **Fusion wiring**: `DatabaseFusionStore.scope` reads network, completeness, ingest counters
  and the event's source in one query; the runtime takes one bundle snapshot per vector
  (models, novelty baseline, calibration, critical gate); registry validators for the
  `novelty_baseline` and `fusion_calibration` families; seven new `FUSION_*` settings.
- **Incidents** (`packages/fusion/incidents.py`, `repositories/incidents.py`): parent per
  `(network, entity)`, activity per behavior class, gap and maximum duration, in the save
  transaction, idempotent under replay.
- **Joint calibration** (`packages/fusion/calibration.py`, `ml/training/fusion_calibration.py`):
  whole-decision replay over a fixed grid, stable feasible region, failure without artifact.
  Running it on a network's stored `CAL` period and registering the artifact is part of the
  Step 2.12 training jobs.
- **Performance found and fixed**: the novelty baseline's SHA-256 was re-serialized on every
  read (about 12 ms, twice per vector in today's live `v5` path too) and `DecisionContext`
  re-validated the whole baseline per vector; now 0.59 ms per v6 decision (was 43 ms), and the
  calibration tests take 33 s (were 29.5 min).

Tests: `tests/unit/fusion/test_network_decision.py` (15: each mode, both paths, learning without
detectors, uncalibrated and bundleless fallback, staged and required critical gates, incomplete
vectors and surge, operating point, demoted rules, four tampered decisions refused, round trip
through Phase 3 intake, network abstentions refused under v4), `test_incidents.py` (7),
`test_calibration.py` (5, including the four-detectors-at-4% union of about 15% and the
non-monotone incident counts), `tests/unit/training/test_fusion_calibration.py` (3),
`tests/unit/response/test_eligibility.py` (+2), `tests/unit/detector/test_network_detectors.py`
(+2), `tests/integration/detector/test_network_fusion.py` (3 on PostgreSQL: one-query scope, a
30-minute scan is one incident and replays add nothing, a gap opens a second incident).
Verification: unit 5,246 passed (2 POSIX skips); integration 455 passed, 3 Supabase-role skips,
10 Storage tests deselected (disposable PostgreSQL 17, isolated Kafka and Redis); mypy strict
clean (733 files) after typing fixes in two fusion test fakes; ruff clean apart from the 2
known Phase 1 errors. Not run: end-to-end suites.

## Phase 2 development, Step 2.10: feature set 4.0, bounded state, backfill (2026-11-13)

Not deployed: migration `7b2e9d4f6a31` is applied to the disposable test database only, and
the default feature set stays `1.0` (4.0 is opt-in with `FEATURE_GENERATOR_FEATURE_SET=4.0`
and models trained on it).

- **Feature set 4.0** ([FEATURES.md](FEATURES.md)): 3.0 plus six one-minute counts of the
  observed event's own entities (`signature_count_1m`, `service_count_1m`, `source_rate_1m`,
  `source_ports_1m`, `source_hosts_1m`, `destination_sources_1m`), with a formal window
  `(t − 60 s, t]` sliding with the event. `ObservationPoint.subject` carries the entities;
  the predicates moved to `packages/features/classify.py` (re-exported by `functions`).
  The incremental state keeps exact per-source and per-destination multisets in the
  one-minute window only; the existing exact paths (scan for observations behind the
  windows, `IncompleteHistoryError` and history load) cover older-than-processed events.
- **Bounded state** ([FEATURE_GENERATOR.md](FEATURE_GENERATOR.md)): `HostFeatureState(limit=M)`
  with explicit overflow (`Admission.DROPPED`, a constant-size dropped span, conservative
  `complete(at)`); completeness returns only when compaction passes every dropped event or
  the state is rebuilt from history. Incomplete vectors are stored with
  `state_complete = false` and the scope's exact ingest counters
  (`packages/features/ingest.py`, a fixed ring of seconds updated before the drop decision);
  periods are journaled in `feature_state_gaps`. Per-network and global record limits and a
  state count drop idle states first, then freeze the largest. Five new settings
  (`FEATURE_GENERATOR_STATE_MAX_RECORDS` and the rest), five metrics.
- **Backfill**: `scripts/backfill_feature_vectors.py` recomputes a period's vectors of any set
  per `(network, host)`, exactly, idempotently, without publishing.
- **Bugs found by the new tests and fixed before any deployment**: a `CHECK` that let an
  incomplete vector without counters through (SQL `NULL` passes a check); Python `None`
  written as JSON `null` into `feature_vectors.ingest` (now `JSONB(none_as_null=True)`;
  every complete vector would have failed the check on the live generator); a misused
  column-level `distinct()` in the backfill.

Tests: `tests/unit/features/test_feature_set_v4.py` (24: each feature, the sliding window and
its exclusive start, causality, the reviewer's out-of-order case, 10-seed property test
reference = incremental, compaction then history load; mutation-checked: breaking one
multiset fails 11 tests), `test_overflow.py` (18: the reviewer's M = 100 cases, lower bounds,
no early return to complete, rebuild, lowered limit, ingest counters = reference over 6
seeds and bounded), `tests/unit/feature_generator/test_overflow.py` (incomplete vectors with
exact ingest, gap open and close, rebuild, memory limits),
`tests/integration/database/test_feature_backfill.py` (backfill = reference per network,
rerun writes nothing; the check; the gap journal). Verification: unit 5,192 passed (2 POSIX
skips); integration 452 passed, 3 Supabase-role skips, 10 Storage tests deselected (disposable
PostgreSQL 17, isolated Kafka and Redis); mypy strict clean (721 files) after typing fixes in
three feature test files (re-run: 492 passed); ruff clean apart from the 2 known Phase 1
errors. Not run: end-to-end suites.

## Phase 2 development, Step 2.9: network scope (2026-11-13)

Detection state is keyed by `(network_id, host_id)` everywhere it accumulates, and models
are scoped by network and grouped in immutable detector bundles
([plan §17](PHASE2_DEVELOPMENT_PLAN.md), OD-42). Not deployed: migration
`4d7e2a9c1b58` is applied to the disposable test database only.

- **Schema** (`4d7e2a9c1b58`): `feature_vectors.network_id` (backfilled from events),
  `anomaly_results.network_id` (set on insert by trigger `assign_anomaly_network`, backfilled
  with the immutability trigger disabled inside the migration only), `model_versions.network_id`
  in the immutable identity and the active-scope index `uq_model_versions_active_scope`,
  `network_profiles.detection_mode` (`learning` default), the immutable agent binding
  (`guard_network_agent`), `detector_bundles` (trigger-checked members),
  `network_active_bundles` (composite key: a network activates only its own bundle) and the
  append-only `network_detection_events`.
- **Feature generator**: resolves each batch's agents once (`packages/workspaces/networks.py`),
  keeps rolling state per `(network, host)`, loads history per network, writes each vector's
  network. Events of no network: lab scope, or dead-lettered as `NetworkIdentityMissingError`
  under `DETECTION_UNSCOPED_POLICY=reject` (default outside development and test, where `lab`
  is refused). New settings `DETECTION_UNSCOPED_POLICY`, `DETECTION_NETWORK_CACHE_SECONDS`.
- **History**: the statistical baseline and the score history behind dynamic thresholds read
  only the host's rows in the scored vector's network (`same_network_as_vector`, in SQL).
- **Registry**: network versions are registered with their network, never activated or retired
  alone, never fall back to the lab. `DetectorBundles` creates content-identified bundles
  (calibration must name exactly the bundle's models), activates them in one transaction and
  moves networks between modes (`shadow` needs an active bundle, `enforcing` a calibrated one).
- **Fusion**: `NetworkDetectorProvider` loads a network's bundle as one immutable set,
  refreshes it live and keeps the working set when a reload fails. It is wired into fusion
  with `weighted-mean-v6` (Step 2.11); `v2`–`v5` keep the lab's models for every network so a
  deployment without network models keeps running.

Found on the way: Phase 3 joins threats and decisions by `host_id` only (OD-46, for 2.11);
two registry write paths locked the lab family key for network versions (fixed).

Tests: `tests/unit/feature_generator/test_network_scope.py` (same host in two networks over 10
seeds equals each network-only reference, with a negative control showing the inputs would
mix without resolution; lab scope; reject policy; one lookup per batch; lookup outage),
`tests/unit/detector/test_network_detectors.py` (8: reuse, atomic swap, failed reload keeps the
working set, first failure raised, mode change without reload, one load under concurrency,
bounded cache), `tests/integration/database/test_network_scope_migration.py` (9: scope index,
immutable model network and agent binding, bundle member checks, own-bundle key, journal,
round trip), `test_network_scope.py`, `test_detector_bundles.py`,
`tests/integration/detector/test_network_scoped_history.py` (mutation-checked: both fail with
the scope condition removed). Verification: unit 5,133 passed (2 POSIX skips); integration
449 passed, 3 Supabase-role skips, 10 Storage tests deselected (PostgreSQL 17 disposable,
Kafka and Redis in an isolated compose project `adis-verify` on loopback, so the pipeline
running on this machine was not touched); registry suites 64 passed after the last fix;
mypy strict clean (715 files); ruff clean apart from the 2 known Phase 1 line-length errors.
G11 (`test_anomaly_results`) passes on PostgreSQL. Not run: end-to-end suites.

## Phase 2 development, Step 2.8: baseline and pre-registration (2026-11-13)

The owner approved a plan to close every documented Phase 2 gap, with a model and baseline
per network, accepted on both the real network (live chain) and public datasets:
[PHASE2_DEVELOPMENT_PLAN.md](PHASE2_DEVELOPMENT_PLAN.md) (version 5, Steps 2.8–2.16, after
four owner reviews). Its two governing goals are far fewer false alarms and zero-day
detection. No runtime behavior changed in this step.

- **Pre-registration draft**: [PHASE2_DEV_PREREGISTRATION.md](PHASE2_DEV_PREREGISTRATION.md):
  measurement definitions, incident counting units, budgets, single-look gate designs
  (exact Poisson bounds; critical ≤ 1/week needs 21 days with zero false critical incidents),
  zero-day protocol (three evidence levels, sealed unseen scenarios, Wilson intervals,
  minimum sample sizes). **Part A frozen on 2026-11-13** after the owner's decisions:
  the proposed budgets (medium+ ≤ 5 incidents/day and ≤ 1% of vectors, high+ ≤ 1/day and
  ≤ 0.1%, critical ≤ 1/week); `DETECTION_CRITICAL_GATE=staged`; gate designs medium
  (3 days, ≤ 8), high (5 days, ≤ 1), critical (21 days, 0); level-3 zero-day confirmations
  on CTU-13 (primary) and TON_IoT (weaker independence), each run once. File SHA-256
  `070b5a6322520ffcc7867dc29e0e196f104c4be1da0a8d4a4d1eea392a17ffeb`. Five annexes
  (incident classes and merge gaps, calibration grid, design fingerprints, sealed level-1
  scenarios, review sampling) are frozen later, each before the data it governs is read;
  every freeze records a new hash here. Neither CTU-13 nor TON_IoT is in the local dataset
  folder yet.
- **Code facts verified** (pre-registration §7): all accumulated detection state and history
  queries are keyed by `host_id` alone (feature generator, statistical and score history,
  Phase 3 threat joins); `security_events.network_id` comes from the agent's network profile
  and is `NULL` otherwise; Phase 3 intake dead-letters any `detector.anomaly_fused` version
  other than 1 or 2, so the planned version 3 must ship with the intake change, never before.
- **G11 fixed (test only)**: `test_anomaly_results.py::test_persisted_projection_and_delivery_
  are_atomic_and_immutable` compared the stored payload with `model_dump()`, which carries
  `anomaly_score`/`danger`/`novelty` that `FusionResult.evidence()` (what the repository
  stores) omits for `weighted-mean-v3`. It now compares with `evidence()`. Cause reproduced
  offline; **not yet re-run on PostgreSQL** (Docker Desktop was not running).
- **mypy strict**: 4 errors in `tests/unit/detection_evaluation/test_incidents.py` (boolean
  arrays inferred as `float64` by the numpy stubs) fixed with explicit `dtype=np.bool_`.

Baseline on this machine: ruff on `apps packages ml tests scripts`: the 2 known Phase 1
line-length errors only (`apps/agent/batcher.py`, `tests/unit/agent/test_syscall_collectors.py`),
left unchanged; mypy strict clean after the fix above (702 files); frontend typecheck, lint
and vitest (10/10) pass; unit suite 5,096 passed, 2 skipped (POSIX permissions). Not run:
integration and end-to-end suites (need Docker), so G11 stays open until they pass.

Owner actions before Step 2.9 and the collection period (plan §13): start Docker Desktop for
the integration baseline; install Npcap or choose NetFlow; start the sensor and keep it
running (≈ 19 days to enforce medium/high, ≈ 35 to prove the critical gate); add CTU-13
and TON_IoT to `ADIS_PUBLIC_DATASETS_DIR` without opening their results.

## Workspaces and one-click home network (2026-10-29)

Every account now sees only its own networks and their telemetry, and connecting the
network a computer is on takes one confirmation ([CONTROL_PLANE.md](CONTROL_PLANE.md#workspaces-each-account-sees-only-its-own-networks)).

- **Schema** (Alembic `e8c41f7a2d63`): `workspaces` (`personal` per operator, `shared`,
  one `lab`) and `workspace_members`. `network_profiles` gains `workspace_id` (names unique
  per workspace) and `agent_id`. `control_jobs` gains `workspace_id`.
  `security_events.network_id` is set on insert by trigger `assign_event_network` from the
  event's agent, so the pipeline is unchanged. Also adds `ix_anomaly_results_event_id` and
  the `workspace` audit resource. Existing networks move to their creator's personal
  workspace; their agent's past events are attributed. Unattributed data is the lab's.
  Applied to the disposable database only; the hosted project is still at `b3d71c5e9f20`.
- **API** (additive): every read and network endpoint is scoped to `X-ADIS-Workspace`
  (default: the caller's personal workspace, so older clients see only their own data),
  with a membership check per request. New: `GET/POST /workspaces`,
  `GET/POST /workspaces/{id}/members`, `POST /networks/this-device`. The host report,
  platform jobs, shared immune memory and the full audit journal are for platform admins.
- **Sensors**: each runs in `sensors/<network id>` with the network's agent id written
  before its first start. The agent's `interfaces` report adds `local_network` (default
  route's private subnet, router, interface), re-validated by the worker.
- **Console**: workspace selector in the sidebar; an empty workspace opens on
  **Connect my network** (detected network, router and this computer, ownership
  confirmation, then live steps until the first events); the same card heads **Networks**;
  Settings shows the workspace, its members and team workspaces. 62 Arabic strings added.
  Fixed: a token refresh no longer clears the cache and remounts the console (it reset
  forms every few seconds in the local demo).
  Personal and lab workspaces are created with `INSERT … ON CONFLICT DO NOTHING`: a
  console's simultaneous first requests once raced to a unique violation (now tested).
- **Verification**: see the change log entry below.

Not done: per-workspace detectors and memory (the pipeline is shared), per-network
enrollment tokens for sensors on other computers, and the hosted migration (needs the
owner's approval).

## Operator console: control plane, network onboarding, training, Arabic (2026-10-29)

The console now controls the system, not only shows it, through one audited path: the
operator API **records** an admin's request, the new **control worker** on the host
**executes** it ([CONTROL_PLANE.md](CONTROL_PLANE.md)).

- **Schema** (Alembic `b3d71c5e9f20`, applied to the disposable database and, with the
  owner's approval, to the hosted Supabase project): `control_jobs` (immutable requests,
  final outcomes, trigger `guard_control_jobs`, never deleted), `network_profiles` (no
  credentials), `control_workers`; audit resource types `control_job` and `network`.
- **Permission** `control:manage` (admin only). Every mutation needs a reason and writes
  the audit journal (`control.*`, `network.*`).
- **API** (`apps/operator_api/control.py`): control overview, jobs (request, cancel, live
  detail), networks (register with authorization, archive/reactivate, generated agent
  `.env`), training data range and readiness, model lifecycle journal.
- **Control worker** (`python -m apps.control_worker`): heartbeat and host report
  (interfaces and capture availability, compose service states, sensors, an allowlist of
  safe switches); trains Isolation Forest/Autoencoder and learns/checks novelty baselines
  in the fusion image; activates/retires models; start/stop/restart of allowlisted
  services (response engine only with `DRY_RUN=true` and lab mode off); runs managed
  sensors (agent processes) and restores them after a restart.
- **Console**: **Networks** (four-step connection wizard over six sources with live host
  facts, per-network sensor cards with telemetry counts, agent `.env` download),
  **Training** (data range, presets, readiness table, jobs with streamed output),
  **Operations** (live pipeline flow, service control, safety switches, worker, interfaces,
  every job), **Models** (activate/retire, lifecycle, restart fusion), navigation in three
  groups, and an **English/Arabic** switch with full right-to-left layout (850+ strings;
  `lib/i18n.test.ts` fails on any untranslated key or broken placeholder).
- **Verified live** on the hosted project: the worker reported this machine
  (`DESKTOP-MSNIPV5`; services running and healthy; Npcap absent); the wizard registered
  `adis-host-windows` (Windows System/Application logs), the worker started its sensor,
  the agent registered through the real ingestion → Kafka → normalizer chain, and the
  sensor was stopped from the console; training readiness on the hosted data is correctly
  *not ready* (7,714 training vectors from one replayed day: 1/7 weekdays, 2/24 hours,
  empty validation).
- **Not exercised on the live pipeline**: service actions and training/activation jobs
  (they would restart the running pipeline or write registry versions); their dispatch is
  covered by unit and integration tests, and the commands match the documented CLIs. Live
  capture is unverified here (no Npcap). Applying a novelty baseline remains a manual
  `.env` step (job result lists the values).

Tests: `tests/unit/control/` (contracts, sensor environments, process runner),
`tests/integration/response_engine/test_operator_control.py` (admin-only + audit, job
guard and claiming, readiness, worker starting and stopping a real agent sensor),
`frontend/lib/i18n.test.ts`, Playwright journey "control pages are read-only for a viewer,
and Arabic switches the console to right-to-left" (9/9 pass). Regression: unit 5,075
passed (2 POSIX skips); database + response-engine integration 273 passed, 3 Supabase-role
skips, **1 failed**: `test_anomaly_results.py::test_persisted_projection_and_delivery_are_
atomic_and_immutable` compares a fusion payload whose `danger`/`novelty`/`anomaly_score`
fields come from the pre-existing uncommitted fusion v5 work, not from this change.

## Operator console: detection views on real pipeline data (2026-10-29)

The console now shows what the detection pipeline stores, verified in the browser against
the hosted Supabase project the running Docker pipeline writes to (40,442 events, about
1,600 fusion results, 7 model versions, 1 threat, no immune memory yet). Additive API
changes only; no existing response field or route changed.

- **Operator API** (`apps/operator_api`): `/overview` adds detections per level, degraded
  count, mean detector and final scores, hourly detection trend, top five hosts and the
  newest event/detection of all time. It is now one SQL statement of scalar subqueries:
  9–12 s became about 2 s against the hosted pooler, and it holds one connection (a
  concurrent version hit Supabase's 15-client session-pool cap, `EMAXCONNSESSION`, which
  the pipeline shares). `/anomalies` gains `level`, `host` and `degraded` filters.
  New `/memory/aggregates` reads Phase 5 `immune_memory` (metadata omitted). Model
  measurements now include unlabelled detector statistics (count, score mean/p95,
  threshold, flagged share).
- **Console** (`frontend/`): redesigned overview (posture banner, five KPIs, zero-filled
  hourly event and detection charts, detection-level and detector-score bars, most active
  hosts, recent detections and threats, health); new **Detections** page (level, host and
  ensemble-health filters, per-detector scores, detail with reason codes and model
  versions); immune memory shows Phase 5 aggregates; models show active detectors with
  their test-split measurements; charts and badges follow the light and dark themes;
  fixes `[object Object]` model versions on the threat page.
- **Demo**: `scripts/run_local_dashboard_demo.ps1 -Database configured` runs the read-only
  viewer demo on the database in `.env`; the launcher's `RESPONSE_AUTOMATIC_ACTIONS=none`,
  rejected by current settings validation, is now `monitor,alert` (the API never executes).
- **Observed in the real data (not changed here):** every recent detection is `high` and
  `degraded` (statistical detector missing, `STATISTICAL_WARMUP`) with an almost constant
  final score (0.878–0.879) and an autoencoder mean of 0.998, while the active models
  recorded a 0.0 % flagged share on their 40-sample test split. The live detector is
  saturated on the CIDDS replay; see the benign-baseline finding in the zero-day
  evaluation. Event times are the replay's original 2026-10-21 timestamps, so the 24-hour
  event count is 0 while detections (processing time) are current.

Tests: `tests/unit/operator_api/test_readers.py` (memory projection, unlabelled metrics),
`tests/integration/response_engine/test_operator_api.py` (detection overview, anomaly
filters, memory aggregates on PostgreSQL), `frontend/lib/format.test.ts`, and the
Playwright journey "detections, models and memory read the stored results" (8/8 pass).

## Deviation-from-normal detection in the live pipeline (2026-10-28)

Turning the zero-day evaluation findings into the running system (deviation from normal,
grouped per incident, calibrated on the operator's own clean traffic). All opt-in; the
default stays `weighted-mean-v4`, and DRY_RUN and the safety gates are unchanged.

- **Feature set 3.0** (`packages/features`): feature set 2.0 plus three one-minute flow
  features — `dominant_signature_connections_1m` (the minute's most repeated connection
  signature, a flood/scan tell), `unique_destination_ports_1m`, `unique_destination_ips_1m`.
  The incremental `HostFeatureState` matches the reference extractor (property-tested).
  Selected with `FEATURE_GENERATOR_FEATURE_SET=3.0`.
- **Fusion `weighted-mean-v5`** (`packages/fusion/novelty.py`, opt-in): novelty against a
  benign baseline. Per windowed feature, upper-tail evidence `-log10(1 - p + 1/(n+1))`
  (plus a decade term beyond the clean maximum); the combined evidence crosses thresholds
  taken from a clean calibration half at the medium/high/critical budgets; the score maps
  onto the base level starts, and the final score is `max(S, danger, novelty)`. The
  baseline's SHA-256 is part of the fusion version, and the worker refuses any file that
  does not match `FUSION_NOVELTY_BASELINE_SHA256`.
- **Baseline calibration** (`ml/training/novelty_baseline.py`): `learn` builds a baseline
  from a period the operator marks clean; `check` reports drift (fired share over the
  medium budget) for recalibration. Nothing is activated without the operator pinning the
  path and SHA-256.
- **Monitoring**: a "Detection quality" row on the Grafana dashboard — alert load (final
  anomalies, novelty firing, incidents opened), novelty drift against the budget, novelty
  score percentiles, and baseline age. Backed by new `adis_fusion_novelty_*` metrics.
- **Incident-level evaluation** (`ml/evaluation/detection/incidents.py`): regroups the
  frozen `stacked` decisions by (source, minute). On UNSW-NB15 at the 4% budget, episode
  recall is 99.96% (TTL variant 100%) and incident precision 0.55–0.56; the per-flow
  false-positive load becomes about 6,100 flows/fold pooled into incidents. On the CSE
  windows development run, grouping does not rescue the already-low flow recall. On
  CIDDS-001 grouping does not help either: benign is spread over ~9,300 source addresses,
  so incident precision is low (0.07–0.18) even though episode recall is 92–99.9%.
- **CIDDS-001 independent confirmation** (`ml/datasets/benchmarks/cidds_001.py`, report
  §10): a never-seen network (Coburg OpenStack) with timestamps and addresses, pre-registered
  and run once. At the 2% budget it reaches 98.0% recall (macro 97.5%) at 4.3% FPR — both
  pentra.pdf KPIs met on independent traffic — and the window `burst_signature` detector
  alone reaches 98.45% at 3.26% FPR. The caveat: the benign-VAL threshold overshoots the
  budget (FPR blows up to ~10% at the 4% budget), so the budget must be set to 1–2% and,
  in deployment, calibrated per network (what `weighted-mean-v5`/`novelty_baseline` do).
- **Offline novelty harness** (`ml/evaluation/detection/novelty_lab.py`): checks that v5
  novelty separates benign traffic from attack-shaped vectors (signature flood, port scan,
  host sweep, byte spike) at the baseline budgets, at the data level (no attack is run).

Tests: `tests/unit/features/test_feature_set_v3.py`, `tests/unit/fusion/test_novelty.py`,
`tests/unit/training/test_novelty_baseline.py`,
`tests/unit/detection_evaluation/test_incidents.py` and `test_novelty_lab.py`,
`tests/unit/benchmarks/test_cidds_001.py`.

## Zero-day evaluation (2026-10-28)

[Report](ZERO_DAY_EVALUATION_AR.md). **Added:** `ml/evaluation/detection/zero_day.py`
(leave-one-category-out protocol, thresholds from benign VAL only; ECOD, kNN, boundary and
the new field-combination `Signature` detector; the frozen `stacked` rule: a monotone
XGBoost over unsupervised evidence trained on the known categories, plus the supervised
arm's evidence) and its unit tests. No runtime change.

| Unseen attack categories, 4% benign budget | Recall | FPR (TEST) |
|---|---|---|
| CICIDS2017 with the documented infiltration-scan label fix (development) | 98.66% (93.7% at 2%) | 3.99% |
| CICIDS2017, published labels (development) | 83.2% | 3.98% |
| NSL-KDD KDDTest+ (development) | 91.0% | 10.4% (benign drift) |
| **CSE-CIC-IDS2018, confirmation run once with the frozen rule** | **36.6%** | 3.86% |
| CSE-CIC-IDS2018 with time-window detectors (development after that confirmation) | 91.3% | 3.74% |
| **UNSW-NB15 without TTL features, pre-registered confirmation run once** | **99.87%** (34.6% at 1%, 46.3% at 2%) | 4.04% |
| UNSW-NB15 with TTL features (pre-registered sensitivity variant) | 100% (96.0% at 1%) | 3.92% |

The first confirmation showed that flow-level detection tuned on CICIDS2017 does not
transfer. Diagnosis: most DDoS-HOIC and DoS-Hulk flows in CSE-2018 are tiny TCP fragments
that differ from benign only in the initial window, and 7.1% of benign flows have field
combinations never seen in the baseline.

**Added:**
- `ml/evaluation/detection/windows.py`: one-minute signature and service bursts against
  the benign baseline, plus per-address rate and fan-out.
- `ml/datasets/benchmarks/unsw_nb15.py`.

The configuration was then frozen with SHA-256s (report §8) and confirmed once on
UNSW-NB15. It meets 95% at the pre-registered 4% budget, but the result is fragile and
does not show 95% zero-day detection on a production network:
- The `generic` category (66% of attack rows) crosses the threshold as one block between
  the 2% and 4% budgets.
- UNSW attacks share testbed traits: XGBoost trained only on the other categories reaches
  98.5% at 2%.
- F1 is 0.872 at 4%.

Report §9 has the details. The window and signature detectors are not in the live
pipeline; that integration is open work.

## Phase 2 remediation toward the pentra.pdf KPIs (2026-10-27)

[Report](PHASE2_REMEDIATION_20261027_AR.md); decision OD-41 in
[ARCHITECTURE.md](ARCHITECTURE.md). **Behavior changes:** fusion `weighted-mean-v4` is the
default (`max(S, danger)` with `S = 0.4·IF + 0.4·AE + 0.2·Stat` unchanged, danger rules in
`FUSION_DANGER_RULES`, level at least the danger score's base level); new Isolation Forest
trainings calibrate the score on validation (`validation-quantile-v1`); the single-row IF
path falls back to sklearn instead of refusing a model. **Added:** `packages/supervised`
(XGBoost known-threat classifier, JSON/UBJSON artifacts, dependency `xgboost>=3,<4`),
`ml/evaluation/detection/supervised.py`, `ml/evaluation/detection/real_network.py`.
Earlier fusion versions, stored evidence and recorded evaluations are unchanged (offline
evaluations pin `v3`). DRY_RUN, approvals and safety gates are unchanged.

| Measurement | Result |
|---|---|
| NSL-KDD, standard protocol (XGBoost) | Recall 99.78%, FPR 0.04%, F1 0.9986, accuracy 99.87%: **KPIs met** |
| CICIDS2017, standard protocol | Recall 99.89%, FPR 0.08%, F1 0.9979, accuracy 99.92%: **KPIs met** |
| CSE-CIC-IDS2018, standard protocol | all rows: recall 91.4%, F1 0.953; without "Infilteration" (52.8% of its rows identical to benign rows): recall 99.97%, F1 0.998 |
| NSL-KDD official KDDTest+ | best: recall 86.5%, FPR 7.6%, F1 0.900 (was 0.806): **not met** |
| CICIDS2017 Mon-Wed → Thu-Fri | Autoencoder recall 78.1%, F1 0.806; XGBoost alone 27.4%: **not met** |
| CICIDS2017 → CSE-CIC-IDS2018 | F1 0.63 at best: **not met** |
| Real capture, same session (v3 → v4) | 0% false alerts in both; injected attacks detected 2/5 → **5/5** (feature set 2.0), 1/5 → 3/5 (1.0); scan/sweep thresholds revised once after the first run, from benign maxima |
| Real capture, other network or lab models | ~100% false alerts under v3 and v4: models must be trained on the deployment's own traffic |
| XGBoost single-row inference | p95 0.37–0.50 ms (MTTD goal < 50 ms met for inference; the full chain with PostgreSQL is not) |
| Verification | unit 4,971 passed (2 POSIX skips); integration 159 passed and end-to-end 8 passed (isolated PostgreSQL, Kafka, Redis), including the 150 ms latency test; ruff and strict mypy clean on changed modules |

Not done: UNSW-NB15 (not available locally); XGBoost is not wired into the live chain
(the agent does not compute CICFlowMeter-compatible flow features). Not committed.

## Measured improvement experiment (2026-10-22)

The [improvement report](ADIS_IMPROVEMENT_20261022_AR.md) and
[reproduction/rollback guide](ADIS_IMPROVEMENT_20261022_RUNBOOK.md) document new
development-only training, constrained calibration, public regression evaluations,
a fresh synthetic holdout and separate live-chain verification. The labelled
dataset-native challengers **failed generalization**: their lower FPR came with
substantially worse Recall/F1 on the final public partitions, so they are rejected
as replacements. The new lab fusion calibration improves the synthetic measurements;
it is an offline candidate, with no registry activation or change to deployed defaults.

Streaming single-row IsolationForest inference now traverses validated tree arrays
concurrently across trees; batch scoring and serialized artifacts remain unchanged.
Startup and regression tests check agreement against sklearn. The report distinguishes
the microbenchmark from live-pipeline latency and makes no unverified MTTR claim.
Previous models, freezes, reports and locked-test ledgers are preserved and checked by
SHA-256. DRY_RUN, lab isolation, human approvals and response safety gates are unchanged.
Public Recall >=95%, FPR <5% and F1 >=0.94 together remain **unmet**; Phase 7 stays
partial and production readiness is not established.

**Real-network check (2026-10-27,
[report](PHASE2_REAL_NETWORK_REVIEW_20261027_AR.md)):** the real Phase 2 chain on the
owner's 208,949-packet capture (3,751 agent flows, one host, about 3.5 h, unlabelled).
The frozen LAB-v2 models behind the 0.1/0.9/0 candidate alert on 99.97% of the real
flows, and the runtime default reaches medium or higher on 100%. Models fitted on
Oct 11 and tested on Oct 12 (a different network) still reach medium or higher on 100%
of benign flows, because the Autoencoder saturates. Fitted within one session, there
are 0% false alerts, but 4 of 5 injected network attacks are missed and none reaches
high. The candidate must not be activated. No code changed.

## Phase overview

Per CLAUDE.md, a phase starts only after the previous phase's acceptance criteria pass.

The owner's Phase 1 verification (2026-09-25) defined Phase 1 as the complete ingestion
pipeline: generator → FastAPI → Kafka → normalization → Kafka → Supabase. The plan was
renumbered to match: the former Phase 1 (shared foundations) and Phase 2 (telemetry and
streaming) are now Phase 1, and detection is Phase 2.

The owner's Phase 5 prompts (2026-10-02) define Phase 5 as immune memory, which this plan
had listed under the immune engine's later work. The plan was renumbered again: API and
dashboard moved from Phase 5 to Phase 6, and evaluation and hardening from Phase 6 to
Phase 7 (both provisional until the owner defines them). Reports written before
2026-10-02 that say "Phase 5" for API, dashboard or Supabase Auth work mean Phase 6.

| Phase | Scope | Status |
|---|---|---|
| 0 | Repository foundation: structure, tooling, local infrastructure, git, CI | ✅ Complete (audited 2026-09-25, remediated 2026-09-26). CI: the first GitHub run (2026-09-29) passed `checks` but failed both service jobs in the secrets step; fixed on 2026-09-30, a green run needs a push (see *Known gaps*) |
| 1 | Foundations and ingestion pipeline: configuration, structured logging and metrics, event envelope and canonical schema, database and migrations, Redis, Kafka transport, ingestion API, endpoint agent, agent registry, normalization and storage | ✅ Passing on PostgreSQL 17 and the Supabase Postgres image, verified end to end on 2026-09-26 ([report](PHASE1_VERIFICATION_REPORT.md), [audit](PHASE_0_1_AUDIT.md), [remediation](PHASE_0_1_REMEDIATION.md)). Also verified on the owner's hosted Supabase project (migrations at head, database suite in session and transaction pooler modes, normalizer suite). **Completed per the specification (pentra.pdf §2) on 2026-10-19:** the spec's topic names, and agent collectors for all four data types (Windows Event Log, syslog, PCAP, live capture, NetFlow/IPFIX, auditd, eBPF, session vectors), verified on real data in the Phase 1 lab ([report](PHASE1_REAL_DATA_VERIFICATION.md), OD-39). |
| 2 | Detection: feature extraction, anomaly models, anomaly fusion | ✅ Complete after the [Phase 2 audit](PHASE_2_AUDIT.md) (2026-09-27: PARTIAL, not ready) and its remediation, verified on 2026-09-27 against real Kafka, PostgreSQL 17, the Supabase Postgres image, Redis and the Storage harness ([pre-Phase-3 completion report](PRE_PHASE3_COMPLETION_REPORT.md)): new hosts fused under the default configuration, history outages retried, backlog-correct feature generation, quarantine instead of partition stalls, final results only on `adis.anomalies`. Detection accuracy (no labelled data) and production throughput remain unverified. The pipeline was exercised on the hosted Supabase project on 2026-09-30 (functionally correct, but about 0.16 events per second from the development machine; [follow-up report](AUDIT_FOLLOW_UP_REPORT.md)). **Aligned with the specification (pentra.pdf §3) on 2026-10-21:** detection levels (low 0.3, medium 0.5, high 0.7, critical 0.9) under per-host dynamic thresholds (fusion `weighted-mean-v3`), one action per level in the rule policy (`baseline-rules-v2`), detectors run concurrently: 150 ms met at light load (p95 95–110 ms). 9 of 12 specification items met, 3 partial (weights, F1 and IF claims about data) ([report](PHASE2_SPEC_ALIGNMENT_REPORT.md), OD-40). |
| 3 | Immune learning core: rule policy (3.1), threat model (3.2), threat clustering (3.3), RL environment (3.4), DQN (3.5), policy evaluation (3.6), and the immune engine runtime (final anomaly → threat → persisted recommendation, never executed) | ✅ Complete after the [Phase 3 audit](PHASE_3_AUDIT.md) (2026-09-27: FAIL, not ready) and its [remediation](PHASE_3_REMEDIATION_REPORT.md), verified on 2026-09-27 against real Kafka, PostgreSQL 17, the Supabase Postgres image and the Storage harness. Recommendations are persisted, not executed or published. Detection and response accuracy (no labelled data) remain unverified. Phase 3 ran on the hosted Supabase project on 2026-09-30 as part of the full pipeline ([follow-up report](AUDIT_FOLLOW_UP_REPORT.md)). The reference DQN is rejected by the default acceptance gates and runs, if at all, in shadow only. |
| 4 | Adaptive response engine: response core and state machine (4.1), safe actions (4.2), high-impact safety gate and lab-only execution (4.3), rollback and recovery (4.4), audit trail (4.5); recommendation hand-off (OD-33) and lab allowlist (OD-6) | ✅ Complete after the [Phase 4 audit](PHASE_4_AUDIT.md) (2026-10-02: PARTIAL, not ready; 0 critical, 2 high, 6 medium, 6 low) and its [fix verification](PHASE_4_FIX_VERIFICATION.md) (all 14 fixed, plus two found while verifying), verified on 2026-10-02 against real Kafka 3.9.1, PostgreSQL 17, the Supabase Postgres image and Redis 7.4, including Phase 4 end-to-end tests with real outages. Only the simulated lab controller exists; nothing outside ADIS's database can change with the default configuration. Not run against the hosted Supabase project. Revalidated with Phase 5 on 2026-10-03 ([report](PHASE_4_5_FULL_SYSTEM_VALIDATION.md)); the database now also enforces the response state machine and freezes finished executions (ADIS-P45-009). |
| 5 | Immune memory: threat fingerprinting (5.1), persistent memory (5.2), Redis hot memory (5.3), learning from verified outcomes (5.4), known-threat lookup and policy integration (5.5) | ✅ Complete after the [Phase 4 + 5 full system validation](PHASE_4_5_FULL_SYSTEM_VALIDATION.md) (2026-10-03), which also serves as the Phase 5 audit and fix verification: at `e32d29c` PARTIAL (0 critical, 1 high, 4 medium, 5 low), all 10 fixed with regression tests and verified against real Kafka 3.9.1, PostgreSQL 17, the Supabase Postgres image (both pooler modes) and Redis 7.4, including the Phase 0→5 end-to-end tests. Memory is advisory context only; every Phase 4 gate still applies (permanent test). Not run against the hosted Supabase project ([IMMUNE_MEMORY.md](IMMUNE_MEMORY.md)) |
| 6 | Frontend and security operations dashboard: Next.js operator console, JWT-protected operator API | 🟡 Partial; see [plan](PHASE_6_FRONTEND_PLAN.md), [audit](PHASE_6_AUDIT.md) and [completion report](PHASE_6_COMPLETION_REPORT.md). Since 2026-10-29 it reads Phase 5 immune memory aggregates and shows fused detections, verified on the hosted project's real pipeline data. It also connects networks, trains models and controls services through an audited control worker, in English or Arabic ([CONTROL_PLANE.md](CONTROL_PLANE.md)). The browser journeys (sign-in, live stream, approvals, rollback, session expiry) pass in Playwright against the real stack since 2026-10-13 ([remediation report](PHASE_7_REMEDIATION_REPORT.md) §1). |
| 7 | Testing, evaluation, validation and system assurance: evaluation plan (7.0), dataset integrity (7.1), detection evaluation with locked tests (7.2), safe attack simulation (7.3), load, reliability and failure injection (7.4), security and safety assurance (7.5), final end-to-end loop and KPIs (7.6), remediation of the open high findings | 🟡 Partial; see [plan](PHASE_7_EVALUATION_PLAN.md), [audit](PHASE_7_AUDIT.md) (PARTIAL: 0 critical, 3 high, 7 medium, 9 low), [fix verification](PHASE_7_FIX_VERIFICATION.md) and the pre-registered [remediation](PHASE_7_REMEDIATION_REPORT.md). Fixed: ADIS-P7-001 (`cp-fpr-v2`), P7-003 (Playwright browser journeys, 7/7), P7-012, P7-019. Open high: P7-002 — feature set 2.0, ADIS-LAB-v2 and new candidates detect every attack (lab F1 0.991, 8/8 new attack scenarios) but still flag 4 of 5 legitimate operations seen out of their learned context and do not transfer to an unseen network (CSE-CIC-IDS2018 ROC-AUC 0.52). Not ready for Phase 8. |

## Phase 0: repository foundation ✅

| Acceptance criterion | Result |
|---|---|
| Directory structure from CLAUDE.md exists | ✅ |
| Single Python workspace installs in editable mode | ✅ `pip install -e . --group dev` |
| Lint passes (`ruff check`, `ruff format --check`) | ✅ |
| Strict type check passes (`mypy`) | ✅ |
| Test suite runs and passes | ✅ |
| `docker-compose.yml` validates; no service starts without its own secret | ✅ `docker compose config` (with and without `.env`); runtime checks per service |
| Version control and CI | ✅ git with a GitHub remote, `.gitattributes`, `.github/workflows/ci.yml`; `ADIS_REQUIRE_SERVICES=1` makes missing services fail in CI. The service jobs had never run a test: fixed 2026-09-30 (*Known gaps*) |
| README, CLAUDE.md, ARCHITECTURE, DEVELOPMENT, IMPLEMENTATION_STATUS present | ✅ |

The compose infrastructure first ran during the Phase 1 verification (Kafka and the
test PostgreSQL); Redis, the Supabase Postgres image and the `app` profile containers
first ran during the remediation. GNU make is still not installed on the development
machine, so `make` targets were run through their direct commands.

## Phase 1: foundations and ingestion pipeline ✅

### Acceptance

| Criterion | Result |
|---|---|
| Unit tests for every deliverable | ✅ 1448 passed; 1 skipped (a POSIX-only permission check) |
| Integration tests against real Kafka, PostgreSQL and Redis (database, Kafka, Redis, API, normalizer), with `ADIS_REQUIRE_SERVICES=1` | ✅ 56 passed; 3 skipped (Supabase role tests, not applicable to plain PostgreSQL) |
| The same on the Supabase Postgres image (`supabase/postgres:17.6.1.177`) | ✅ 59 passed, 0 skipped; database suite through the transaction-pooler code path: 40 passed |
| End-to-end verification: single, batch, invalid and duplicate events, a real agent (registration, API outage, crash), database outage, Kafka outage | ✅ PASS, 42 of 42 checks ([report](PHASE1_VERIFICATION_REPORT.md), [method](VERIFICATION.md)) |
| Lint (`ruff check`, `ruff format --check`) and strict type checks (`mypy`) | ✅ |
| Hosted Supabase project (Supavisor pooler, TLS) | ✅ Migrations applied (head `5b8e2c4f1a93`); database suite passing in session (5432) and transaction (6543) modes; normalizer suite passing; Supabase security advisor shows only the intended "RLS without policies" notices. On 2026-09-30 the project was migrated to head `9c4e2b7a1d35` and the whole pipeline ran on it; synthetic test data was left there ([report §5.4](AUDIT_FOLLOW_UP_REPORT.md#54-what-was-left-on-the-hosted-project)) |

### Deliverables

| Deliverable | Location | Status |
|---|---|---|
| Centralized configuration | `packages/config` | ✅ Done |
| Structured JSON logging, correlation (request/trace ids), secret redaction | `packages/observability` | ✅ Done |
| Event envelope | `packages/events` | ✅ Done |
| Canonical security event schema v1.0 (telemetry) | `packages/events/canonical` | ✅ Done |
| Database infrastructure: engine, sessions, transactions, health, repositories, migrations | `packages/database`, `alembic.ini` | ✅ Done |
| First schema: `agents`, `security_events`, models, repositories | `packages/database/models`, `packages/database/repositories`, migration `23e849fe26bd` | ✅ Done |
| Kafka transport: topics, producer, consumers (per record and batch), retries, dead letters | `packages/kafka`, `scripts/kafka_create_topics.py` | ✅ Done |
| Ingestion API | `apps/api` | ✅ Done |
| Endpoint agent | `apps/agent` | ✅ Done (log file collector, development simulators) |
| Normalization pipeline (accepted topics → `security_events` + `adis.security.events`) | `apps/normalizer` | ✅ Done |
| End-to-end verification harness and report | `tests/e2e/phase1`, `docs/VERIFICATION.md` | ✅ Done |
| Agent registry (`system.agent_registered` → `agents`) | `apps/normalizer`, `AgentRepository.register_agents` | ✅ Done (remediation, OD-18) |
| Redis access (namespaced keys, expiring values, atomic windows, health) and the shared API rate limiter | `packages/redis`, `apps/api/rate_limit.py` | ✅ Done (remediation) |
| Prometheus metrics (API, normalizer) and the normalizer's health, readiness and metrics listener | `packages/observability/metrics.py`, `health_server.py` | ✅ Done (remediation, OD-22) |
| Container images and supervision (compose profile `app`) | `infrastructure/docker/Dockerfile`, `docker-compose.yml` | ✅ Done (remediation) |

Moved out of Phase 1, because they are not on the ingestion path and belong with their
consumers:

- Grafana dashboards and alerting → Phase 7 (hardening). The metrics themselves were
  added in Phase 1 by the remediation.
- Payload schemas for anomalies, threats and responses → Phases 2–4, with the components
  that produce them.
- JWT verification primitives → Phase 6 (dashboard authentication). Ingestion uses
  per-client tokens (OD-16).

### Phase 0–1 audit and remediation (2026-09-25 / 2026-09-26)

The audit ([PHASE_0_1_AUDIT.md](PHASE_0_1_AUDIT.md)) rated both phases PARTIAL: 22
findings (4 high, 9 medium, 9 low). The remediation
([PHASE_0_1_REMEDIATION.md](PHASE_0_1_REMEDIATION.md)) fixed 19 of them fully.

- Partly fixed: the hosted Supabase check (004); old timestamps and port 0 accepted by
  decision (014); the spool encryption decision (022).
- It also fixed five issues found along the way:
  - Kafka advertised `localhost` behind a 127.0.0.1-only port, costing 2 s per
    connection on Windows;
  - a Redis outage delayed every rate-limited request;
  - the Redis container ran as root;
  - Grafana could fall back to its default password;
  - a flaky test reader.
- Every suite was then re-run against real services (see *Acceptance* above).

### Phase 1 verification (2026-09-25)

The verification ran every service as a real process, against a real Kafka 3.9.1 broker
and PostgreSQL 17 in Docker. The outages were real container stops. Full results are in
[PHASE1_VERIFICATION_REPORT.md](PHASE1_VERIFICATION_REPORT.md).

| Scenario | Sent | Accepted | Normalized | Stored | Duplicates | Failed | Dead-lettered | Latency p50 | Latency p95 |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| Single events | 3 | 3 | 3 | 3 | 0 | 0 | 0 | 62 ms | 62 ms |
| Batches (3 × 100 mixed) | 300 | 300 | 300 | 300 | 0 | 0 | 0 | 250 ms | 281 ms |
| Invalid events and poison records | 18 | 7 | 7 | 7 | 0 | 8 | 3 | 47 ms | 47 ms |
| Duplicate submissions | 72 | 72 | 10 | 10 | 62 | 0 | 0 | 86 ms | 125 ms |
| Temporary database failure (15.5 s down) | 100 | 100 | 100 | 100 | 0 | 0 | 0 | 15.9 s | 15.9 s |
| Temporary Kafka failure (20.5 s down) | 100 | 100 | 100 | 100 | 0 | 0 | 0 | 31.1 s | 31.1 s |
| **Steady state** (first four) | **393** | **382** | **320** | **320** | **62** | **8** | **3** | 250 ms | 281 ms |

- **Latency.** It runs from the generator's first send to the normalized event on
  `adis.security.events`. In the outage rows it includes the outage.
  - After the database restart, the 100 queued events were stored within 0.4 s.
  - After the broker restart, all 100 events were accepted and stored within 10.7 s.
    The clients received `503` sixteen times meanwhile and retried.
- **Correctness.** No accepted event was lost, every event has exactly one row, no valid
  event was dead-lettered, and duplicates created no rows and no re-publications.

**Problems found and fixed by the verification.** The first three surfaced only against
real services:

1. **Topic provisioning crashed with INFO logging enabled.** `ensure_topics` logged a
   field named `created`, which is a reserved `LogRecord` attribute. Unit tests run with
   INFO disabled, so they never built the record. Fixed (`topics_created`), and a new
   guard test scans every `extra=` key in the codebase for reserved names.
2. **`GET /ready` stayed `200` while Kafka was down.** The check used
   `partitions_for`, which aiokafka answers from cached metadata. The unit-test fake
   wrongly modelled it as a broker round trip. Fixed:
   - a new `KafkaProducer.ping()` performs a real metadata request;
   - the fake now matches aiokafka;
   - a regression test proves every readiness call reaches a broker.
3. **Migrations misbehaved when the role's default schema is `adis`.** A role named
   `adis` gets that default from the standard `search_path`, and autogenerate then
   proposes re-creating every table. `env.py` now refuses such a connection with
   instructions, the test role is `adis_test`, and an integration test covers the guard.
4. **Numeric-string timestamps were accepted as Unix time** (OD-21). `"2026"` became
   1970-01-01T00:33:46Z. Such strings are now refused like epoch numbers, as
   EVENT_SCHEMA.md always said.
5. **Test fixes found on the first real run.**
   - `Result.tuples()` is deprecated in SQLAlchemy 2.1.
   - The replay test's completion condition held before the replay started.
6. **There was no disposable database for tests.** Added `postgres-test` (compose
   profile `test`) with `TEST_POSTGRES_PASSWORD` and `TEST_POSTGRES_HOST_PORT`, and the
   `make test-infra-up`, `make test-e2e` and `make verify-phase1` targets.

### Phase 1 completion per the specification (2026-10-19)

The owner asked to complete Phase 1 as pentra.pdf §2 defines it, merging the separate
"muna" Phase 1 implementation into this one and adding syslog and system calls. Comparison
reports: `phase 1/PHASE_1_COMPARISON_REPORT.html`, `phase 1/PENTRA_PDF_COMPARISON.html`;
implementation report: `phase 1/PHASE_1_IMPLEMENTATION_REPORT.html`.

| Requirement (pentra.pdf §2) | Delivered | Location |
|---|---|---|
| Topics `system_logs`, `network_flows`, `auth_events` | The three raw telemetry topics renamed (only the normalizer reads them; OD-39) | `packages/kafka/topics.py` |
| System logs: Syslog, Windows Event Log | Syslog receiver (RFC 3164/5424, UDP/TCP, sender allowlist); Windows Event Log collector (System/Application, checkpoints, privacy rules), ported from muna | `apps/agent/collectors/syslog.py`, `windows_events.py` |
| Network flows: NetFlow/IPFIX, PCAP → extracted features | PCAP files and live capture (bidirectional 5-tuple flows, header-only), NetFlow v5/v9/IPFIX via GoFlow2 with an exporter allowlist, ported from muna | `packets.py`, `flows.py`, `pcap.py`, `live_capture.py`, `netflow.py`, `infrastructure/goflow2/` |
| System calls: Auditd, eBPF → call sequences | auditd log and bpftrace output → `process.syscall_sequence` and `process.started` | `syscalls.py`, `tail.py`, `infrastructure/auditd/adis.rules`, `infrastructure/ebpf/adis-syscalls.bt` |
| User behavior: authentication and access logs → session vectors | Windows Security log (4624/4625/4634/4647/4648/4672/4740) and sshd/PAM → `authentication.session_*` with `adis.session_vector.v1` | `windows_auth.py`, `sessions.py`, `syslog.py` |
| Agents on several devices; Docker per component | A Windows agent and a Linux collector agent (container) in the lab; `adis-python:local` now ships libpcap | `infrastructure/docker/Dockerfile`, `infrastructure/lab/` |

- **Settings.** 37 new `AGENT_*` variables, every collector off by default; safeguards are
  validated (live capture needs `AGENT_LIVE_CAPTURE_AUTHORIZED=true`, promiscuous capture
  needs lab networks, listeners never bind `0.0.0.0` and are loopback unless allowed, flow
  collection needs listed exporters). New dependencies: `scapy`, `pywin32` (Windows only).
- **Tests.** 121 new agent test cases (226 in `tests/unit/agent`), fixtures from muna (Windows
  XML, PCAP, GoFlow2 output) and real-format syslog, audit and eBPF records. Full unit suite,
  ruff and strict mypy pass.
- **Real-data verification.** [PHASE1_REAL_DATA_VERIFICATION.md](PHASE1_REAL_DATA_VERIFICATION.md):
  9,450 real events from 8 sources through API → Kafka → normalizer → PostgreSQL, a 30 s API
  outage without loss, restart and re-send without duplicates. It found six defects, all
  fixed with regression tests, including a pre-existing one: every agent restart
  dead-lettered its registration.
- **Not verified here.** Kernel audit (Docker Desktop cannot reach the initial PID
  namespace; real-format records only), the real Security log (needs "Event Log Readers"),
  live capture on Windows (needs Npcap), "millions of messages per second" and MTTD < 50 ms.

### Centralized configuration: done

- Pydantic Settings sections: `AppSettings`, `SupabaseSettings`, `DatabaseSettings`,
  `RedisSettings`, `KafkaSettings`, `AuthSettings`, `ModelStorageSettings`, composable per
  service.
- Supported variables: `APP_ENV`, `APP_NAME`, `LOG_LEVEL`, `SUPABASE_URL`,
  `SUPABASE_ANON_KEY`, `SUPABASE_SERVICE_ROLE_KEY`, `SUPABASE_DB_URL`, `REDIS_URL`,
  `KAFKA_BOOTSTRAP_SERVERS`, `KAFKA_CLIENT_ID`, `KAFKA_SECURITY_PROTOCOL`, `JWT_AUDIENCE`,
  `JWT_ISSUER`, `DRY_RUN`, `MODEL_STORAGE_BUCKET`, `MODEL_LOCAL_CACHE`,
  `PROMETHEUS_ENABLED`.
- Secrets have no defaults; development defaults apply only in `development`/`test`;
  `staging`/`production` fail fast listing every problem at once.
- Secrets are masked in repr, dumps and errors; `redacted()` gives a loggable view.
- Tests: `tests/unit/config` (sections, environments, secret safety, documentation sync).
- Documentation: variable reference in `docs/DEVELOPMENT.md`; template in `.env.example`.

### Database infrastructure: done

- `packages/database`:
  - `Base`: `adis` schema, naming convention, timezone-aware datetimes.
  - `create_database_engine`: the connection pool, or `NullPool` behind the Supavisor
    transaction pooler.
  - `create_session_factory`.
  - `Database`: `transaction()` unit of work, `provide_session` dependency,
    `health_check()`, `dispose()`, async context manager.
  - `Repository[Model]`.
- New settings in `DatabaseSettings`: `DB_SSL_MODE` (must be explicit in staging and
  production), `DB_TRANSACTION_POOLER`, `DB_POOL_SIZE`, `DB_MAX_OVERFLOW`,
  `DB_POOL_TIMEOUT_SECONDS`, `DB_POOL_RECYCLE_SECONDS`, `DB_CONNECT_TIMEOUT_SECONDS`,
  `DB_COMMAND_TIMEOUT_SECONDS`, `DB_HEALTH_CHECK_TIMEOUT_SECONDS`.
- Migrations: Alembic (`alembic.ini`, `packages/database/migrations/`), with the version
  table in `adis`. Autogenerate is restricted to `adis`, and ruff runs on every generated
  revision. There are no revisions yet, by design.
- OD-1 resolved: Alembic owns `adis`; `supabase/migrations` is for Supabase-platform SQL.
- Tests:
  - `tests/unit/database`: engine options, lifecycle, health check against an unreachable
    server, repositories, base.
  - `tests/integration/database`: connectivity, application name, commit and rollback,
    session dependency, repository round trip, `alembic upgrade head`. These run when
    `TEST_DATABASE_URL` is set.
- Documentation: local, staging and production Supabase workflows in
  `docs/DEVELOPMENT.md` §Database.

### Event envelope and Kafka transport: done

- `packages/events`: `EventEnvelope` with `event_id`, `event_version`, `event_type`,
  `timestamp` (UTC), `producer`, `trace_id` (W3C) and a JSON-object `payload`. Immutable,
  strict, and validation errors never echo input.
- `packages/kafka`:
  - `Topic` catalogue (8 topics) and `topic_specs`.
  - `ensure_topics`: idempotent creation that never alters existing topics.
  - JSON serialization and metadata headers.
  - `RetryPolicy` and `retry_async`: exponential backoff with equal jitter; cancellation
    is never retried.
  - `KafkaProducer`: `acks=all`, idempotent, retries, flush on stop.
  - `KafkaConsumer`: manual commits, at-least-once delivery, retries,
    `NonRetriableError`, graceful stop.
  - `DeadLetterPublisher` and `DeadLetterRecord`: the value and key are kept byte for
    byte, with `adis-dlq-*` headers. The original offset is committed only after the
    dead-letter write succeeds.
- New settings: `KAFKA_TOPIC_PARTITIONS`, `KAFKA_TOPIC_REPLICATION_FACTOR` (must be explicit
  in staging and production), `KAFKA_TOPIC_RETENTION_HOURS`,
  `KAFKA_DEADLETTER_RETENTION_HOURS`, `KAFKA_RETRY_MAX_ATTEMPTS`,
  `KAFKA_RETRY_INITIAL_BACKOFF_MS`, `KAFKA_RETRY_MAX_BACKOFF_MS`.
- Tooling: `scripts/kafka_create_topics.py`, `make kafka-up`, `make kafka-topics`.
- Tests:
  - `tests/unit/events` and `tests/unit/kafka`: in-memory fakes of the aiokafka clients,
    plus construction of the real clients to validate options.
  - `tests/integration/kafka`: topic provisioning, a publish-to-consume round trip with
    the commit checked, a poison record dead-lettered, and a failing handler
    dead-lettered after retries. These run when `TEST_KAFKA_BOOTSTRAP_SERVERS` is set.
- Documentation: local Kafka startup, topics, message format, delivery semantics and
  dead-letter handling in `docs/DEVELOPMENT.md` §Kafka.
- No detectors or other business logic were implemented.

### Structured observability: done

- `packages/observability`:
  - `JsonFormatter`: fixed schema `timestamp`, `level`, `service`, `environment`,
    `message`, `request_id`, `trace_id`, `event_id`, `host_id`, `threat_id`, `action`,
    `latency_ms`, then `logger`, extras and structured `exception`.
  - `configure_logging` (idempotent, stdout).
  - `log_context` and `contextvars` correlation.
  - Redaction by field name and by value.
  - `RequestContextMiddleware`, pure ASGI for FastAPI:
    - `X-Request-ID` is accepted when safe, otherwise generated.
    - `traceparent` is continued, otherwise a new trace starts.
    - Both are returned as response headers, including on the generic 500.
    - One access log per request, without headers or query string.
  - `get_request_id` dependency.
- Trace propagation:
  - `EventEnvelope.trace_id` inherits the current trace.
  - The Kafka consumer binds `trace_id`/`event_id` around handlers, and uses the
    `adis-trace-id` header for undecodable records.
  - The Kafka integration round trip now also asserts the trace crosses the broker.
- Dependencies: `fastapi` (runtime), `httpx2` (dev, Starlette's test client).
- Tests: `tests/unit/observability` (context, redaction, formatter, configuration,
  FastAPI middleware), plus trace-propagation tests in `tests/unit/events` and
  `tests/unit/kafka`.
- Documentation: logging conventions in `docs/DEVELOPMENT.md` §Logging conventions.
- `apps/api` itself is not created yet (API phase). The middleware is exercised by a
  FastAPI app built in the tests.

### Canonical security event schema: done

- `packages/events/canonical`:
  - Version 1.0 models (`v1.py`): `SystemEvent`, `AuthenticationEvent`,
    `NetworkFlowEvent`, `ProcessEvent` and `SecurityEvent`, discriminated by
    `category`, on a shared base (`event_id`, `schema_version`, UTC `timestamp` and
    `received_at`, `event_type`, `source_type`, `source_name`, `host_id`, `agent_id`,
    `severity_hint`, `trace_id`).
  - Network, authentication and process fields, plus bounded JSON `metadata` with
    credential keys redacted.
  - `parse_canonical_event` (version- and category-aware) and
    `serialize_canonical_event`.
  - `to_envelope`/`from_envelope` with consistency checks.
  - `canonical_event_json_schema`.
- Validation:
  - Strict IP parsing, with IPv4-mapped addresses normalized.
  - Port range, and ports only allowed with port protocols.
  - Protocol names and IANA numbers.
  - Timestamps with an offset, normalized to UTC; naive and epoch values rejected.
  - `event_type` must match its category.
  - Attacker-influenced strings are made storable and truncated, never rejected.
- Versioning:
  - The committed contract is `packages/events/canonical/schemas/canonical-event-1.0.schema.json`,
    regenerated with `scripts/generate_event_schemas.py` or `make schemas`.
  - A snapshot test fails on any unplanned schema change.
- `packages.kafka.telemetry_topic` routes each category to its telemetry topic.
- Tests: `tests/unit/events/canonical` (models, metadata, codec, contract), with 100%
  coverage of `packages/events`.
- Documentation: `docs/EVENT_SCHEMA.md`.

### First ADIS schema: done

- Migration `23e849fe26bd` creates `adis.agents` and `adis.security_events`:
  - CHECK constraints on agent vocabularies, `first_seen`/`last_seen` order and port
    ranges;
  - `UNIQUE (event_id)`;
  - a foreign key `agent_id → agents.id ON DELETE SET NULL`;
  - seven secondary indexes (composite and partial where useful, BRIN on
    `received_at`);
  - row-level security enabled.
- Models `AgentRecord` and `SecurityEventRecord`, with `eager_defaults` so server
  defaults never trigger async lazy loads; `to_canonical()` rebuilds events from
  `payload`.
- `SecurityEventRepository`:
  - `store_event` and `store_events_batch` are idempotent via `ON CONFLICT DO NOTHING
    RETURNING`, report inserted and duplicate events, and link only registered agents.
  - `find_event`, `find_events_by_host` and `find_events_by_time_range` are bounded,
    use aware datetimes and return deterministic order.
- `AgentRepository`.
- `uuid7()` for time-ordered primary keys.
- Tests:
  - Unit tests: models, row mapping, repository logic with a fake session, UUIDv7, and
    **migration-versus-models DDL equality without a database**.
  - Integration tests: `alembic check` drift, indexes, row-level security,
    downgrade/upgrade, idempotency, every category round-tripping, IPv6 zone ids,
    agent linkage, `ON DELETE SET NULL`, constraints, queries, 1,500-event batches.
    They passed against PostgreSQL 17 on 2026-09-25.
- Documentation: `docs/DATA_MODEL.md`.

### Ingestion API: done

- FastAPI factory `create_app(settings, publisher=, rate_limiter=)` and the entry point
  `python -m apps.api` (uvicorn with JSON logging only).
- Endpoints:
  - `GET /health` and `GET /ready` (Kafka metadata check).
  - `POST /api/v1/events` and `POST /api/v1/events/batch`, validated with the canonical
    codec, returning `202` after Kafka acknowledgement.
- Request handling:
  - The server stamps `received_at`.
  - Events without a `trace_id` join the request trace.
  - Records carry `adis-ingest-client` and `adis-request-id` headers and are keyed by
    `host_id`.
- Limits and protection:
  - `API_MAX_REQUEST_BYTES`, checked on `Content-Length` and while streaming.
  - The canonical per-event cap.
  - `API_MAX_BATCH_SIZE`.
  - Partial batch acceptance with per-index rejections.
  - Per-client bearer tokens (`API_INGEST_TOKENS`).
  - A per-client, per-event token-bucket rate limit behind the `RateLimiter` protocol,
    with `RateLimit-*` and `Retry-After` headers.
- One error envelope with stable codes; unhandled errors become an opaque `500`
  carrying the `request_id`.
- OpenAPI is generated, with the canonical schemas injected as components and the bearer
  security scheme.
- New settings `API_HOST` (explicit in staging and production), `API_PORT`,
  `API_MAX_REQUEST_BYTES`, `API_MAX_BATCH_SIZE`, `API_RATE_LIMIT_EVENTS`,
  `API_RATE_LIMIT_WINDOW_SECONDS`, `API_PUBLISH_TIMEOUT_SECONDS` and `API_INGEST_TOKENS`
  (secret).
- Supporting changes:
  - `KafkaProducer.publish(headers=)` and `KafkaProducer.partitions_for()`.
  - `RequestContextMiddleware(error_body=)`.
  - The `fastapi` and `uvicorn` dependencies.
- Tests: `tests/unit/api` and `tests/integration/api`.
- Documentation: `docs/API.md`.

### Endpoint agent: done

- **Runtime.** `python -m apps.agent {run,simulate,status,generate}`, with `make agent`,
  `make agent-simulate` and `make agent-status`. See [AGENT.md](AGENT.md).
- **Configuration.** New section `AgentSettings`:
  - `AGENT_SERVER_URL` must be https and explicit in staging and production.
  - `AGENT_TOKEN` (secret) and `AGENT_NAME`.
  - `AGENT_DATA_DIR` must be explicit in staging and production.
  - Flush interval, batch size, maximum queue size, retry backoff bounds and HTTP
    timeout.
  - Log file list, poll interval and read-from-start.
  - Simulation rates, refused outside development and test.
- **Identity.** A stable UUID lives in `<data dir>/agent_id`: created exclusively, never
  replaced when corrupt. Registration uses an idempotent `system.agent_registered` event
  that is acknowledged before telemetry is sent.
- **Collector interface.**
  - The `Collector` and `EventSink` protocols.
  - A log file collector: rotation and truncation aware, checkpointed atomically with
    its events, deterministic event ids, secrets redacted.
  - Authentication and network-flow simulators: only private and documentation
    addresses, labelled `simulated`.
- **Local spool.**
  - SQLite with WAL and `synchronous=FULL`.
  - A hard capacity with backpressure instead of eviction.
  - Deduplication on `event_id`.
  - A quarantine for permanently rejected events, with persistent eviction counters.
- **Batcher and HTTP client.**
  - Batched sends on a flush interval, sent early when a batch is full.
  - Per-response handling: acknowledge, quarantine, halve the batch on `400`/`413`,
    honour `Retry-After`, and exponential backoff with jitter.
  - Nothing leaves the spool unacknowledged.
- **Supporting changes.** `httpx2` moved from dev to runtime dependencies. The
  `AgentSettings` validators are named uniquely, and a regression test checks that
  composed sections keep every validator.
- **Tests.** `tests/unit/agent`, 105 tests. They include `test_contract.py`, which runs
  the agent against the real ingestion API app in-process. `tests/unit/config` covers
  the `AgentSettings` rules.

### Normalization pipeline: done

- **Service.** `python -m apps.normalizer` (`make normalizer`). It consumes
  `adis.system.events`, `adis.auth.events` and `adis.network.events`, and publishes
  normalized events to `adis.security.events`. See [NORMALIZER.md](NORMALIZER.md).
- **Normalization rules.**
  - Envelope-carried fields are filled in.
  - Epoch timestamps (s/ms/µs/ns, within 2000–2099) and RFC 2822 dates become UTC;
    values without a zone are rejected.
  - IP addresses take their canonical form (brackets, whitespace, IPv4-mapped).
  - Numeric ports become integers.
  - Protocol names are lower-cased, numeric strings mapped and aliases resolved.
  - Anything else is left to the strict canonical validation.
- **Deduplication and persistence.** Each batch is one database transaction:
  `ON CONFLICT (event_id) DO NOTHING` inserts, publication of the newly inserted events
  only, and commit after the broker acknowledgements. Kafka offsets are committed after
  that. Duplicates never produce rows or publications, and a failed publish rolls back.
- **Enrichment.** `metadata.adis_ingestion` holds normalizer, time, producer, source
  topic, partition and offset, ingest client, request id and the rewritten fields. The
  key is reserved, and producer-supplied values are replaced.
- **Failures.**
  - Outages are retried until they recover (never dead-lettered).
  - Other failures isolate the batch per event, with bounded attempts before
    dead-lettering.
  - Invalid records are dead-lettered with value-free reasons.
  - A shutdown during an outage leaves the batch uncommitted.
- **Supporting changes.**
  - `packages.kafka.KafkaBatchConsumer` and `BatchAbortedError`.
  - `RAW_TELEMETRY_TOPICS` and `NORMALIZED_EVENTS_TOPIC`.
  - The shared `HEADER_INGEST_CLIENT` and `HEADER_REQUEST_ID` constants, re-exported by
    `apps.api.publisher`.
  - `validate_subscription`, shared by both consumers.
  - The new `NormalizerSettings` section (7 variables).
- **Routing change.** `security`-category events are now published by the ingestion API
  to `adis.system.events` instead of `adis.security.events`, which became the normalized
  stream. Topic descriptions were updated accordingly.
- **Tests.**
  - `tests/unit/normalizer` (110 tests): rules, duplicates, retries, isolation,
    dead-lettering, publisher, failure classification, service lifecycle.
  - `tests/unit/kafka/test_batch_consumer.py`.
  - `tests/integration/normalizer`: end to end with a replay; it needs Kafka and
    PostgreSQL.

## Phase 2: detection ✅

The owner started Phase 2 on 2026-09-26. Steps 2.1–2.7 now provide feature extraction,
streaming feature generation, Isolation Forest training/inference, the shared model
registry, independent statistical host baselines, a PyTorch Autoencoder and authoritative
versioned anomaly fusion with durable PostgreSQL/Kafka delivery. Phase 3 consumes its
final output (`adis.anomalies`).

### Deliverables

| Deliverable | Location | Status |
|---|---|---|
| Feature definitions, feature set 1.0, `FeatureVector`, leakage-safe extraction functions | `packages/features` | ✅ Done |
| Streaming feature generation: rolling per-host state, `adis.security.events` → `adis.features` and `adis.feature_vectors` | `apps/feature_generator`, `packages/features/rolling.py`, migration `8d71974ea3aa` | ✅ Done |
| Detector service (consume `adis.features`, score vectors) | `apps/detector` | ✅ Shared lifecycle; independent IF, statistical and AE workers/groups |
| Isolation Forest: training, evaluation, preprocessing, inference and artifacts | `ml/training`, `ml/evaluation`, `ml/datasets`, `packages/detection` | ✅ Step 2.3 implemented; [verification](PHASE2_3_VERIFICATION_REPORT.md) |
| Model Registry (Step 2.4), private Supabase Storage adapter | `packages/model_registry`, `adis.model_versions`, `adis.model_version_events` | ✅ Generic lifecycle, immutable private artifacts, explicit activation/rollback, active-family uniqueness; [verification](PHASE2_4_VERIFICATION_REPORT.md) |
| Statistical Anomaly Detector (Step 2.5) | `packages/statistical`, `apps/detector/statistical.py` | ✅ Host/schema-specific historical mean/stddev, finite 0..1 scores, causal sampling, bounded explanations and explicit warm-up; [verification](PHASE2_5_VERIFICATION_REPORT.md) |
| Autoencoder (Step 2.6) | `packages/autoencoder`, `ml/training/autoencoder.py`, `ml/evaluation/autoencoder.py` | ✅ Normal-cohort training, persisted preprocessing, best checkpoints, calibrated inference and shared registry; [verification](PHASE2_6_VERIFICATION_REPORT.md) |
| Per-detector component payloads | `packages/detection/result.py`, `packages/statistical/result.py`, `packages/autoencoder/result.py` | ✅ Separate IF, statistical and AE v1 envelopes on the diagnostic `adis.detector.scores` (moved from `adis.anomalies`, ADIS-P2-012) |
| Anomaly Fusion Engine (Step 2.7) | `packages/fusion`, `apps/detector/fusion*`, `adis.anomaly_results` | ✅ Configurable validated weights, strict (`weighted-mean-v2`: warm-up tolerated)/degraded behavior, explicit failure classification with bounded retries and quarantine, exact version/evidence persistence, outbox recovery and final Kafka events on `adis.anomalies`; [Step 2.7 report](PHASE2_7_VERIFICATION_REPORT.md) (verdict superseded), [completion report](PRE_PHASE3_COMPLETION_REPORT.md) |
| Supervised runtime and monitoring for Phase 2 workers | `docker-compose.yml` (`feature-generator`, `fusion`), `infrastructure/prometheus`, `infrastructure/grafana` | ✅ Restart policies, health checks, scrape targets and dashboard rows, verified at runtime (ADIS-P2-008) |

Phase 2 acceptance follows the owner's Step 2.7 request: a security event reaches the
canonical feature pipeline, all three detectors, fusion, durable `anomaly_results` and
`adis.anomalies`, preserving scores, weights, model/policy versions and traceability.
The Step 2.7 verdict proved premature: the [Phase 2 audit](PHASE_2_AUDIT.md) found one
critical and two high defects (new hosts stalled under the default configuration,
history outages degraded results, backlogs under-counted features). The
[pre-Phase-3 completion report](PRE_PHASE3_COMPLETION_REPORT.md) records their fixes
and the verification of the whole system; production detection quality and hosted
deployment are separate validation work.

### Alignment with the specification (2026-10-21)

The owner asked for Phase 2 exactly as pentra.pdf §3 defines it. Report:
[PHASE2_SPEC_ALIGNMENT_REPORT.md](PHASE2_SPEC_ALIGNMENT_REPORT.md); decisions: OD-40.

| Requirement (pentra.pdf §3) | Delivered | Location |
|---|---|---|
| Step 4: four levels with dynamic thresholds | Fusion `weighted-mean-v3`: every result gets `detection_level` (`none`, `low` 0.3, `medium` 0.5, `high` 0.7, `critical` 0.9) under starts adapted per host (same UTC hour over 7 days, else last 24 h, else base; bounded shift; attacks never learned); evidence stored and rechecked; event version 2; `anomaly_results.detection_level` | `packages/fusion/levels.py`, `history.py`, `packages/database/repositories/score_history.py`, migration `26057945f6eb` |
| The level's action | `baseline-rules-v2` (default): low monitor, medium rate limit, high block, critical isolate; every gate kept; threat severity is the level; threats open from `IMMUNE_THREAT_MIN_LEVEL` | `packages/response`, `packages/immune/context.py`, `apps/immune_engine/processor.py` |
| 150 ms | Detectors and score history concurrent; stage metric `adis_fusion_stage_seconds`; measured p95 95–110 ms, p99 ≤ 140 ms at 2 events/s | `apps/detector/fusion*.py`, `tests/e2e/test_phase2_latency.py` |
| Score `0.4·IF + 0.4·AE + 0.2·Stat` | Unchanged defaults | `FUSION_*` |

- **Compatibility.** `FUSION_ALGORITHM=weighted-mean-v2` and
  `RESPONSE_POLICY_ALGORITHM=baseline-rules-v1` restore the earlier behavior with the
  same versions (the v2 fusion version equals the frozen Phase 7 manifests);
  `ResponsePolicy()` still means v1. Stored v1/v2 results keep validating. End-to-end
  tests that reproduce earlier conditions pin them.
- **Operator console.** The operator API returns `detection_level`; the threat page
  shows it next to the final score.
- **Not changed.** Phase 4 execution gates (DRY_RUN, lab, approval, calibrated
  interlock); the specification's combined actions stay single recommendations.
- **Still open.** F1 0.94 on real traffic (ADIS-P7-002); throughput under sustained
  load (ADIS-P7-008); adaptation needs each host's own history (new hosts use the base
  starts). The new fusion version has no approved calibration yet, so active responses
  stay blocked by the interlock (`DETECTION_NOT_CALIBRATED`) until one is approved.

### Pre-Phase-3 completion (2026-09-27)

| Criterion | Result |
|---|---|
| Audit findings ADIS-P2-001 (CRITICAL), -002 and -003 (HIGH) | ✅ Fixed; real-service regression tests, each failing when its fix is reverted |
| Other findings | ✅ P2-004, -006, -008, -009, -010, -011, -012 fixed; P2-013 prepared (needs labels); P2-005 (needs labelled data) and P2-007 (throughput) documented non-blocking debt |
| Unit tests | ✅ 2512 passed, 2 skipped (POSIX-only permission checks on Windows) |
| Integration, PostgreSQL 17 | ✅ 123 passed, 3 skipped (Supabase-role tests; they pass on the Supabase image) |
| Integration, Supabase Postgres image | ✅ 126 passed; database suite through the transaction-pooler path 95 passed |
| Storage harness (private artifacts) | ✅ 8 passed |
| End to end: Phase 1 verification and Phase 2 outages (PostgreSQL during the history read, Kafka before publication, Redis restart) | ✅ 4 passed |
| Clean-database migrations up/down/up, drift | ✅ identical schema signature, `alembic check` clean |
| Lint, format, strict types, `pip check`, compose config | ✅ |
| Leakage re-audit, model sanity, performance sanity, traceability and reproduction from a stored row | ✅ No leakage found; see the report (no accuracy claim) |
| Hosted Supabase for Phase 2, detection accuracy, production throughput | ⚠️ Unverified (external) |

### Feature extraction: done

- **Package.** `packages/features` is new. It is shared by the detector and training
  (training cannot import `apps`), an addition to the CLAUDE.md layout justified in
  [ARCHITECTURE.md](ARCHITECTURE.md#behavioral-features-packagesfeatures).
- **Definitions.** Each feature is a `FeatureSpec` with a name, type, description,
  aggregation window, default behavior and default value, plus unit, source categories
  and maximum. The spec validates its own consistency.
- **Feature set 1.0.** It holds the 14 requested features, in a fixed order, with
  `FEATURE_SET_VERSION = "1.0"`. A test pins the contract.
- **`FeatureVector`.**
  - It holds every feature as a typed, required field whose bounds come from the spec.
    Strict types reject booleans and floats for counts, and NaN.
  - It carries `feature_set_version`, `host_id`, `as_of` and `known_at`.
  - `feature_values()` and `as_array()` return the values in catalog order.
- **Functions.** There is one pure function per feature (`failed_logins`,
  `unique_source_ips`, `event_rate`, `hour_of_day`, …). `extract_feature_vector` and
  `compute_feature` bind each spec to its function and window.
- **Leakage rules.** They are enforced in one place, `window_events`:
  - an event's time is `min(timestamp, received_at)`;
  - the window is `(as_of - w, as_of]`;
  - only events with `received_at <= known_at` of the observed host count;
  - each `event_id` counts once;
  - nothing reads the wall clock.
  - `ObservationPoint.for_event` is the observation for scoring one event.
- **Tests.** `tests/unit/features` has 237 tests, with 100% line and branch coverage.
  - Property tests on 25 random histories each: future or unknown events and other hosts
    never change a vector, and offline replay equals online scoring.
  - Mutation checks: removing any leakage rule fails the suite.
- **Documentation.** [FEATURES.md](FEATURES.md), and ARCHITECTURE §5, §10 and §11
  (OD-24 to OD-27).

### Streaming feature generation: done

- **Service.** `python -m apps.feature_generator` (`make feature-generator`, compose
  profile `app`). It consumes `adis.security.events`, writes `adis.feature_vectors` and
  publishes `adis.features`. See [FEATURE_GENERATOR.md](FEATURE_GENERATOR.md).
- **Rolling statistics.** `packages.features.HostFeatureState` keeps sliding 1- and
  5-minute aggregates per host: counts, sums and value multiplicities.
  - Each event enters and leaves each window once; out-of-order observations are
    recomputed exactly from the retained events.
  - Results are identical to `extract_feature_vector`.
  - Redis is not used: the state is in process and rebuilt from `security_events`
    (OD-28).
- **Time-window correctness.** A watermark with allowed lateness
  (`FEATURE_GENERATOR_ALLOWED_LATENESS_SECONDS`), plus a flush when a partition goes
  quiet.
  - Offsets are committed only up to the first unscored event; events later than the
    lateness are counted (OD-24, resolved).
  - Warm-up and backfill come from `security_events`, bounded by the newest receipt seen.
  - The partition state is reset when offsets skip (a rebalance).
- **Determinism.** Vector ids are name-based UUIDs of `(version, event_id)`, storage is
  idempotent, and recomputations are compared with the stored vector (conflicts counted,
  first write kept).
- **Schema versioning.** The `EventFeatureVector` contract has `feature_schema_version`,
  the envelope has `event_type = features.vector_computed` and `event_version` = major
  version, and readers refuse unsupported versions.
- **Missing values.** Nothing is imputed. Empty windows give spec defaults, missing
  attributes are skipped, events without a host get no vector, and missing history is
  loaded before scoring.
- **Database.** Migration `8d71974ea3aa` creates `adis.feature_vectors` with the
  requested columns (`id`, `event_id`, `host_id`, `window_start`, `window_end`,
  `feature_schema_version`, `features jsonb`, `created_at`). It adds
  `UNIQUE (event_id, feature_schema_version)`, CHECKs on window order and on `features`
  being an object, a `(host_id, window_end)` index, BRIN on `created_at`, and RLS.
  - `FeatureVectorRepository` and `SecurityEventRepository.find_host_history` are new.
- **Supporting changes.**
  - `Topic.FEATURES` (`adis.features`, `FEATURE_VECTORS_TOPIC`).
  - `KafkaBatchConsumer`: handlers may return commit positions (`CommitPositions`), and
    `idle_calls` calls the handler on empty polls. Existing handlers are unchanged.
  - The `FeatureGeneratorSettings` section (12 `FEATURE_GENERATOR_*` variables).
  - `functions.py` exposes its event predicates and `rate_per_minute`, so the rolling
    state classifies events with the same code.
  - Makefile target, compose service, Prometheus target.
- **Tests.**
  - Unit: `tests/unit/features/test_rolling.py`, `test_record.py`,
    `tests/unit/feature_generator` (43), and new cases in
    `tests/unit/kafka/test_batch_consumer.py`.
  - Integration: `tests/integration/database/test_feature_vectors.py` and
    `tests/integration/feature_generator` (real Kafka and PostgreSQL, replay
    determinism).
  - Every suite passed on PostgreSQL 17, and on the Supabase Postgres image with no
    skips.
  - The pipeline's and the rolling state's key invariants were mutation-tested.
- **Documentation.** [FEATURE_GENERATOR.md](FEATURE_GENERATOR.md), plus updates to
  FEATURES, ARCHITECTURE (§3, §4, §5, §10, OD-3, OD-24, OD-28), DATA_MODEL and
  DEVELOPMENT.

### Isolation Forest (Step 2.3): done

- **Contract audit.** Reuses canonical feature schema 1.0, all 14 catalog features,
  Step 2.2 ids/persistence and `adis.features`. The wrapper now refuses numeric strings,
  booleans and unexpected feature keys before coercion, and verifies envelope time.
  This incompatibility with the documented strict contract was recorded before editing.
- **Offline training.** Bounded repository pagination in a consistent read-only snapshot;
  source-event metadata recovers `known_at`. Explicit chronological train/validation/test
  cutoffs and at least a five-minute embargo prevent cross-partition history overlap.
  Labels never enter training. Seeded hyperparameters, training fingerprint, split counts
  and dependency versions are recorded. No dataset or production model is fabricated.
- **Shared inference.** `packages/detection` owns the common preprocessing (16 encoded
  columns including cyclic calendar values), finite float32 validation and deterministic
  `clip(-score_samples, 0, 1)` normalization. The score is not a probability of attack.
- **Evaluation.** Separate validation/test score distributions and threshold behavior;
  external labels optionally enable precision, recall, F1, false positive rate and ROC-AUC.
  Real labels are absent, so no production accuracy claim is made.
- **Artifacts.** Immutable private local `.adis` bundles with JSON metadata, checksum and
  skops model; exact versions, feature order, dependency compatibility and estimator
  structure validated on load. Minimal `ArtifactStore` is the Step 2.4 integration point.
  No registry tables, Supabase Storage adapter or migration added.
- **Worker.** `python -m apps.detector` / `make detector` loads a configured model once,
  scores feature envelopes and publishes per-model results on `adis.anomalies`. Invalid
  inputs use existing DLQ handling, transport outages retry, model failures leave offsets
  uncommitted. Trace/host routing and deterministic result ids support at-least-once replay.
  Structured logs, Prometheus metrics and health/readiness endpoints reuse existing tools.
- **Verification.** See [PHASE2_3_VERIFICATION_REPORT.md](PHASE2_3_VERIFICATION_REPORT.md)
  for exact unit, real Kafka/PostgreSQL/Supabase-image, lint and type-check results.
  [ISOLATION_FOREST.md](ISOLATION_FOREST.md) documents commands and all contracts.

### Model Registry (Step 2.4): done

- One generic service/repository and shared lifecycle for all model families. Isolation
  Forest and the Step 2.6 Autoencoder use family validators (the Phase 3 DQN, step 3.5, later added its own).
- Alembic `c29a471f0d62` adds private registry/journal tables, immutable-version triggers,
  RLS, identity uniqueness and a partial unique active-family index. Supabase platform
  migration `20260927010000` provisions private `adis-models` and restrictive client policies.
- Training reserves a run, uploads a validated version and stops at candidate. Explicit
  activation serializes the family, retires the previous active row, and promotes the
  target in one transaction. Retired validated versions support explicit rollback.
- Default worker loading resolves the active named version, verifies the independent
  SHA-256 and existing schema/dependency/estimator contract, then caches the model.
  Restart workers after promotion/rollback. Scores carry the registry version UUID.
- Backend CLI supports inspection, activation, retirement, failure and local artifact
  import. Explicit `--local-only` / `--local-artifact` preserve Step 2.3 offline workflows.
- Real PostgreSQL/Supabase lifecycle/race/rollback tests, real Kafka registry scoring,
  real private Storage access and end-to-end regressions are detailed in the
  [verification report](PHASE2_4_VERIFICATION_REPORT.md).
- Hosted deployment is pending: no hosted service-role key was available. Verification
  used disposable local Supabase PostgreSQL and the official Storage service. Hosted
  migrations/bucket setup and operator-reviewed activation remain deployment work.

### Statistical Anomaly Detector (Step 2.5): done

- Canonical FeatureVector input; 12 catalog numeric windowed features, excluding cyclic
  hour/day. Pure reusable selection/scoring and a separate async history source.
- Recent baseline is same-host/schema history over 24 hours, at most 288 spaced samples.
  Both event-time and strictly earlier knowledge-time cutoffs exclude future information;
  the current five-minute window never overlaps baseline windows.
- Population mean/stddev with positive absolute/relative scale floors; deterministic
  threshold-to-saturation mapping yields 0..1. Maximum feature deviation gives the
  statistical score. Missing/non-finite values are rejected; zero variance stays finite.
- Under 20 historical samples returns `insufficient_history=true`, score 0 and reason;
  this is warm-up abstention, not a normality claim. Explanations are limited to 12
  feature summaries and 3 highest contributors by default.
- Existing persisted feature history in Supabase remains authoritative. Source-event
  projections recover `known_at`; a read-only repeatable-read snapshot waits for current
  feature commit. No Redis dependency, migrations, trained artifact or second registry.
- `python -m apps.detector --statistical` uses its own Kafka group and port 9105,
  publishing independent `statistical_anomaly_score` results to `adis.anomalies`.
  IF output/model-registry behavior remains unchanged. Scores are not fused.
- Database unavailability retries without score/offset commit; corrupted provenance
  stops uncommitted. Policy and selected-history fingerprints distinguish changed
  backfills while fixed-input retries retain result IDs. Structured logs and bounded
  Prometheus metrics cover score, history size, insufficiency, latency and retries.
- [Guide](STATISTICAL_DETECTOR.md) documents the score, complementary role, recovery,
  retention/replay limits, drift/contamination sensitivity and SQL scaling debt.
  [Verification](PHASE2_5_VERIFICATION_REPORT.md) records unit, real database/Kafka,
  Storage, regression, lint and type-check results.

### Autoencoder Anomaly Detector (Step 2.6): done

- Existing canonical FeatureVector, schema/order and shared cyclic encoding; 16 encoded
  columns. Log1p on the 12 count/rate/byte features, then training-only mean/stddev scaling
  with a positive floor. Persisted transform is reused unchanged by inference.
- Configurable PyTorch dense mirrored network, default 16→32→16→4→16→32→16, ReLU hidden
  layers and linear output. CPU default; explicit CUDA selection/error handling, local
  seeds, DataLoader batching, train/eval modes and no-grad inference.
- Mandatory normal-data policy: externally labeled normals or reviewed host/time cohort
  with a reason. No repository production labels exist and none are invented. Existing
  chronological/receipt cutoffs and embargo protect train/validation/test separation.
- Adam/MSE training, weighted loss tracking, configurable patience/minimum improvement,
  atomic best-state checkpoints and restoration. Test rows never fit preprocessing,
  choose epochs or calibrate scores. Short real training runs are used in unit tests.
- Normal-validation reconstruction-error quantile defines a persisted positive threshold.
  `error/(error+threshold)` gives `autoencoder_anomaly_score` 0..1; 0.5 means threshold,
  not 50% attack probability. Reports include raw-error distributions, losses and labeled
  precision/recall/F1/FPR/AUC only where external labels support them.
- Same registry/lifecycle/private Supabase Storage as IF, using `model_type=autoencoder`.
  Training ends at candidate. Restricted tensor-only state_dict loading validates keys,
  shapes, finiteness, architecture, feature/scaler/calibration metadata, runtime versions
  and independent checksums. No new database migration or registry.
- `python -m apps.detector --autoencoder` caches one approved active artifact and emits
  independent AE events on `adis.anomalies`. Default group `adis-autoencoder-detector`,
  port 9106. No model reload or training per event. Failures stop uncommitted; invalid
  input uses the existing DLQ. Logs and metrics include raw error, score and latency.
- Real three-worker Kafka test preserves independent IF/statistical/AE scores. Real
  PostgreSQL/Supabase registry tests and private Storage CLI round trip cover candidate,
  activation, rollback, integrity and failure paths. [Guide](AUTOENCODER.md) and
  [verification report](PHASE2_6_VERIFICATION_REPORT.md) record implementation and checks.
- Step 2.7 now composes these existing public contracts. Independent APIs remain preserved.

### Anomaly Fusion Engine (Step 2.7): done

- Pure versioned policy/weighted mean, central 0.4 IF / 0.4 AE / 0.2 statistical defaults,
  finite nonnegative weight validation and strict result score/lineage/version checks.
- Strict mode defaults to requiring all three scores. Opt-in degraded mode records null
  missing scores, explicit reasons/names and renormalized effective weights. Statistical
  warm-up abstains; no positive available weight fails. No invented probability/confidence.
- Bounded contributor/agreement/degraded reason codes. Full component snapshots and
  exact registry/statistical identities support later explanation and fusion replay.
- Alembic `d8f7a6b5c4e3` adds `adis.anomaly_results`: private RLS, source foreign keys,
  score constraints, immutable evidence and unique feature/policy identity. No separate
  model registry or Supabase Storage changes.
- `--fusion` reuses the existing service lifecycle and public detector methods with its
  own group/port. Commit result → publish saved envelope → commit receipt → acknowledge
  input. Bounded pending scans also run on idle polls, across policy revisions. First
  committed evidence wins; Kafka retries carry identical envelopes and deterministic IDs.
- Unit and real-service checks cover score policies, degradation, failures, concurrent
  duplicates, source commitment, immutable rows, crash/retry boundaries and the complete
  security-event-to-final-output Phase 2 flow. Existing Phase 2 regressions are retained.
- [Guide](FUSION.md) and [verification](PHASE2_7_VERIFICATION_REPORT.md) document exact
  checks, schema, replay/retention semantics and remaining operational work. (At the
  time, Phase 3 and responses were unimplemented.)

## Phase 3: immune learning core ✅

Scope, as defined by the owner's Phase 3 audit: steps 3.1–3.6 (rule policy, threat
model, threat clustering, RL environment, DQN, policy evaluation), plus a running stage
that turns final Phase 2 anomalies into threat context and persisted recommendations
without executing anything.

Started on 2026-09-27, after the [pre-Phase-3 gate](PRE_PHASE3_COMPLETION_REPORT.md).
The rule policy (3.1) and the RL work (3.4–3.6) were first filed here as "Phase 4
(early)"; the audit's scope supersedes that (ADIS-P3-012).

The [Phase 3 audit](PHASE_3_AUDIT.md) (2026-09-27) found **FAIL, not ready for Phase 4**:
one critical, four high, five medium and four low findings. All fourteen were addressed
the same day; see the [remediation report](PHASE_3_REMEDIATION_REPORT.md). The audit
document is kept unchanged as evidence of the state before the fixes.

### 3.1 Rule policy

| Deliverable | Location | Status |
|---|---|---|
| Deterministic baseline policy: `no_action`, `monitor`, `alert`, `rate_limit`, `block`, `isolate`, `deploy_honeypot` from anomaly score, confidence, known threat, asset criticality and recent alerts | `packages/response` | ✅ Recommendations only (`execution="recommendation_only"`, disruptive decisions flagged); bounded reason codes; content-addressed policy version |
| Configurable thresholds | `ResponsePolicySettings` (`RESPONSE_POLICY_*`) | ✅ Validated at start-up (ordered score thresholds, non-decreasing confidence gates); deception off by default |
| Operator gate checks for any decision (`gate_violations`) | `packages/response/gates.py` | ✅ The rule policy never violates its own gates (property test: 20,000 random states under each of two policies) |
| Production input sources, recorded with every decision | `packages/immune/context.py`, `apps/immune_engine` | ✅ See [IMMUNE_ENGINE.md](IMMUNE_ENGINE.md) §3; confidence is evidence coverage, criticality is configuration |
| Tests | `tests/unit/response`, `tests/unit/immune` | ✅ 242 and 68 tests; a mutation check of 18 boundary/rule changes caught all |

### 3.2 Threat model

| Deliverable | Location | Status |
|---|---|---|
| Threat abstraction: `threats` and `threat_events` tables with lifecycle, range and format constraints, an identity/aggregate guard trigger, event foreign keys and RLS | migration `f6f3db091eeb`, `packages/database/models/threats.py` | ✅ Done |
| Threat repository: create from a first event (host and times derived, receipt-clamped), all-or-nothing and deadlock-free event linking, listing and event pages with keyset cursors, reverse lookup, status and assessment updates | `packages/database/repositories/threats.py` | ✅ Done |
| Threat API schemas and contracts | `packages/threats` | ✅ Done; no endpoints yet (need Phase 6 user authN/authZ) |
| Anomaly lineage and idempotent, concurrency-safe threat processing: `threat_anomalies` (one threat per anomaly result), per-host advisory lock, deterministic join-or-open rule | migration `9c4e2b7a1d35`, `packages/database/repositories/immune.py`, `apps/immune_engine/processor.py` | ✅ 1, 2 and 10 deliveries and 6 concurrent workers give one threat (tested) |
| Tests | `tests/unit/threats`, `tests/integration/database/test_threats.py`, `tests/integration/immune_engine` | ✅ 85 unit, 32 integration, plus the immune processor tests |

### 3.3 Threat clustering

| Deliverable | Location | Status |
|---|---|---|
| DBSCAN clustering: `cluster-features-v1` (log-scaled derived behavior only), deterministic content-addressed runs, cluster metadata and explanations, label-free quality and bootstrap stability, immutable `cluster_runs`/`clusters`/`cluster_members`, `threats.cluster_id` foreign key and dominant-cluster references, one-shot CLI | `packages/clustering`, `packages/database/repositories/clusters.py`, `apps/immune_engine`, migration `1f2c3adc231c` | ✅ Never triggers responses (enforced by tests); defaults calibrated on synthetic campaigns only |
| Per-anomaly noise records (`cluster_noise`) | migration `9c4e2b7a1d35`, `ClusterRepository.noise`/`noise_runs` | ✅ |
| Tests | `tests/unit/clustering`, `tests/integration/database/test_clusters.py`, `tests/integration/immune_engine/test_clustering_service.py` | ✅ 71 unit, 10 database, 6 service/CLI tests; 10 mutations all caught |

### 3.4 RL environment

| Deliverable | Location | Status |
|---|---|---|
| Offline RL environment: Gym-like `reset`/`step`, `Discrete(7)` actions in a fixed order, 16-float state | `ml/rl` | ✅ Offline only: accepts simulated or historical sources only, scores labels, imports nothing that can act, imported by no service (enforced by tests) |
| Episode ends are truncations with a reason, never terminations (ADIS-P3-004) | `ml/rl/environment.py` | ✅ |
| Configurable reward: named, fingerprinted components | `ml/rl/rewards.py` | ✅ Guarantees enforced by validation; unchanged by the remediation (`reward-v1:861f44da…`) |
| Episode sources: seeded reactive simulator (configurable signals and severity weights, false immune-memory matches on benign bursts) and non-reactive labelled JSONL replay | `ml/rl/scenarios.py` | ✅ Simulator dynamics are illustrative assumptions; no historical exporter or labelled dataset yet (OD-31) |
| Reference agents and evaluation | `ml/rl/evaluation.py` | ✅ Seeded; simulator sanity check only, no accuracy claims |
| Tests | `tests/unit/rl` | ✅ 312 tests; 17 mutations all caught |

### 3.5 DQN

| Deliverable | Location | Status |
|---|---|---|
| DQN policy package: observation/action contract, runtime observation encoder (parity-tested with `ml.rl`), seeded Q network, deterministic checksummed tensor artifact carrying its encoding, recommendation-only inference | `packages/dqn` | ✅ `execution` fixed to `recommendation_only`; imports nothing that can act; loaded only by the immune engine's reviewed shadow wiring (tested) |
| DQN training: target network, experience replay, epsilon-greedy, Double-DQN Huber/Adam updates, best-validation selection, held-out comparison, seed streams, exact resumable checkpoints, per-episode metrics | `ml/training/dqn` | ✅ Offline only; bit-reproducible on CPU |
| Toy learning test with a known optimum (ADIS-P3-007) | `tests/unit/dqn/test_observation_toy.py` | ✅ Two seeds learn the optimal policy exactly at γ = 0.95 |
| Registry integration: `dqn` family validator, `train_registered` (reserve, train, seal; never a candidate or active by itself), CLI | `packages/model_registry/dqn.py`, `ml/training/dqn/registered.py` | ✅ Verified with PostgreSQL 17, the Supabase image and private Supabase Storage |
| Tests | `tests/unit/dqn`, `tests/integration/database/test_dqn_registry.py`, `tests/integration/storage/test_dqn_artifacts.py` | ✅ 166 unit, 9 registry and 2 Storage/CLI tests; 22 mutations all caught |

### 3.6 Policy evaluation

| Deliverable | Location | Status |
|---|---|---|
| Rule versus DQN on identical scenarios; correct decisions, false positives, unnecessary escalations, unsafe actions, missed threats and attack steps, cost, reward; paired bootstrap bound | `ml/evaluation/policies` | ✅ Deterministic, fingerprinted; scenario seeds disjoint from training |
| Acceptance gates and reports; `gate_version` is the only path to candidacy; never activates | `ml/evaluation/policies` | ✅ The reference DQN, regenerated after the fixes, is rejected by the defaults (unsafe actions and missed attack steps) |
| Tests | `tests/unit/policy_evaluation`, `tests/integration/database/test_policy_gating.py`, `tests/integration/storage/test_dqn_artifacts.py` | ✅ 103 unit, 7 registry, 2 Storage/CLI tests; 18 mutations all caught |

### Phase 3 runtime (immune engine)

| Deliverable | Location | Status |
|---|---|---|
| Intake contract: only `detector.anomaly_fused` v1 with a consistent identity; component scores and malformed records dead-lettered | `packages/immune/intake.py` | ✅ |
| Worker: verification against `anomaly_results` (quarantine otherwise), threat processing, authoritative rule decision, optional shadow DQN decision with gate violations, one transaction per anomaly | `apps/immune_engine` (`python -m apps.immune_engine run`) | ✅ Nothing is executed |
| Decision persistence: append-only `policy_decisions` (recommendation-only, rule authoritative, DQN shadow, all by CHECK), inputs, sources, state and trace | migration `9c4e2b7a1d35`, `packages/database/repositories/immune.py` | ✅ |
| Delivery: at-least-once offsets, idempotent replays, bounded retries for database and broker outages, restart recovery | `apps/immune_engine/pipeline.py` | ✅ Tested with real Kafka and PostgreSQL, and E2E outages |
| Configuration (`IMMUNE_*`), health/readiness/metrics on 9108, compose `immune-engine`, Prometheus job, Grafana row | `ImmuneSettings`, `apps/immune_engine/service.py`, `docker-compose.yml`, `infrastructure/` | ✅ |
| Tests | `tests/unit/immune`, `tests/integration/immune_engine/test_processor.py`, `test_worker.py`, `tests/e2e/test_phase3_pipeline.py` | ✅ 68 unit, 28 processor and 8 worker tests (PostgreSQL 17 and the Supabase image), 3 E2E |

### Deferred beyond Phase 3

| Item | Where it belongs |
|---|---|
| Automatic threat recognition (matching new anomalies to known threats or clusters) and the Redis immune-memory lookup | Done in Phase 5 by behavior fingerprint (not by cluster): [IMMUNE_MEMORY.md](IMMUNE_MEMORY.md) |
| Cluster lineage across runs (OD-30), threat status workflow (OD-29) | Investigation workflow |
| Threat and decision endpoints | Phase 6 (API and dashboard) |

## Phase 4: adaptive response engine ✅

Scope, as defined by the owner's Phase 4 prompts: preflight (4.0), response engine core
(4.1), safe response actions (4.2), high-impact safety architecture (4.3), rollback and
recovery (4.4) and the audit trail (4.5). The execution eligibility interlock, ground-truth
labels and detection calibration were added first (2026-10-01,
[EXECUTION_ELIGIBILITY.md](EXECUTION_ELIGIBILITY.md)). The architecture note and runtime
guide is [RESPONSE_ENGINE.md](RESPONSE_ENGINE.md).

The [Phase 4 audit](PHASE_4_AUDIT.md) (2026-10-02) found **PARTIAL, not ready for Phase
5**: two high, six medium and six low findings, none of them a way to change anything
outside ADIS by default. All were fixed the same day, and two more were found and fixed
while verifying; see the [fix verification](PHASE_4_FIX_VERIFICATION.md). The audit is
kept unchanged as evidence of the state before the fixes.

### 4.0 Preflight

| Deliverable | Location | Status |
|---|---|---|
| Input contract (authoritative rule decision and its eligibility verdict), action domain (Phase 3's, no new action), safety levels, approval modes, DRY_RUN, lab mode, allowlist, idempotency, rollback and audit strategies, Kafka and database boundaries | [RESPONSE_ENGINE.md](RESPONSE_ENGINE.md) §1–§8 | ✅ |
| Hand-off decision (OD-33): PostgreSQL intake, not Kafka | RESPONSE_ENGINE.md §2, ARCHITECTURE.md §11 | ✅ Resolved |

### 4.1 Response engine core

| Deliverable | Location | Status |
|---|---|---|
| One state model (11 statuses, explicit transitions, invalid ones raise) | `packages/execution/states.py` | ✅ |
| Response contract: context, effects, results, verification, the action registry (exact Phase 3 names only) | `packages/execution/contracts.py`, `plans.py` | ✅ |
| Error taxonomy (11 categories, only `transient` retried) | `packages/execution/errors.py` | ✅ |
| DRY_RUN enforced centrally: mutation permits only the gate can mint | `packages/execution/safety.py` | ✅ |
| Approval modes (`automatic`, `human_required` by default, `disabled`); the stricter of the recorded and the configured mode governs | `packages/execution/safety.py`, `ResponseEngineSettings` | ✅ (fixed: P4-002) |
| Persistence and idempotency: UNIQUE `(decision_id, generation)` and `idempotency_key`, compare-and-set with an attempt fence | migration `b8e1f4c2d7a9`, `packages/database/repositories/responses.py` | ✅ |
| Worker with health, readiness and metrics; operator CLI | `apps/response_engine` | ✅ (fixed: P4-001, P4-010, P4-015, P4-016) |

### 4.2 Safe response actions

| Deliverable | Location | Status |
|---|---|---|
| `log_event` (defensive journal), `create_alert`, `notify_operator` (provider protocol; internal `log` provider; external delivery never in dry-run), `increase_monitoring` (internal record) | `apps/response_engine/effects.py`, `notifications.py` | ✅ Each idempotent and verified by reading its record back |
| Enabled safe actions never wait for a human (configuration refuses it) | `ResponseEngineSettings` | ✅ (fixed: P4-009) |

### 4.3 High-impact safety architecture

| Deliverable | Location | Status |
|---|---|---|
| Central gate: action enabled, target valid, eligibility, fresh recommendation, preconditions, lab mode, allowlist, authorization, approval, claim, DRY_RUN | `packages/execution/safety.py`, `apps/response_engine/engine.py` | ✅ |
| Safe defaults: DRY_RUN on, lab mode off (refused in production), empty allowlist (no wildcard, pattern or subnet), high-impact actions disabled, no operator | `ResponseEngineSettings` | ✅ Five gates deny on a fresh deployment |
| Approvals: one per response, roles (isolation needs an admin), no self-approval, no double approval, expiry, approver re-checked at execution | `packages/execution/operations.py`, `packages/security/authorization.py` | ✅ (fixed: P4-002, P4-012) |
| Lab adapter protocol and the simulated controller (no command, socket or container) | `apps/response_engine/lab.py` | ✅ Only controller |
| Conflicting controls serialized per target and action across workers | `ResponseRepository.lock_target` | ✅ (fixed: P4-004) |

### 4.4 Rollback and recovery

| Deliverable | Location | Status |
|---|---|---|
| Reversibility per action, pre-state committed before the mutation, explicit verified rollback, compensation only after a failed verification or a partial effect, operator and emergency rollback with their permissions | `apps/response_engine/engine.py`, `effects.py` | ✅ (fixed: P4-005) |
| Crash recovery at five points and reconciliation by execution id | `apps/response_engine/engine.py` | ✅ (fixed: P4-013, P4-014) |

### 4.5 Audit trail

| Deliverable | Location | Status |
|---|---|---|
| `adis.audit_log`: append and read only; triggers refuse UPDATE, DELETE and TRUNCATE except in a retention transaction; 24 event types; redacted, bounded metadata; configuration version; written in the change's transaction | `packages/security/audit.py`, `packages/database/repositories/audit.py`, migration `b8e1f4c2d7a9` | ✅ |
| Lineage from the security event to the rollback under one trace id | integration and end-to-end tests | ✅ |

### Runtime, tests and documentation

| Deliverable | Location | Status |
|---|---|---|
| Compose service, Prometheus job, Grafana row | `docker-compose.yml`, `infrastructure/` | ✅ (fixed: P4-008); the image itself could not be built in the verification environment (see the fix verification's limits) |
| Tests | `tests/unit/execution`, `tests/unit/response_engine`, `tests/unit/security`, `tests/integration/response_engine`, `tests/e2e/test_phase4_pipeline.py`, `tests/e2e/test_full_chain.py` | ✅ See the [fix verification](PHASE_4_FIX_VERIFICATION.md) for the counts |
| Documentation | RESPONSE_ENGINE, EXECUTION_ELIGIBILITY, ARCHITECTURE, DATA_MODEL, DEVELOPMENT, README | ✅ (fixed: P4-007) |

### Deferred beyond Phase 4

| Item | Where it belongs |
|---|---|
| Response events on Kafka (OD-35) and response or approval endpoints | Phase 6 (API and dashboard), with the API's WebSocket and user authentication |
| Executing learned recommendations | Not before OD-32 is decided (the reward trade-off, whether a DQN may ever be authoritative). The response engine reads authoritative rule decisions only, never a shadow DQN decision; only DQN decisions without gate violations could ever qualify |
| A controller for a real, isolated lab network | When such a lab is provisioned (OD-6, still open part) |
| Calibration retirement and pending responses (OD-36); rollback authority for isolation (OD-37) | Owner decisions |
| Audit and response retention job | OD-15 |

## Phase 5: immune memory ✅

Scope, as defined by the owner's Phase 5 prompts (2026-10-02): preflight (5.0), threat
fingerprinting (5.1), persistent memory (5.2), Redis hot memory (5.3), learning from
verified outcomes (5.4), known-threat lookup and policy integration (5.5), then an audit
and its fix verification. The architecture note and runtime guide is
[IMMUNE_MEMORY.md](IMMUNE_MEMORY.md). Memory is advisory context only: it never
executes, approves or authorizes a response, and Phase 4's gates do not read it.

Steps 5.0 to 5.5 are implemented. The audit and its fix verification were folded into
the [Phase 4 + 5 full system validation](PHASE_4_5_FULL_SYSTEM_VALIDATION.md)
(2026-10-03): Stage A found 10 issues at `e32d29c` (0 critical, 1 high, 4 medium, 5 low;
recorded in commit `984bef2` before any fix), Stage B fixed all of them with regression
tests (see *Validation fixes* below).

### 5.0 Preflight

| Deliverable | Location | Status |
|---|---|---|
| Contract: sources of truth, fingerprint, memory model, learning, cache, lookup, policy integration, audit, configuration; conflicts found and decided (phase renumbering, OD-29, unjournaled status changes, `threats.known_threat`, Phase 4's `successful`, the DQN observation) | [IMMUNE_MEMORY.md](IMMUNE_MEMORY.md) §1–§10 | ✅ (commit `dd7da20`) |

### 5.1 Threat fingerprinting

| Deliverable | Location | Status |
|---|---|---|
| `behavior/v1`: event type, canonical protocol, port class, authentication method and result, activity levels of eight features; no hosts, addresses, users, process names, timestamps or identifiers; canonical JSON, domain-separated SHA-256, golden digests | `packages/immune_memory/fingerprint.py` | ✅ (commit `abb9141`) |
| `adis.threat_fingerprints` (one per threat and version, from the opening anomaly), migration `c4a8e2f61b07` | `packages/database` | ✅ |

### 5.2 Persistent memory

| Deliverable | Location | Status |
|---|---|---|
| `adis.immune_memory` (revisioned aggregate, `best-action-v1`), `adis.immune_memory_encounters` (append-only evidence, one current encounter per threat, supersession and retraction, evidence hash), migration `d5b9f3a27c18` with guard triggers | `packages/immune_memory/memory.py`, `packages/database` | ✅ (commit `eeb3302`) |
| Audit events `memory.*`, resource type `immune_memory` | `packages/security/audit.py` | ✅ |

### 5.3 Redis hot memory

| Deliverable | Location | Status |
|---|---|---|
| Revision-guarded cache (atomic versioned write, fences, negative values, TTL), write path fence before commit and refresh after, retried refreshes, single-flight reads, corrupt values discarded, Supabase fallback | `packages/immune_memory/cache.py`, `packages/redis/client.py`, `apps/immune_engine/memory.py` | ✅ (commit `9b9140a`) |

### 5.4 Learning

| Deliverable | Location | Status |
|---|---|---|
| Learning from analysts' classifications (settled) and verified Phase 4 outcomes (`action-outcome-v1`: the decisive response, real executions only, rollbacks never a success); false positives never sampled; reopen and reclassification handled; background learner, `memory learn`, `memory rebuild [--apply]`, `memory show`; migration `e6c1a4b8d392` | `packages/immune_memory/learning.py`, `apps/immune_engine/learning.py`, `apps/immune_engine/__main__.py` | ✅ (commit `6cfab78`) |

### 5.5 Known-threat lookup and policy integration

| Deliverable | Location | Status |
|---|---|---|
| Typed memory context, `recognition-v1` (verified evidence, false-positive history, age, exact version match), explicit degraded states | `packages/immune_memory/recognition.py`, `apps/immune_engine/memory.py` | ✅ |
| Rule policy: optional `memory` input, `known_threat` = analyst's mark or recognition, `IMMUNE_MEMORY_RECOGNIZED` and `IMMUNE_MEMORY_FALSE_POSITIVE_HISTORY`, decision state `rule-input-v2` with the memory context | `packages/response`, `packages/immune/context.py`, `apps/immune_engine/processor.py` | ✅ |
| DQN: no observation change (`known_threat` was trained as memory recognition); artifacts unchanged | [IMMUNE_MEMORY.md](IMMUNE_MEMORY.md) §7 | ✅ Not applicable: no new state schema |
| Observability: recognition and policy-influence metrics, memory fields in the decision log, Grafana "Immune memory" row; compose passes `REDIS_URL` for the optional cache | `apps/immune_engine/metrics.py`, `pipeline.py`, `infrastructure/grafana`, `docker-compose.yml` | ✅ |
| Tests: scenarios A to H, Phase 5 end to end (real workers, Kafka, Redis, simulated lab; a real Redis outage) | `tests/integration/immune_memory/test_policy.py`, `tests/e2e/test_phase5_pipeline.py`, `tests/unit/immune_memory/test_recognition.py`, `tests/unit/response/test_memory.py` | ✅ |

### Validation fixes (2026-10-03)

| ID | Fix | Regression test |
|---|---|---|
| ADIS-P45-001 (high) | Racing first creations of a fingerprint, memory, response, decision or feature vector converge instead of raising a unique violation (`ON CONFLICT DO NOTHING` without a target: the deterministic primary key is not the arbiter) | `test_racing_first_creations_never_fail`, `test_racing_first_encounters_of_a_new_behavior_never_fail`, `test_ten_threats_of_one_behavior_resolved_at_once` |
| ADIS-P45-002 | The learner pages its candidates with a keyset cursor, so threats that cannot be learned never starve the others | `test_threats_that_cannot_be_learned_never_starve_the_others` |
| ADIS-P45-003 | A threat's own encounter is removed from the memory used to decide about it (`own_encounter_excluded`) | `test_a_threats_own_outcome_is_never_evidence_about_itself` and two unit tests |
| ADIS-P45-004 | After a Redis failure the memory cache is bypassed for `IMMUNE_MEMORY_CACHE_RETRY_SECONDS` (default 30) instead of waiting on every lookup | `test_after_a_redis_failure_the_cache_is_bypassed_for_the_retry_interval` |
| ADIS-P45-005 | Retention order rewritten: learned incidents are kept as memory provenance (DATA_MODEL, OD-38) | `tests/integration/immune_memory/test_retention.py` |
| ADIS-P45-006 | `memory rebuild` reads headers and repairs a stored aggregate that no longer validates | `test_a_rebuild_reports_and_repairs_an_inconsistent_memory`, `test_an_inconsistent_stored_memory_is_reported_and_never_used` |
| ADIS-P45-007 | The import-safety test covers the Phase 5 modules | `tests/unit/immune/test_context_gates.py` |
| ADIS-P45-008 | `memory rebuild --apply` requires `--actor` (an admin in `RESPONSE_OPERATORS`, permission `memory:correct`) and `--reason`, both audited | `test_learn_rebuild_and_show` (`tests/integration/immune_memory/test_cli.py`) |
| ADIS-P45-009 | Migration `a69395803a7c`: a trigger enforces the response state machine, immutable identity, final `rolled_back`/`cancelled` and frozen finished executions | `test_the_database_refuses_to_rewrite_a_finished_response` |
| ADIS-P45-010 | Documented and tested outcome of a failed response with `integrity_failure` (`not_executed`) | unit outcome table |

New permanent tests:
- memory never bypasses a Phase 4 gate
  (`tests/integration/immune_memory/test_memory_safety.py`);
- a PostgreSQL outage while learning (`tests/e2e/test_phase5_pipeline.py`);
- a crash between commit and cache refresh
  (`tests/integration/immune_memory/test_cache.py`);
- the whole system in one run, Phase 0 to Phase 5, from HTTP through the real
  detectors, lab responses and learning to the recognition of a later incident
  (`tests/e2e/test_full_system.py`).

### Deferred beyond Phase 5

| Item | Where it belongs |
|---|---|
| An operator interface to classify threats (memory learns only from `resolved` and `false_positive`, which only `ThreatRepository.update_status` can set today) | OD-29, with the threat endpoints of Phase 6 |
| Similarity matching (behavior that differs in one activity level is another fingerprint) | A future fingerprint version or matcher, with its own evaluation |
| Memory-derived DQN state components | A new observation version, retraining and the candidate lifecycle (never automatic) |

## Known gaps and debt

- **Console setup and journey, backend side (2026-11-14).** The guided console is built on the
  existing API; installing at a company would be simpler with: a per-network enrollment token
  for remote sensors (today the admin hands out the platform ingest token), a one-command sensor
  installer, an aggregated per-network setup status (the overview makes one detection-state
  request per shown network), NetFlow/syslog connection tests ("N messages received from X"),
  a notification when a station becomes ready, and one composite job per station (train +
  activate + shadow). `/networks/this-device` ignores the operator's authorization note, so the
  setup wizard uses `POST /networks`. See [CONSOLE_UX.md](CONSOLE_UX.md).
- **Phase 1 collectors (2026-10-19).** Kernel audit, the real Windows Security log and live
  capture on Windows were not exercised (environment limits; see
  [PHASE1_REAL_DATA_VERIFICATION.md §5](PHASE1_REAL_DATA_VERIFICATION.md#5-limits-and-open-points)).
  An agent reinstalled with a new identity that re-reads history produces conflicting
  duplicates (nothing stored twice, but the dead-letter topic fills); decide whether the
  normalizer should ignore `agent_id` in that comparison. NetFlow sequence-gap estimation
  and flow summaries of the original muna collector were not ported. Syslog messages carry
  no identifier, so redelivered syslog cannot be deduplicated.
- **CI: fixed, not yet seen green.** The first GitHub run (2026-09-29, commit `8adba9f`)
  passed `checks`, but `integration` and `supabase-fidelity` failed in the secrets step
  before any test ran (the mask command was written into `$GITHUB_ENV`), and the end-to-end
  step lacked `TEST_REDIS_URL`. Both are fixed in the workflow (2026-09-30); a green run
  needs a push.
- **Throughput and growth on a remote database (measured 2026-09-30).** On the hosted
  Supabase project, from the development machine (about 210 ms per round trip), the
  pipeline processed about 0.16 events per second against 14 locally, with the same number
  of SQL statements per event; fusion is the slowest stage. Data grows by about 13-20 KB per
  event and no retention job exists. Run the workers near the database, reduce round trips,
  and build retention before real data ([AUDIT_FOLLOW_UP_REPORT.md](AUDIT_FOLLOW_UP_REPORT.md)).
- **Host binding (OD-34).** Clients listed in `API_INGEST_CLIENT_HOSTS` can only write their
  hosts. Unlisted clients (connectors) may still name any host; the eligibility interlock
  makes an active response ineligible when any event of its evidence came from such a
  client (`UNTRUSTED_SOURCE_IN_EVIDENCE`).
- **Phase 4 limits.** Only the simulated lab controller exists: nothing has been executed
  against a real lab network. Operators are configuration (`RESPONSE_OPERATORS`) and the
  CLI authenticates nobody beyond the database credentials (Phase 6 binds them to Supabase
  Auth). Monitoring requests have no consumer yet. Responses are not published to Kafka
  (OD-35). The audit trail has no retention job (OD-15). Only the internal `log`
  notification provider exists.
- **Phase 5 limits** (validation §41). Memory learns only from `resolved` and
  `false_positive` classifications, which no operator interface can set yet (OD-29).
  Recognition is an exact fingerprint match. Learned incidents are kept whole as memory
  provenance; archiving needs a decision before a retention job (OD-38, OD-15). Every
  rollback counts as an unsuccessful sample. Recognition can corroborate isolation as an
  analyst's mark does; isolation still needs its score band, confidence, criticality
  limits and an admin approval. Redis must stay private: a forged valid cache value could
  shape a recommendation (never an execution) for up to the TTL.
- Open architectural decisions: see [ARCHITECTURE.md §11](ARCHITECTURE.md#11-open-decisions-and-known-architectural-debt).
  Resolved: OD-1, OD-2, OD-6 (the lab declaration and allowlist; verifying real isolation
  remains), OD-10, OD-12, OD-17, OD-18, OD-19, OD-20, OD-21, OD-22, OD-23, OD-24, OD-28,
  OD-30, OD-33 and OD-34. Partly resolved: OD-5 (no mTLS), OD-16 (tokens are static) and
  OD-32 (the reward trade-off and DQN authority remain). New: OD-35 (response events on
  Kafka), OD-36 (calibration retirement and pending responses), OD-37 (rollback authority
  for isolation), OD-38 (retention of memory evidence).
- Grafana alerting rules do not exist yet (Phase 7); the dashboard does.
- Dead-letter replay tooling does not exist yet (OD-13).
- The Redis rate limiter uses fixed windows, which allow a burst of up to twice the
  budget across a window boundary (OD-17).
- Agent heartbeats without telemetry, and an agent-offline status, are not implemented
  (OD-18).
- Services connect as the Supabase `postgres` role; a least-privilege `adis_app` role is
  still to come (OD-11).
- `supabase/config.toml` does not exist yet. Run `supabase init` once the Supabase CLI is
  installed.
- Feature extraction limits affecting model evaluation:
  - the allowed lateness is static: reordering beyond it, for example after an
    upstream backlog, makes vectors miss events. These are counted (`late`), never
    rewritten (OD-24).
  - missing telemetry reads as zero activity (OD-25). The agent emits no process events
    yet, so the process features are always 0.
  - flow-relative rather than host-relative direction (OD-26);
  - calendar features in UTC (OD-27).
- `feature_vectors` has no retention job yet, like `security_events` (OD-15).
  Vectors are small but number one per event.
- No Grafana panels for the feature generator yet (Phase 7); its metrics are
  scraped.
- Isolation Forest has no representative labeled dataset, operationally validated
  threshold or drift evaluation yet. The in-memory training bound is explicit.
- Feature vectors rely on source-event retention for `known_at`; offline reads reject
  orphaned vectors. Large global training scans may need a `(window_end, id)` index.
- Detector deployment currently uses a separate process; compose scraping/Grafana panels
  remain future work. Step 2.7 durably stores final scores and component evidence in
  `anomaly_results`; independent component workers still publish transport-only results.
- Fusion's initial weights and reason threshold need representative labeled calibration.
  Strict mode refuses sparse-host warm-up; opt-in degraded mode is explicit. First-write
  results are immutable: deliberate rescoring requires a new policy revision and replay.
  Pending recovery requires a running worker; Kafka consumers must deduplicate final IDs.
  Retention must remove/archive published anomalies before their referenced input rows.
- Artifact signing and a locked training/runtime environment remain future work. The
  registry checksum detects Storage-only corruption, not compromise of both authorities.
  Local artifacts require a private operator-controlled directory and matching dependencies.
- Registry activation takes effect when workers load/restart; there is no fleet hot reload.
  Storage/DB partial failures may leave recoverable orphan objects; no automatic garbage
  collection deletes uncertain uploads. See MODEL_REGISTRY.md for recovery.
- Statistical thresholds need representative operational calibration. Mean/stddev can
  absorb drift or contaminated history; there is no seasonality or cohort fallback.
  Sparse hosts explicitly abstain. Per-vector SQL ranking needs production profiling;
  a bounded returned sample does not bound scan cost. Eligible historical backfills or
  retention can change replays, distinguished by the baseline fingerprint/result ID.
  No immutable baseline snapshots or durable score store are added in Step 2.5.
- Autoencoder quality depends on cohort review and representative normal/attack data.
  Normal validation is reused for stopping/calibration; deployment FPR is not guaranteed
  by its percentile. Reconstruction can miss attacks and flag harmless shifts. CUDA,
  large workloads, resumable optimization and automated retraining remain unverified
  or future work. CPU tests use synthetic data, never claimed research benchmarks.
- The RL environment's simulator dynamics and reward defaults are illustrative
  assumptions, calibrated only for internal consistency. There is no historical-episode
  exporter, labelled dataset or off-policy evaluation yet (OD-31).
- The DQN is trained on simulated episodes only. On the reference run (regenerated after
  the Phase 3 remediation) it earned more reward than the baseline mainly through fewer
  false positives, while acknowledging fewer attack steps (detection rate 0.87 against
  0.96) and taking more unsafe actions (10 against 2). The policy evaluation rejects it
  under the default acceptance gates (unsafe action rate and missed attack step rate).
  It may run only in shadow, with every gate violation recorded; the reward's trade-off
  remains open (OD-32). No MLflow tracking; CUDA determinism unverified.
- The immune engine's policy inputs are explicit but partly provisional:
  - `confidence` is fusion evidence coverage, not a calibrated probability;
  - asset criticality comes from configuration (no inventory);
  - `known_threat` is set by analysts only (no automatic recognition);
  - the DQN's response success rate is the training prior, because nothing executes.
  Recommendations are persisted, not published; the response engine reads them from
  PostgreSQL (OD-33). Threat status changes are unjournaled (OD-29).
- Policy-evaluation rate gates compare point estimates with fixed tolerances (only the
  reward gate is statistical); partial overlap of historical training and evaluation
  data cannot be detected from the recorded fingerprint.
- Settings reserved for later phases include `SUPABASE_ANON_KEY` and `AuthSettings`.
  `DRY_RUN` is now the response engine's global switch. Registry services use the
  Supabase URL, backend key and bucket.

## Local environment (current development machine)

| Tool | Status |
|---|---|
| Python 3.12.0, pip 26 | ✅ |
| Docker Desktop 4.66.1 (engine 29.3.1) + Compose v5.1 | ✅ Needed a repair on 2026-09-25. Start-up failed on a stale `%LOCALAPPDATA%\Docker\run\dockerInference` socket that could not be deleted, so the `run` directory was renamed to `run.stale-20260925123140` (safe to delete). Images pulled: `apache/kafka:3.9.1`, `postgres:17-alpine`, and (2026-09-26) `redis:7.4-alpine`, `supabase/postgres:17.6.1.177`, `python:3.12-slim`; built: `adis-python:local`. |
| Node.js 20.11.1, npm 10.2 | ✅ (frontend not yet scaffolded) |
| Git 2.53 | ✅ Repository initialized on 2026-09-26 (`core.autocrlf=false`); two commits and the `origin` remote on GitHub by 2026-09-29 |
| GNU make | ❌ missing: use the direct commands in DEVELOPMENT.md |
| Supabase CLI | ❌ missing: optional, needed only for local Supabase |
| uv | ❌ missing: not required |

## Change log

Entries before the Phase 1 verification use the phase numbers of the time: their
"Phase 2" is part of today's Phase 1.

| Date | Change |
|---|---|
| 2026-11-19 | Training-contamination experiment (`ml/evaluation/contamination`, development only, `tests/unit/contamination` 4 tests). On TON_IoT (visible since its one run): clean training gives the Isolation Forest ROC AUC 0.73 and the Autoencoder 0.61 on TEST; contamination up to 50 % barely moves the forest; the label-free cleanings recover little and the address cap backfires. The barrier is separability, not contamination. Not committed. |
| 2026-11-18 | Live verification of Phase 2 on a disposable stack under its own compose project (the live pipeline untouched): integration on PostgreSQL 481 passed; Supabase Postgres with Storage 327 passed, and 317 through the transaction pooler; end to end 29 passed, 3 skipped; Playwright 13 passed. First live run of the window chain (sensor load matrix): one worker decides about 20 windows/s; no window lost. Fixed: the integration cleanup (five new tables), two stale tests, and the Storage harness port and network (`TEST_STORAGE_HOST_PORT`, `TEST_STORAGE_NETWORK`). Not committed. |
| 2026-11-18 | Phase 2 university plan Step 2.23, first part (OD-56): calibration of window decisions (operating point in the window path, replay of windows, `family@role` in `calibrated_models`); lifecycle gates count window incidents on the address; the entity-path evaluation `ml/evaluation/level3e` with quota periods, `PERIOD_TOO_SMALL`, episodes per address and the frozen `v6` comparison; annex H written and frozen (`ml/experiments/level3e_freeze/manifest.json`, design `04fb69d7…`; refrozen before any run after a memory fix, see annex H §8). Unit suite 5,666 passed, 2 POSIX skips (new: `tests/unit/level3e` 9, `test_window_calibration.py` 5); mypy clean (848 files). The one TON_IoT run: `v7` `CALIBRATION_INFEASIBLE` in both arms; frozen `v6` on the same periods 6 of 12 episodes and 9.9 false incidents/day; insufficient sample. Diagnosis: CAL was two thirds attacks, all its high and critical alerts real; annex H amendment 1 (CAL review) for later datasets, refrozen (`8366ba94…`). Unit suite 5,670 passed. Not committed. |
| 2026-11-17 | Phase 2 university plan Step 2.22, offline part (OD-55): window path costs measured without the database (`ml/experiments/sensor_cost.py`); a shared record budget and entity cap for window states (`FEATURE_GENERATOR_WINDOW_MAX_*`, two gauges); windows keyed by address (tested); sensor load matrix and drill runbook written, not run. Unit suite 5,647 passed (new: `test_window_budget.py` 4, `test_window_partitioning.py` 1); mypy clean (839 files). Not committed. |
| 2026-11-17 | Phase 2 university plan Step 2.21-a: role models of feature set 5.0 (OD-54): range roles and the `set_range_roles` job, per-role Isolation Forest and Autoencoder training on entity windows with a declared fallback to the network's models, `model_versions.scope_role`, bundles with role models and scope fingerprint (`SCOPE_DEFINITION_CHANGED`), window fusion with role models (migration `f2c9a4e6b183`). Unit suite 5,635 passed. Integration not run (Docker stopped). Not committed. |
| 2026-11-17 | Phase 2 university plan Step 2.21, second part: fusion of feature set 5.0 entity windows (`FUSION_INPUT=windows`, model-free, OD-53), window danger rules with second conditions and evidence-only rules, seasonal statistics `entity-seasonal-v1`, detection context entries and the `manage_context_entry` job, `SILENT` sensor gaps, behavior classes `beaconing` and `slow_burn` (migration `e4b8d1f6a372`). Unit suite 5,600 passed. Integration not run (Docker stopped). Not committed. |
| 2026-11-17 | Phase 2 university plan Step 2.20: feature set 5.0 entity windows (OD-52, migration `c7e4a9d2f851`), daily entity profiles and the `build_profiles` job, tick cadence of the feature generator (`adis.features.windows`, opt-in). Streaming state 65–83 µs per record; live path equals the offline reference. Unit suite 5,511 passed. Integration not run (Docker stopped). Not committed. |
| 2026-11-17 | Phase 2 university plan Steps 2.17–2.19 and part of 2.21 (see the section at the top): governance and deployment documents, campus bundle, retention job (migration `a3f9c2e7b415`), entity scope (migration `b5d2e8f1c637`, OD-50; host-level rules on confirmed-benign CTU-13 vectors 290/291 to 0/291), fusion `weighted-mean-v7` (OD-51). Unit suite 5,458 passed (2 POSIX skips). Integration and end-to-end not run (Docker stopped). Not committed. |
| 2026-11-15 | Phase 2 level-3 evaluation (annex G, see the section at the top): CTU-13 run once (stopped after 7 networks and completed for the other 6 with the frozen code, section 8): 7 of 13 networks evaluable, episode recall 11/36 = 30.6% (Wilson 9.2%–65.7%), insufficient sample, not met; false incidents about 1,664–2,135/day, budget not met. TON_IoT not evaluable: CAL empty under the time-span split (crash before any output). No code changed; reports in `ml/experiments/level3_ctu13*`. Not committed. |
| 2026-11-14 | Phase 2 development Steps 2.13–2.16 (see the section at the top): known-threat layer (migration `d81f3b6a2c45`; the general path failed its pre-registered test), latency (light-load mean 40 ms, capacity about 20/s), Detection lifecycle console page and API, acceptance statistics, design freeze and weights evaluation; final report `PHASE2_DEVELOPMENT_REPORT_AR.md`. Verification (Steps 2.13–2.16 together): unit 5,361 passed (2 POSIX skips) after two test updates (the offline-safety allowlist gained the known-threat trainer; a resilience test injects its crash into the batch receipt the pipeline now commits); integration 468 passed, 3 Supabase-role skips, 10 Storage tests deselected; mypy strict clean (778 files); ruff clean apart from the 2 known Phase 1 errors (an untracked `phase 1 copy/` folder is not code); frontend typecheck, lint, 13 Vitest; Playwright 11 of 11 against the browser stack (one journey timed out once in its last step and passed on the re-run; the engine had completed it). Migrations on the disposable database only. Not committed. |
| 2026-11-14 | Phase 2 development Step 2.12 (see the section at the top): the per-network learning lifecycle (training, calibration, single-look gates, promotion, monitoring) as control-plane jobs; migration `c4a8e2f61d97`; pre-registration annexes A and B frozen (SHA-256 `e68022d4…3b37337d`). Verification: unit 5,285 passed and 1 failed (2 POSIX skips): the offline-safety guard listed the trainers allowed to mark candidates; the two new jobs (novelty baseline, fusion calibration, no DQN) were added and the guard re-run passes (16). Integration 462 passed, 3 Supabase-role skips, 10 Storage tests deselected (disposable PostgreSQL 17, isolated Kafka and Redis); mypy strict clean (753 files); ruff clean apart from the 2 known Phase 1 errors and an untracked `phase 1 copy/` folder that is not part of the code. Not run: end-to-end suites. Migration on the disposable database only. Not committed. |
| 2026-11-13 | Phase 2 development Step 2.11 (see the section at the top): opt-in fusion `weighted-mean-v6` (full and model-free paths, modes, abstention on incomplete vectors, capped surge, severity separate from response eligibility, event version 3), Phase 3 intake of version 3 and the Phase 4 blocker `DETECTION_RESTRICTED`, incidents with activities per behavior class (migration `9e1c5a7b3d20`), joint calibration over a fixed grid; novelty-baseline hash cached (43 ms to 0.59 ms per decision). Verification: unit 5,246 passed (2 skipped); integration 455 passed (3 skipped, 10 deselected); mypy strict clean (733 files); ruff clean apart from the 2 known Phase 1 errors. Migration on the disposable database only. Not committed. |
| 2026-11-13 | Phase 2 development Step 2.10: feature set 4.0 (six one-minute entity counts, formal sliding window), bounded rolling state with explicit overflow, exact ingest counters, `feature_state_gaps` (migration `7b2e9d4f6a31`), backfill script. Verification: unit 5,192 passed; integration 452 passed; mypy strict clean (721 files). Migration on the disposable database only. Not committed. |
| 2026-11-13 | Phase 2 development Step 2.9: detection state keyed by `(network_id, host_id)`, network identity resolved from the bound agent, network-scoped model versions and immutable detector bundles, detection modes and journal (migration `4d7e2a9c1b58`). Verification: unit 5,133 passed; integration 449 passed; mypy strict clean (715 files). Migration on the disposable database only. Not committed. |
| 2026-11-13 | Pre-registration part A frozen after the owner's decisions (budgets, `staged`, gate designs 3/≤8, 5/≤1, 21/0, CTU-13 and TON_IoT); SHA-256 `070b5a63…a17ffeb`; plan timeline updated to ≈ 19 days for medium/high enforcement. Documentation only. |
| 2026-11-13 | Phase 2 development Step 2.8 (see the section at the top): approved plan `docs/PHASE2_DEVELOPMENT_PLAN.md` (version 5) and pre-registration draft `docs/PHASE2_DEV_PREREGISTRATION.md`; G11 test fix in `tests/integration/database/test_anomaly_results.py` (compare with `evidence()`); mypy fix in `tests/unit/detection_evaluation/test_incidents.py`. No runtime change. Verification: unit 5,096 passed (2 skipped); incidents tests 4 passed after the fix; mypy strict clean (702 files); ruff clean apart from the 2 known Phase 1 line-length errors; frontend typecheck, lint, 10 Vitest. Integration and end-to-end not run (Docker Desktop not running), so the G11 fix is unverified on PostgreSQL. Not committed. |
| 2026-10-29 | Workspaces and one-click home network (see the section at the top): migration `e8c41f7a2d63` (workspaces, members, `network_profiles.workspace_id`/`agent_id`, `security_events.network_id` set by trigger `assign_event_network`), `packages/workspaces`, scoped operator API with `X-ADIS-Workspace`, `/workspaces` and `/networks/this-device`, sensor identities per network, `local_network` in the agent's interface report; console workspace selector, first-network onboarding, workspace settings; fixed the console remounting on token refresh. Verification: unit 5,096 passed (2 skipped); integration database + response engine 276 passed (3 skipped) with the single pre-existing fusion failure (`test_anomaly_results`), the updated Phase 7 security tests and new workspace tests passing; frontend typecheck, lint, 10 Vitest; Playwright 10/10; browser check on the disposable database (detected 192.168.8.0/24, one-click connect started the sensor, lab workspace isolated). The Phase 7 Kafka simulations (`TEST_E2E=1`) were not run. Hosted migration not applied. Not committed. |
| 2026-10-29 | Control worker resilience: the demo worker exited after about four hours when one hosted pooler connection timed out while claiming a job. The job loop now logs and retries after the poll interval, and a finished job's outcome is recorded with up to five attempts (`apps/control_worker/worker.py`, `tests/unit/control/test_worker_loop.py`). Verification: control unit 19 passed, control integration 4 passed, ruff and mypy clean. Not committed. |
| 2026-10-29 | Control plane: migration `b3d71c5e9f20` (`control_jobs`, `network_profiles`, `control_workers`, audit types), permission `control:manage`, `apps/operator_api/control.py`, `packages/control`, `apps/control_worker`; console pages Networks (wizard), Training, Operations, model actions; English/Arabic RTL. Migration applied to the hosted project. Verification: unit 5,075 passed; integration 273 passed, 1 pre-existing fusion failure; control tests 57 passed; frontend typecheck, lint, 10 Vitest, build; Playwright 9/9; live network connection on the hosted project. Not committed. |
| 2026-10-29 | Operator console detection views on real pipeline data (see the section at the top). **API (additive):** `/overview` detection aggregates as one SQL statement, `/anomalies` filters `level`/`host`/`degraded`, new `/memory/aggregates`, unlabelled model measurements. **Console:** redesigned overview, new Detections page, Phase 5 memory aggregates, active-model cards, theme-aware charts. **Demo:** `-Database configured`. Verification: operator unit 34 and integration 2 passed on PostgreSQL 17; frontend typecheck, lint, 7 Vitest tests and production build pass; Playwright 8/8 on the disposable stack; browser check on the hosted project at desktop and 375 px. Not committed. |
| 2026-10-21 | Phase 2 aligned with pentra.pdf §3 at the owner's request ([report](PHASE2_SPEC_ALIGNMENT_REPORT.md), OD-40). **Added:** `packages/fusion/levels.py` (`adaptive-quantile-v1`), `packages/fusion/history.py`, `ScoreHistoryRepository`, migration `26057945f6eb` (`anomaly_results.detection_level`), `DetectionLevelSettings` (`DETECTION_LEVEL_*`), `FUSION_ALGORITHM`, `RESPONSE_POLICY_ALGORITHM`, `IMMUNE_THREAT_MIN_LEVEL`, metric `adis_fusion_stage_seconds`, `tests/e2e/test_phase2_latency.py`. **Behavior changes:** fusion default `weighted-mean-v3` (new fusion version; `detector.anomaly_fused` v2 with the level; intake accepts v1 and v2); rule policy default `baseline-rules-v2` (one action per level); threat severity is the level and threats open from `medium`; rule inputs `rule-input-v3`; detectors and score history run concurrently. Verification: unit 4,907 passed (2 POSIX-only skips); integration 424 passed (3 Supabase-role skips, Storage deselected) on PostgreSQL 17, Kafka 3.9.1 and Redis 7.4; end-to-end 25 passed (3 Phase 7r skips by its read ledger, MEDIUM and LARGE deselected), including the new latency test (p95 95–110 ms); strict mypy clean (641 files); ruff clean except two pre-existing Phase 1 agent files; frontend typecheck and lint pass. Not committed. |
| 2026-10-19 | Phase 1 completed per pentra.pdf §2 at the owner's request (OD-39): raw topics renamed `system_logs`, `auth_events`, `network_flows`; muna's collectors (Windows Event Log, PCAP, live capture, NetFlow/IPFIX) merged into the agent on the canonical schema; new syslog receiver, auditd/eBPF call sequences and session vectors; 37 agent settings; `scapy` and `pywin32`; libpcap in the image; real-data lab (`infrastructure/lab`, `scripts/lab_phase1.py`) and [verification](PHASE1_REAL_DATA_VERIFICATION.md) (PASS with listed limits). Fixes found by real data: shared Scapy layer filter, rsyslog leading space, withheld names in all sshd lines, one failure per rejected key, registration re-sent identically after a restart, libpcap on Linux. |
| 2026-10-13 | Phase 7 remediation at the owner's request ([plan](PHASE_7_REMEDIATION_PLAN.md), pre-registered; [report](PHASE_7_REMEDIATION_REPORT.md)). **Added:** feature set 2.0 (`packages/features`: seven context features, `FeatureVectorV2`, both extractors) with version-aware preprocessing, autoencoder width, registry, training, statistical detector and `behavior/v1` fingerprints; `FEATURE_GENERATOR_FEATURE_SET` (default `1.0`); the lab generator's opt-in operations profile and ADIS-LAB-v2; the CSE-CIC-IDS2018 parser; `ml/evaluation/detection/remediation.py`; the simulation set v2 test; Playwright 1.63.0 browser journeys with `tests/browser/stack.py` and a multi-account loopback Auth fixture. **Results:** P7-003 closed (7/7 journeys); P7-002 open (pre-registered simulation and external bars failed; lab bar met). Defaults unchanged (feature set 1.0, weights 0.4/0.4/0.2, DRY_RUN, lab mode off). Verification: unit 4,618 passed (2 skipped); integration 419 passed (3 skipped); end-to-end and browser in the report; ruff, format and strict mypy clean. Not committed. |
| 2026-10-12 | Phase 7 (uncommitted): plan, datasets (`ml/datasets/benchmarks`: ADIS-LAB-v1, NSL-KDD, CICIDS-2017), detection evaluation with freeze manifests and a locked-test ledger (`ml/evaluation/detection`), safe simulation, reliability, security and final-loop tests (`tests/e2e/phase7`, `test_phase7_*.py`), audit scripts, and the reports `docs/PHASE_7_*.md`. Audit: PARTIAL (0 critical, 3 high, 7 medium, 9 low). **Behavior changes (fix stage):** operator calibrations are `cp-fpr-v2`, whose false-positive bound counts host-hours instead of rows (`LabelledScore.unit`, `TierCalibration.benign_units`/`false_positive_units`, `CalibrationRepository.labelled_anomalies` returns host and event time); with four days of five hosts `isolate` is no longer calibrated. Operator search treats `%` and `_` literally. Re-evaluation of the calibration on a new lab holdout (`ml.evaluation.detection.holdout`, read once): v1 flagged 41 % of benign host-hours at `rate_limit`, v2 0.71 %. Verification ([report](PHASE_7_FIX_VERIFICATION.md)): unit 4,564 passed (2 POSIX-only skips); integration 418 passed (3 Supabase-role skips) on PostgreSQL 17, Kafka 3.9.1 and Redis 7.4; end-to-end 24 passed (MEDIUM and LARGE load profiles deselected) after a first run in which the 7.3 simulation timed out (ADIS-P7-020); ruff, format and strict mypy (0 errors) clean; frontend typecheck, lint and tests pass. Not committed. Docs: PHASE_7_*, EXECUTION_ELIGIBILITY, DEVELOPMENT and this file. |
| 2026-10-03 | Phase 4 + 5 full system validation ([report](PHASE_4_5_FULL_SYSTEM_VALIDATION.md)), which is also the Phase 5 audit and fix verification. Stage A (commit `984bef2`, no production change) audited `e32d29c`: PARTIAL, 0 critical, 1 high, 4 medium, 5 low. Stage B (commit `d73b661`, then tests and documentation only) fixed all ten, each with a regression test: racing first creations converge (`ON CONFLICT DO NOTHING` without a target, five repositories); the learner pages candidates round robin; a threat's own encounter is excluded from recognition; the memory cache is bypassed after a Redis failure (`IMMUNE_MEMORY_CACHE_RETRY_SECONDS`); the retention order keeps learned incidents (OD-38); `memory rebuild` repairs invalid rows; import safety covers Phase 5; `memory rebuild --apply` is attributed (`memory:correct`); migration `a69395803a7c` guards response transitions in the database; the `integrity_failure` outcome is documented. New tests: memory never bypasses a Phase 4 gate; PostgreSQL stopped while learning; a crash between commit and cache refresh; `tests/e2e/test_full_system.py`, the whole system in one run from HTTP through the real detectors, lab responses and learning to recognition. The Redis-outage end-to-end test now waits out the retry interval (assertions unchanged). Verification: unit 4,425 passed (2 Windows-only skips); integration 411 passed (3 Supabase-role skips) on PostgreSQL 17, Kafka 3.9.1 and Redis 7.4; end-to-end 19 passed; database, response engine and immune memory suites on the Supabase image 336 passed in each pooler mode; Storage 10 passed; lint, format, strict mypy, pip check and compose config clean. Not verified: the application image build (`download.pytorch.org` is blocked in this environment) and the hosted Supabase project. |
| 2026-10-02 | Phase 5 implementation, steps 5.0 to 5.5 (commits `dd7da20`, `abb9141`, `eeb3302`, `9b9140a`, `6cfab78` and the 5.5 commit): `packages/immune_memory` (fingerprints `behavior/v1`, memory aggregates and `best-action-v1`, learning eligibility and `action-outcome-v1`, `recognition-v1`, the Redis cache document), migrations `c4a8e2f61b07`, `d5b9f3a27c18`, `e6c1a4b8d392` (fingerprints, memory, encounters, learning bookkeeping, audit resource type `immune_memory`), `ImmuneMemoryRepository`, versioned Redis writes, the immune engine's memory store, learner, lookup and `memory` commands, `ImmuneMemorySettings` (`IMMUNE_MEMORY_*`). **Behavior changes:** rule decisions are `rule-input-v2` (memory signal and context); `known_threat` is the analyst's mark or memory recognition, which escalates through the existing known-threat rules and adds `IMMUNE_MEMORY_RECOGNIZED` or `IMMUNE_MEMORY_FALSE_POSITIVE_HISTORY`; the shadow DQN's `known_threat` component receives the same value. Phase 4 is unchanged. Plan renumbered (API and dashboard are Phase 6). Docs: IMMUNE_MEMORY.md; RESPONSE_POLICY, IMMUNE_ENGINE, THREATS, DQN, ARCHITECTURE, DATA_MODEL, DEVELOPMENT, README and this file. |
| 2026-10-02 | Phase 4 audit and fixes. The [audit](PHASE_4_AUDIT.md) (kept as pre-fix evidence) found PARTIAL: 0 critical, 2 high, 6 medium, 6 low, each confirmed by a probe. Fixes ([report](PHASE_4_FIX_VERIFICATION.md)), each with a regression test that fails on the old code: worker crash at INFO (reserved log key); the configured approval mode now governs admitted responses (kill switch, `approval_required`); execution claims serialized per target and action; rollback verified by the response's own control; permanent per-response errors fail that response; settings refuse human-required safe actions and an execution timeout under 4 × the adapter timeout; operator commands use the database clock and print only their result; stuck responses no longer flood logs with lab mode off; the status gauge resets emptied statuses; the Supabase fidelity test covers every table and CI runs the Phase 4 suite on the Supabase image; compose service, Prometheus job and Grafana row. New tests: `tests/e2e/test_phase4_pipeline.py` (full lab path with duplicate delivery, PostgreSQL stopped after a lab mutation, worker killed mid-execution, Kafka stopped), a response run in `test_full_chain.py`, `tests/integration/response_engine/test_cli.py`. Docs: RESPONSE_ENGINE (§9, §10), ARCHITECTURE (OD-6 and OD-33 resolved; OD-35 to OD-37), DATA_MODEL (Phase 4 tables, retention order), DEVELOPMENT, README, this file. Verification: at `daa0521`, unit 4,221 passed (2 Windows-only skips); integration 333 passed (3 Supabase-role skips on plain PostgreSQL) on PostgreSQL 17, Kafka 3.9.1 and Redis 7.4 with `ADIS_REQUIRE_SERVICES=1`; 15 end-to-end passed; database and response engine suites on the Supabase image 263 passed in each pooler mode; lint, format, strict mypy and pip check clean. |
| 2026-10-02 | Phase 4 implementation (commit `1830bec`): `apps/response_engine` (worker, effects, simulated lab, notifications, operator CLI), `packages/execution` (contracts, state machine, plans, central safety gate, identities, operations), `packages/security` (authorization, audit contract), migration `b8e1f4c2d7a9` (responses, approvals, safe-effect records, append-only audit log), `ResponseEngineSettings` (`RESPONSE_*`), RESPONSE_ENGINE.md. |
| 2026-10-01 | Execution eligibility interlock before Phase 4: `packages/response/eligibility.py` (`eligibility-v1`), ground-truth labels and detection calibration (`packages/calibration`, `ml/datasets`, `ml/evaluation/calibration`), migration `a7d3c9e1f2b4`, the immune engine records a verdict per decision; `IMMUNE_CALIBRATION_ENVIRONMENT`, `IMMUNE_ACTION_TRUSTED_CLIENTS`; EXECUTION_ELIGIBILITY.md. |
| 2026-09-30 | Audit follow-up ([report](AUDIT_FOLLOW_UP_REPORT.md)) after a cross-layer review of Phases 1-3. **CI:** the service jobs had never run a test (mask command written into `$GITHUB_ENV`); fixed, plus a missing `TEST_REDIS_URL` in the end-to-end step. **Host binding (OD-34):** `API_INGEST_CLIENT_HOSTS` restricts a client to its hosts (`422 host_mismatch`); start-up fails on unknown clients and, in staging and production, on an unlisted `agent-<uuid>` client. **Tests:** `tests/e2e/test_full_chain.py` runs API, normalizer, feature generator, fusion and immune engine together from HTTP; 34 unit tests for host binding. **Measured on the hosted Supabase project:** migrated to head; about 0.16 events per second from the development machine; data growth and the only working retention order documented (OD-15). **Documentation:** dated status updates on the three audit documents (findings and verdicts unchanged), API, agent, architecture, data model and development guides. Unit tests 3,764; 223 integration passed (3 skipped: Supabase roles) and 10 end-to-end passed on PostgreSQL 17, Kafka 3.9.1 and Redis 7.4 with `ADIS_REQUIRE_SERVICES=1`; lint, format and strict mypy clean. |
| 2026-09-27 | Phase 3 audit and remediation. The [audit](PHASE_3_AUDIT.md) (kept as pre-fix evidence) found FAIL: 1 critical, 4 high, 5 medium, 4 low. Fixes ([report](PHASE_3_REMEDIATION_REPORT.md)): immune engine worker `python -m apps.immune_engine run` (strict `detector.anomaly_fused` v1 intake, verification against `anomaly_results`, per-host join-or-open threats with `threat_anomalies` lineage, authoritative rule and shadow DQN decisions in append-only `policy_decisions` with input sources and gate violations, at-least-once offsets, bounded retries, quarantine, health/metrics on 9108, compose, Prometheus, Grafana); migration `9c4e2b7a1d35` (also `cluster_noise`); `ImmuneSettings` (`IMMUNE_*`); `packages/immune`; `packages/response/gates.py`; `packages/dqn/observation.py` and the encoding in DQN artifacts. **Behavior changes:** RL episode ends are truncations (`terminated` always false, reason in `info["truncation"]`); the simulator draws false immune-memory matches on benign bursts and takes its signals and severity weights from `SimulationConfig`. New toy DQN learning test. Reference DQN and evaluation regenerated (still rejected by the default gates). Docs: IMMUNE_ENGINE.md; THREATS, CLUSTERING, REINFORCEMENT_LEARNING, DQN, POLICY_EVALUATION, ARCHITECTURE (OD-32 updated, OD-33), DATA_MODEL, DEVELOPMENT and this file restructured by the Phase 3 scope. Verification: 3,730 unit, 223 PostgreSQL 17, 226 Supabase image, 10 Storage and 7 E2E tests pass (5 environment skips); 18/18 remediation mutations caught. |
| 2026-09-27 | Phase 4 (owner's request): rule-versus-DQN policy evaluation `ml/evaluation/policies`. Both policies play identical scenarios; the six requested measures plus unsafe actions and missed attack steps; a paired bootstrap bound on reward. Configurable, fingerprinted acceptance gates with strict defaults. JSON and Markdown reports (create-only). `gate_version` and the CLI `python -m ml.evaluation.policies`. **Behavior change:** DQN `train_registered` now stops at a sealed artifact in `training`; only passing the gates makes a candidate, and failing marks the version failed. Nothing activates a model. 103 unit, 7 gating and 2 Storage/CLI tests; 18 mutations caught; earlier DQN tests updated for the new lifecycle. Docs: POLICY_EVALUATION.md. |
| 2026-09-27 | Phase 4 (owner's request): recommendation-only DQN. `packages/dqn` adds the contract, a seeded Q network, a checksummed deterministic artifact, and `DQNPolicy`/`DQNRecommendation`. `ml/training/dqn` adds a replay buffer, epsilon-greedy exploration, a target network, Double-DQN Huber/Adam updates, best-validation selection, a held-out comparison, seed streams, exact resumable checkpoints and the requested per-episode metrics. A `dqn` registry validator was added; `train_registered` and the CLI publish inactive candidates only. 152 unit, 8 registry and 1 Storage tests; 20 mutations caught. Docs: DQN.md, OD-32. Nothing executes or serves DQN recommendations. |
| 2026-09-27 | Phase 4 (owner's request): offline RL environment `ml/rl`. It has a Gym-like `ResponseEnvironment` with its own `Discrete`/`Box` spaces and a 16-float state. The `RewardConfig` is configurable and fingerprinted, with a per-component breakdown and validated anti-farming and high-impact guarantees. Episodes come from a seeded reactive simulator or non-reactive labelled JSONL replay with counterfactual mitigation, and only those two source kinds are accepted. Random, fixed and baseline-policy agents come with seeded evaluation. 307 unit tests, including an import allowlist and a check that no service imports `ml`; 15 mutations all caught. Docs: REINFORCEMENT_LEARNING.md, OD-31. No DQN and no production connection. |
| 2026-09-27 | Phase 3: DBSCAN threat clustering. `packages/clustering` (`cluster-features-v1`, deterministic runs, content-addressed run and cluster ids, explanations, silhouette/Davies-Bouldin/Calinski-Harabasz, bootstrap stability), `ClusteringSettings` (`CLUSTER_*`), migration `1f2c3adc231c` (immutable `cluster_runs`, `clusters`, `cluster_members`; `threats.cluster_id` foreign key, OD-30 resolved), `ClusterRepository`, `ClusterService` and `python -m apps.immune_engine cluster`; unit, integration, CLI and mutation checks; docs/CLUSTERING.md. |
| 2026-09-27 | Phase 3 started: threat abstraction. Migration `f6f3db091eeb` (`threats`, `threat_events`, constraints, guard trigger, RLS), `ThreatRecord`/`ThreatEventRecord`, `ThreatRepository` (derived host/times/count, locked all-or-nothing linking, keyset pages, updates), `packages/threats` contracts and API schemas, unit and integration tests; docs/THREATS.md, OD-29 and OD-30. |
| 2026-09-27 | Early Phase 4 at the owner's request: deterministic baseline response policy (`packages/response`) returning explainable recommendations only; `ResponsePolicySettings` with configurable, validated thresholds; boundary, invariant, property and safety tests; docs/RESPONSE_POLICY.md. No service, executor or DQN; Phase 3 not started. |
| 2026-09-27 | Pre-Phase-3 completion ([report](PRE_PHASE3_COMPLETION_REPORT.md)) after the [Phase 2 audit](PHASE_2_AUDIT.md). Fusion `weighted-mean-v2`: statistical warm-up is an expected abstention in strict mode (`STATISTICAL_WARMUP`); history outages are transient, retried with a bounded budget before saving; never-committed and integrity-failing inputs quarantined in fusion and standalone workers (`FUSION_MAX_TRANSIENT_ATTEMPTS`, `FUSION_SOURCE_COMMIT_TIMEOUT_SECONDS`, `DETECTOR_SOURCE_COMMIT_TIMEOUT_SECONDS`). Feature generator releases quiet partitions only when caught up with Kafka (`KafkaBatchConsumer.is_caught_up`). Component events moved to `adis.detector.scores`; `adis.anomalies` is final-only. Statistical results carry their policy values. Training requires calendar coverage by default; AE calibration uses a later subset of normal validation; optional session purging in splits. Registry compares recorded contracts semantically. Compose `fusion` service, Prometheus target, Grafana rows. New unit, integration and e2e tests; Step 2.7 report given an erratum. Phase 3 not started. |
| 2026-09-27 | Phase 2 Step 2.7: configurable, versioned IF/AE/statistical fusion; explicit strict/degraded policies, bounded reasons, exact component evidence, private `anomaly_results` migration and transactional outbox recovery. Complete Phase 2 integration and prior regressions verified; Phase 3 not started. See [verification](PHASE2_7_VERIFICATION_REPORT.md). |
| 2026-09-26 | Phase 2 Step 2.3: Isolation Forest training from persisted canonical features, chronological purged splits, shared preprocessing and bounded score normalization, evaluation, immutable skops artifacts behind `ArtifactStore`, exact-version cached detector worker, per-model `adis.anomalies` output, metrics/logs/health, strict feature-envelope validation and tests. No migrations or Step 2.4. See [verification](PHASE2_3_VERIFICATION_REPORT.md). |
| 2026-09-27 | Phase 2 Step 2.4: one authoritative model registry, private Supabase artifacts, whole-bundle checksums, immutable versions and lifecycle journal, transactional activation/retirement/rollback, default registry training and runtime loading, explicit offline compatibility and real service tests. Step 2.5 not started. See [verification](PHASE2_4_VERIFICATION_REPORT.md). |
| 2026-09-27 | Phase 2 Step 2.5: explainable statistical detector over canonical features and causal host-specific PostgreSQL baselines; bounded finite scores, safe warm-up, independent Kafka worker/results, history outage retries and observability. Existing IF/registry preserved. Step 2.6 and fusion not started. See [verification](PHASE2_5_VERIFICATION_REPORT.md). |
| 2026-09-27 | Phase 2 Step 2.6: PyTorch Autoencoder over canonical features; explicit normal cohorts, training-only persisted scaler, best-checkpoint optimization, validation-quantile calibration, shared private registry lifecycle and independent cached Kafka inference. No new migrations; Step 2.7/Fusion not started. See [verification](PHASE2_6_VERIFICATION_REPORT.md). |
| 2026-09-25 | Phase 0: monorepo structure, pyproject workspace, tooling, compose infrastructure, docs. |
| 2026-09-25 | Phase 1: centralized configuration package (`packages/config`) with tests and docs. |
| 2026-09-25 | Phase 1: database infrastructure (`packages/database`), Alembic migrations, database settings, integration tests, Supabase environment docs. |
| 2026-09-25 | Phase 1: event envelope (`packages/events`) and Kafka transport (`packages/kafka`): topics, producer, consumer, retries, dead-letter handling, topic provisioning, docs. |
| 2026-09-25 | Phase 1: structured observability (`packages/observability`): JSON logging schema, correlation context, secret redaction, FastAPI request-id/trace middleware, trace propagation through event envelopes and Kafka, logging conventions. |
| 2026-09-25 | Phase 1: canonical security event schema v1.0 (`packages/events/canonical`), JSON Schema contract, telemetry topic routing, docs/EVENT_SCHEMA.md. |
| 2026-09-25 | Phase 1: first ADIS schema (`agents`, `security_events`), migration `23e849fe26bd`, models, repositories, docs/DATA_MODEL.md. |
| 2026-09-25 | Phase 2: ingestion API (`apps/api`): canonical validation, Kafka enqueue, auth tokens, rate limiting, limits, error envelope, OpenAPI, docs/API.md. |
| 2026-09-25 | Phase 2: endpoint agent (`apps/agent`): stable identity, registration, log file collector, auth/flow simulators, durable spool with backpressure and quarantine, batcher with retry, CLI, `AgentSettings`, docs/AGENT.md. |
| 2026-09-25 | Phase 2: normalization pipeline (`apps/normalizer`): normalization rules, per-batch transactional store-and-publish with `event_id` deduplication, dead-lettering, outage retries, `KafkaBatchConsumer`, `NormalizerSettings`, `security` category rerouted to `adis.system.events`, docs/NORMALIZER.md. |
| 2026-09-25 | Phase 1 verification: end-to-end harness (`tests/e2e/phase1`), docs/VERIFICATION.md and docs/PHASE1_VERIFICATION_REPORT.md (PASS). First real integration run (37 passed). Fixes: reserved log field in topic provisioning, readiness now pings a broker (`KafkaProducer.ping`), migration guard for an `adis` default schema, numeric-string timestamps refused (OD-21). `postgres-test` compose profile. Phase plan renumbered: former Phases 1–2 are Phase 1, and detection is Phase 2. |
| 2026-09-26 | Phase 0–1 audit remediation ([report](PHASE_0_1_REMEDIATION.md)). Code: `packages/redis` and the shared Redis rate limiter (process fallback, 5 s retry interval); Prometheus metrics for the API and normalizer; the normalizer's `/health`, `/ready` and `/metrics` listener; the agent registry in the normalizer; conflicting-duplicate dead-lettering; agent-bound ingest tokens; future-timestamp flagging; per-event lifecycle logs; start-up retries (API, normalizer, consumers); batched offset commits and outage-aware retries in the shared Kafka consumer; spool corruption recovery; a Windows ACL for the agent data directory; Kafka SASL and production TLS for Kafka and the database; keyset pagination (`EventCursor`); `API_MAX_CONCURRENT_REQUESTS`. Infrastructure: per-service secret checks in compose; the Redis password in a private config file, with Redis running as `redis`; Kafka advertising 127.0.0.1; `supabase-db-test` and `app` profiles (non-root Dockerfile, `restart: unless-stopped`); Prometheus targets; git, `.gitattributes` and a CI workflow. Tests: `ADIS_REQUIRE_SERVICES`; Kafka test isolation from the current end offsets; Redis, agent-registry, pagination, Supabase-role, conflict and health integration tests; a real agent in the end-to-end verification. Also removed `CLAUDE.txt` and marked the placeholder packages. |
| 2026-09-26 | Remediation, second part. Verified on the owner's hosted Supabase project: migrations, database suite in both pooler modes, normalizer suite. Migration `5b8e2c4f1a93` enables RLS on `adis.alembic_version`. Agent spool encrypted with AES-256-GCM (key wrapped by DPAPI on Windows; `AGENT_SPOOL_ENCRYPTION`, `AGENT_SPOOL_KEY`). Health listener answers 503 when a check outlasts its timeout. DB URLs with an unencoded `@` are refused with a hint. Prometheus scraping and the provisioned Grafana dashboard verified at runtime. Arabic Phase 0–1 guide published as an Artifact. |
| 2026-09-26 | Phase 2 started: feature extraction architecture (`packages/features`). `FeatureSpec`, feature set 1.0 (14 features), `FeatureVector`, one pure function per feature, `ObservationPoint` with leakage rules (event time clamped to receipt, `known_at` cutoff, exclusive window start, deduplication, no wall clock), `extract_feature_vector`. 237 unit tests, including leakage and online/offline parity properties. docs/FEATURES.md; ARCHITECTURE OD-24 to OD-27. No machine learning yet. |
| 2026-09-26 | Phase 2: streaming feature generation (`apps/feature_generator`): rolling per-host state (`HostFeatureState`, incremental and identical to the reference), watermark with allowed lateness and offset commits up to the first unscored event, warm-up and backfill from `security_events`, deterministic vector ids and idempotent storage with conflict detection, `EventFeatureVector` contract, `adis.features` topic, migration `8d71974ea3aa` (`feature_vectors`), `FeatureGeneratorSettings`, `KafkaBatchConsumer` commit positions and idle calls. Unit, integration (PostgreSQL 17 and Supabase Postgres) and mutation checks. docs/FEATURE_GENERATOR.md; OD-24 and OD-28 resolved. |
