/** Projections follow apps/operator_api/readers.py. Timestamps are UTC ISO strings. */
export type Severity = "info" | "low" | "medium" | "high" | "critical";
export type Role = "viewer" | "analyst" | "admin";
/** Final anomaly level under dynamic detection thresholds (pentra.pdf §3 step 4). */
export type DetectionLevel = "none" | "low" | "medium" | "high" | "critical";

export interface Page<T> {
  items: T[];
  page: number;
  size: number;
  has_more: boolean;
}

export interface Operator {
  id: string;
  role: Role;
  permissions: string[];
}

export interface SecurityEvent {
  id: string;
  timestamp: string;
  event_type: string;
  source_type: string;
  source_name: string;
  host_id: string | null;
  agent_id: string | null;
  severity: Severity | null;
  src_ip: string | null;
  dst_ip: string | null;
  protocol: string | null;
}

export interface AnomalyResult {
  id: string;
  event_id: string;
  feature_vector_id: string;
  host_id: string;
  if_score: number | null;
  ae_score: number | null;
  stat_score: number | null;
  final_score: number;
  /** Level under dynamic thresholds (fusion weighted-mean-v3); null for earlier results. */
  detection_level: DetectionLevel | null;
  fusion_version: string;
  feature_schema_version: string;
  model_versions: Record<string, unknown>;
  degraded: boolean;
  missing_detectors: string[];
  reason_codes: string[];
  created_at: string;
}

export interface PolicyDecision {
  id: string;
  anomaly_result_id: string;
  policy_type: "rule" | "dqn";
  role: "authoritative" | "shadow";
  policy_version: string;
  model_version_id: string | null;
  decision: string;
  execution: "recommendation_only";
  reason_codes: string[];
  constraint_violations: string[];
  created_at: string;
}

export interface Threat {
  id: string;
  first_event_id: string;
  host_id: string;
  threat_type: string;
  status: string;
  severity: Severity;
  anomaly_score: number;
  confidence: number;
  first_seen: string;
  last_seen: string;
  event_count: number;
  cluster_id: string | null;
  known_threat: boolean;
}

export interface ResponseAction {
  id: string;
  threat_id: string | null;
  decision_id: string;
  action_type: string;
  impact: "safe" | "high";
  target_type: string;
  target_id: string;
  status: string;
  status_reason: string | null;
  approval_mode: string;
  dry_run: boolean;
  lab_mode: boolean;
  requested_by: string;
  approved_by: string | null;
  approved_at: string | null;
  expires_at: string | null;
  rollback_requested_by: string | null;
  rollback_requested_at: string | null;
  started_at: string | null;
  completed_at: string | null;
  created_at: string;
  verification_result: Record<string, unknown> | null;
  rollback_result: Record<string, unknown> | null;
}

export interface ThreatDetail extends Threat {
  events: SecurityEvent[];
  anomalies: AnomalyResult[];
  decisions: PolicyDecision[];
  responses: ResponseAction[];
  lineage_limit: number;
  lineage_truncated: boolean;
  memory: null;
}

export interface GraphData {
  nodes: { id: string; type: string; label: string; severity?: Severity; at?: string }[];
  edges: { source: string; target: string; type: string }[];
  truncated: boolean;
}

export interface Overview {
  range_hours: number;
  events: number;
  open_threats: number;
  mean_final_anomaly_score: number | null;
  severity: Record<string, number>;
  response_outcomes: Record<string, number>;
  event_trend: { at: string; count: number }[];
  unavailable_metrics: string[];
  /** Stored fusion results in the window, including those below any alert level. */
  anomalies: number;
  degraded_anomalies: number;
  /** Count per detection level; "unleveled" marks results stored before dynamic levels. */
  detection_levels: Partial<Record<DetectionLevel | "unleveled", number>>;
  detector_means: Record<"isolation_forest" | "autoencoder" | "statistical" | "final", number | null>;
  anomaly_trend: { at: string; count: number; mean_score: number; max_score: number }[];
  top_hosts: { host_id: string; anomalies: number; max_score: number; last_at: string }[];
  /** Newest stored event and fusion result of all time, to explain an empty window. */
  latest_event_at: string | null;
  latest_anomaly_at: string | null;
}

export interface SystemStatus {
  api: string;
  database: string;
  kafka: string;
  redis: string;
  detector: string;
  response_engine: string;
}

export type ContainmentAction = "rate_limit" | "deploy_honeypot" | "block" | "isolate";

/** Phase 5 memory for one behavior fingerprint (apps/operator_api/readers.memory_aggregate). */
export interface MemoryAggregate {
  id: string;
  fingerprint_type: string;
  fingerprint_version: number;
  fingerprint: string;
  first_seen: string;
  last_seen: string;
  encounter_count: number;
  verified_threat_count: number;
  false_positive_count: number;
  response_sample_count: number;
  actions: Record<ContainmentAction, { samples: number; successes: number }>;
  best_action: ContainmentAction | null;
  best_action_rule: string;
  revision: number;
  updated_at: string;
}

export interface ModelVersion {
  id: string;
  model_type: string;
  model_name: string;
  version: string;
  status: string;
  is_active: boolean;
  feature_schema_version: string;
  metrics: Record<string, number>;
  validated_at: string | null;
  created_at: string;
}

export interface Agent {
  id: string;
  name: string;
  hostname: string;
  os_type: string;
  version: string;
  status: string;
  first_seen: string | null;
  last_seen: string | null;
}

export interface AuditEvent {
  id: string;
  timestamp: string;
  actor: string;
  action: string;
  resource_type: string;
  resource_id: string;
  threat_id: string | null;
  response_id: string | null;
  trace_id: string | null;
}

/* ---- Control plane (apps/operator_api/control.py) ---- */

export type JobKind =
  | "train_isolation_forest" | "train_autoencoder" | "learn_novelty_baseline" | "check_novelty_drift"
  | "activate_model" | "retire_model" | "service_action" | "start_sensor" | "stop_sensor"
  | "train_network_detectors" | "calibrate_network_fusion" | "activate_detector_bundle" | "start_detection_test"
  | "evaluate_detection_gates" | "set_detection_mode" | "monitor_detection" | "train_known_threat"
  | "retention_run" | "build_profiles" | "manage_context_entry" | "set_range_roles";
export type JobStatus = "queued" | "running" | "succeeded" | "failed" | "cancelled";
export type SourceKind = "live_capture" | "netflow" | "syslog" | "pcap" | "windows_logs" | "log_files";
export type PipelineService = "api" | "normalizer" | "feature-generator" | "fusion" | "immune-engine" | "response-engine";

export interface ControlJob {
  id: string;
  kind: JobKind;
  params: Record<string, unknown>;
  status: JobStatus;
  requested_by: string;
  reason: string;
  worker_id: string | null;
  result: Record<string, unknown> | null;
  error: string | null;
  cancel_requested_at: string | null;
  created_at: string;
  started_at: string | null;
  finished_at: string | null;
  /** Only on the detail endpoint: the newest 64 KiB of process output. */
  log?: string;
}

export interface HostInterface { name: string; description: string; addresses: string[] }
export interface ServiceState { service: string; controllable: boolean; state: string; health: string | null; status: string }
export interface SensorState {
  network_id: string;
  name: string;
  source_kind: SourceKind;
  pid: number;
  running: boolean;
  exit_code: number | null;
  /** Stopped on an operator's request, not crashed. */
  stopped?: boolean;
  started_at: string;
  log_tail: string;
}

export interface WorkerReport {
  interfaces?: { available: boolean; capture_available?: boolean; local_network?: LocalNetwork | null; error?: string; interfaces: HostInterface[] };
  services?: { available: boolean; items: ServiceState[] };
  sensors?: SensorState[];
  configuration?: Record<string, string | null>;
  runtime?: { python: string; platform: string };
  current_job?: string | null;
  sensor_token_configured?: boolean;
  sensor_server_url?: string;
}

export interface ControlWorker {
  worker_id: string;
  hostname: string;
  started_at: string;
  heartbeat_at: string;
  online: boolean;
  report: WorkerReport;
}

export interface ControlOverview { now: string; workers: ControlWorker[]; jobs: Partial<Record<JobStatus, number>>; platform_admin?: boolean }

/** The private network this computer reaches the internet through (default route). */
export interface LocalNetwork { interface: string; description: string; address: string; gateway: string; cidr: string }

export interface NetworkProfile {
  id: string;
  workspace_id: string;
  agent_id: string | null;
  name: string;
  description: string;
  source_kind: SourceKind;
  cidrs: string[];
  settings: Record<string, unknown>;
  deployment: "this_host" | "remote_host";
  /** What detection is keyed by: each internal address ("entity") or the reporting host. */
  scope_mode: "host" | "entity";
  status: "active" | "archived";
  authorized_by: string;
  authorization_note: string;
  created_at: string;
  updated_at: string;
}

export interface NetworkDetail extends NetworkProfile {
  agent: Agent | null;
  events: { last_hour?: number; last_day?: number };
  latest_event_at?: string | null;
}

export type WorkspaceKind = "personal" | "shared" | "lab";

/** A workspace the operator belongs to: whose networks and telemetry they see. */
export interface Workspace { id: string; name: string; kind: WorkspaceKind; role: Role; networks: number }
export interface WorkspaceList { platform_admin: boolean; items: Workspace[] }
export interface WorkspaceMember { user_id: string; role: Role; added_by: string; created_at: string; you: boolean }
export interface ThisDeviceResult { network: NetworkProfile; job: ControlJob }

export interface DataRange {
  vectors: number;
  first_window_end: string | null;
  last_window_end: string | null;
  first_received_at: string | null;
  last_received_at: string | null;
  hosts: number;
  feature_schemas: Record<string, number>;
}

export interface TrainingReadiness {
  partitions: Record<"train" | "validation" | "test", { rows: number; known_too_late: number }>;
  bounds: Record<"train" | "validation" | "test", [string, string]>;
  calendar: { weekdays: number; hours: number; complete: boolean };
  hosts: number;
  ready: boolean;
  problems: string[];
  warnings: string[];
}

export interface BaselineReadiness {
  vectors: number;
  hosts: number;
  feature_schemas: Record<string, number>;
  ready: boolean;
  problems: string[];
  warnings: string[];
}

export interface ModelEvent {
  id: string;
  action: string;
  from_status: string | null;
  to_status: string;
  actor: string;
  reason: string;
  created_at: string;
}

// --- detection lifecycle (Step 2.15) -------------------------------------------------

export type DetectionMode = "learning" | "shadow" | "enforcing";
export type GateVerdict = "pending" | "passed" | "failed";
export type LifecycleStepKey =
  | "data_collected" | "week_covered" | "bundle_active" | "shadow" | "calibrated"
  | "test_started" | "gates_passed" | "enforcing" | "critical_verified";

export interface LifecycleStep { key: LifecycleStepKey; met: boolean; detail: Record<string, unknown> }
export interface BundleMember { family: string; model_name: string; version: string; status: string; feature_set: string; known_eligible?: boolean | null }
export interface DetectionBundle { id: string; activated_at: string | null; critical_verified: boolean; calibrated: boolean; members: BundleMember[] }
export interface GateDesign { level: string; days: number; max_incidents: number }
export interface DetectionTest {
  attempt: number;
  start: string;
  plan: Record<"medium" | "high" | "critical", GateDesign>;
  evaluated_at: string | null;
  verdicts: Record<"medium" | "high" | "critical", GateVerdict> | null;
  gates: Record<string, { incidents: { observed: number; elapsed_days: number; design: GateDesign; reason: string }; verdict: GateVerdict }> | null;
}
export interface DetectionJournalEntry { action: string; from_mode: string | null; to_mode: string; bundle_id: string | null; actor: string; reason: string; details: Record<string, unknown>; at: string | null }
export interface DetectionState {
  network_id: string;
  network: string;
  mode: DetectionMode;
  bundle: DetectionBundle | null;
  test: DetectionTest | null;
  data: { complete: number; incomplete: number; first: string | null; last: string | null; days: number; coverage: number[][]; covered_slots: number };
  journal: DetectionJournalEntry[];
  steps: LifecycleStep[];
}
export interface IncidentActivity { id: string; behavior_class: string; status: string; first_seen: string | null; last_seen: string | null; max_level: string }
export interface DetectionIncident {
  id: string;
  network_id: string | null;
  entity: string;
  status: "open" | "closed";
  first_seen: string | null;
  last_seen: string | null;
  max_level: string;
  closed_reason: string | null;
  previous_id: string | null;
  activities: IncidentActivity[];
}
export interface IncidentResult { anomaly_result_id: string; event_id: string; host_id: string; final_score: number; detection_level: string | null; reason_codes: string[]; observed_at: string | null; source_ip: string | null; behavior_class: string; label: string | null }
export interface IncidentDetail extends DetectionIncident { results: IncidentResult[]; results_truncated: boolean }
export interface VerdictOutcome { incident_id: string; verdict: "malicious" | "benign"; labelled: number; already_labelled: number; events: number }
