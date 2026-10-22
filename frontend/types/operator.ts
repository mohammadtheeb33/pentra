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
}

export interface SystemStatus {
  api: string;
  database: string;
  kafka: string;
  redis: string;
  detector: string;
  response_engine: string;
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
