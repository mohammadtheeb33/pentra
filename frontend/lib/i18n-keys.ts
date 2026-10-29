/**
 * Values the interface translates dynamically (``t(value)``), so the completeness test can
 * check them too: statuses, severities, levels and the labels of lookup tables.
 */
export const DYNAMIC_KEYS: readonly string[] = [
  // severities, detection levels
  "critical", "high", "medium", "low", "info", "none", "unknown", "unleveled",
  // threat, response and job statuses
  "open", "investigating", "contained", "resolved", "false_positive",
  "recommended", "pending_approval", "approved", "executing", "successful", "failed", "rollback_pending", "rolling_back", "rolled_back", "rollback_failed", "cancelled", "rejected", "expired", "simulated",
  "queued", "running", "succeeded",
  // operator and workspace roles
  "viewer", "analyst", "admin",
  // model statuses, network statuses, agent statuses
  "training", "candidate", "active", "retired", "archived", "pending", "inactive", "decommissioned",
  // health and container states
  "healthy", "unhealthy", "degraded", "unavailable", "starting", "exited", "absent", "created", "restarting", "paused", "dead", "removing",
  // system health components
  "api", "database", "kafka", "redis", "detector", "response engine",
  // graph node types
  "threat", "host", "event", "anomaly", "response", "cluster",
  // split names
  "train", "validation", "test",
  // response actions
  "monitor", "alert", "rate_limit", "deploy_honeypot", "block", "isolate",
  // event filter severities
  "Unknown",
];
