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
  // detection lifecycle: modes, gate verdicts, behavior classes, families, labels, journal actions, weekdays
  "learning", "shadow", "enforcing", "scan_sweep", "credential", "exfil_volume", "flood_burst", "known_threat", "anomaly_other", "beaconing", "slow_burn", "isolation_forest", "autoencoder", "novelty_baseline", "fusion_calibration", "malicious", "benign", "mode_changed", "bundle_activated", "test_started", "gates_evaluated", "test_failed", "critical_gate_passed", "recalibration_recommended", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun", "pending", "failed",
  // journey stations and readiness rows (screen-reader states)
  "done", "current", "upcoming", "ready", "required", "attention",
  // setup steps, glossary and next-step reasons (tables the extractor does not read)
  "Check this computer", "Company & permission", "How we read the network", "Check the data arrives",
  "Detector set", "Calibration", "Acceptance checks", "Network address range",
  "ADIS only collects data; nothing is scored or alerted.", "The trained models that score this network's activity together.",
  "The detectors score everything, but alert levels do not use them yet.", "Tuning how the detectors' scores combine, on what they saw in silent monitoring.",
  "Limits on how many incidents each level may raise during the test period.", "Detections raise alerts and responses. Responses stay simulated while DRY_RUN is on.",
  "The addresses of a network, written like 192.168.1.0/24.",
  "Activate the newly trained detectors of {network}", "Train the detectors of {network} on its collected normal activity",
  "Start silent monitoring of {network} with its trained detectors", "Activate the calibrated detectors of {network}",
  "Calibrate the detectors of {network} on its silent-monitoring results", "Start the acceptance test of {network}",
  "Start a new acceptance test of {network} after a failed check", "Evaluate the acceptance checks of {network} at the end of its test period",
  "Turn on active protection for {network}: its acceptance checks passed",
];
