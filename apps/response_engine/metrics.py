"""Prometheus metrics of the response engine (own registry, low-cardinality labels only).

Labels are bounded vocabularies (action, status, effect, outcome, gate). Response,
decision, threat and trace ids go in logs and the audit trail, never in labels.
"""

from prometheus_client import CollectorRegistry, Counter, Gauge, Histogram

from packages.observability.metrics import LATENCY_BUCKETS


class ResponseMetrics:
    """Counters, gauges and histograms of one worker."""

    def __init__(self, registry: CollectorRegistry | None = None) -> None:
        self.registry = registry or CollectorRegistry()
        self.created = Counter(
            "adis_response_created_total",
            "Responses created from authoritative decisions, by action.",
            ["action"],
            registry=self.registry,
        )
        self.transitions = Counter(
            "adis_response_transitions_total",
            "Response status changes, by action and new status.",
            ["action", "status"],
            registry=self.registry,
        )
        self.effects = Counter(
            "adis_response_effects_total",
            "Effects run, by effect and outcome (applied, already_applied, simulated).",
            ["effect", "outcome"],
            registry=self.registry,
        )
        self.gate_denials = Counter(
            "adis_response_gate_denials_total",
            "Safety gates that denied a response or rollback, by gate.",
            ["gate"],
            registry=self.registry,
        )
        self.verifications = Counter(
            "adis_response_verifications_total",
            "Verifications, by kind (effect, execution, rollback) and outcome.",
            ["kind", "outcome"],
            registry=self.registry,
        )
        self.reconciled = Counter(
            "adis_response_reconciled_total",
            "Responses found stuck and reconciled, by outcome.",
            ["outcome"],
            registry=self.registry,
        )
        self.transient = Counter(
            "adis_response_transient_failures_total",
            "Transient failures, by dependency (database, lab, notification).",
            ["dependency"],
            registry=self.registry,
        )
        self.execution_seconds = Histogram(
            "adis_response_execution_seconds",
            "Time from claiming a lab action to recording its verified result.",
            ["action"],
            buckets=LATENCY_BUCKETS,
            registry=self.registry,
        )
        self.cycle_seconds = Histogram(
            "adis_response_cycle_seconds",
            "Duration of one engine cycle (intake to reconciliation).",
            buckets=LATENCY_BUCKETS,
            registry=self.registry,
        )
        self.in_status = Gauge(
            "adis_response_status",
            "Responses currently in each status.",
            ["status"],
            registry=self.registry,
        )
        self.dry_run = Gauge(
            "adis_response_dry_run",
            "1 when DRY_RUN applies (nothing outside ADIS can change).",
            registry=self.registry,
        )
        self.lab_mode = Gauge(
            "adis_response_lab_mode",
            "1 when RESPONSE_LAB_MODE is on.",
            registry=self.registry,
        )
