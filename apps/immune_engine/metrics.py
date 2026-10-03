"""Immune engine observability: bounded labels only; identities belong in logs."""

from prometheus_client import CollectorRegistry, Counter, Gauge, Histogram

from packages.observability.metrics import LATENCY_BUCKETS


class ImmuneMetrics:
    """One registry per worker."""

    def __init__(self) -> None:
        self.registry = CollectorRegistry()
        self.anomalies = Counter(
            "adis_immune_anomalies_total",
            "Final anomalies handled, by outcome (processed, duplicate, rejected, quarantined).",
            ["outcome"],
            registry=self.registry,
        )
        self.rejected = Counter(
            "adis_immune_rejected_total",
            "Records refused at intake (component scores, wrong type or version, invalid).",
            ["reason"],
            registry=self.registry,
        )
        self.quarantined = Counter(
            "adis_immune_quarantined_total",
            "Valid records whose stored result is missing or disagrees.",
            ["reason"],
            registry=self.registry,
        )
        self.threats = Counter(
            "adis_immune_threats_total",
            "Anomaly-to-threat relations (opened, joined, existing, below_threshold).",
            ["relation"],
            registry=self.registry,
        )
        self.decisions = Counter(
            "adis_immune_decisions_total",
            "Recommendations recorded (never executed).",
            ["policy_type", "decision"],
            registry=self.registry,
        )
        self.eligibility = Counter(
            "adis_immune_execution_eligibility_total",
            "Rule decisions by execution interlock verdict (eligible, blocked, passive).",
            ["outcome"],
            registry=self.registry,
        )
        self.blockers = Counter(
            "adis_immune_execution_blockers_total",
            "Reasons active responses were not executable.",
            ["blocker"],
            registry=self.registry,
        )
        self.gate_violations = Counter(
            "adis_immune_gate_violations_total",
            "Operator gates a shadow DQN recommendation would violate.",
            ["violation"],
            registry=self.registry,
        )
        self.dqn_skipped = Counter(
            "adis_immune_dqn_skipped_total",
            "Anomalies without a shadow DQN recommendation, by reason.",
            ["reason"],
            registry=self.registry,
        )
        self.dqn_available = Gauge(
            "adis_immune_dqn_available",
            "1 when a shadow DQN is loaded, 0 when the worker runs rule-only.",
            registry=self.registry,
        )
        self.latency = Histogram(
            "adis_immune_processing_seconds",
            "Final anomaly to committed threat and recommendations.",
            buckets=LATENCY_BUCKETS,
            registry=self.registry,
        )
        self.database_retries = Counter(
            "adis_immune_database_retries_total",
            "Transient database failures retried.",
            registry=self.registry,
        )
        self.kafka_retries = Counter(
            "adis_immune_kafka_retries_total",
            "Transient broker failures retried (dead-lettering).",
            registry=self.registry,
        )
        self.retry_exhausted = Counter(
            "adis_immune_retry_exhausted_total",
            "Dependencies unavailable beyond the retry budget (worker stops uncommitted).",
            ["dependency"],
            registry=self.registry,
        )
        # Immune memory (Phase 5): never labelled with fingerprints or threats.
        self.memory_lookups = Counter(
            "adis_immune_memory_lookups_total",
            "Immune memory lookups by source (cache, database) and result (found, not_found).",
            ["source", "result"],
            registry=self.registry,
        )
        self.memory_lookup_seconds = Histogram(
            "adis_immune_memory_lookup_seconds",
            "Immune memory lookup latency by source.",
            ["source"],
            buckets=LATENCY_BUCKETS,
            registry=self.registry,
        )
        self.memory_cache = Counter(
            "adis_immune_memory_cache_total",
            "Immune memory cache events: hit, miss, fenced, corrupt, discard, fill, "
            "fill_refused, fill_failed, fence, fence_failed, refresh, refresh_refused, "
            "refresh_failed, invalidation, bypassed (Redis failed within the retry "
            "interval).",
            ["event"],
            registry=self.registry,
        )
        self.memory_redis_fallbacks = Counter(
            "adis_immune_memory_redis_fallbacks_total",
            "Lookups that read Supabase because Redis was unavailable.",
            registry=self.registry,
        )
        self.memory_database_reads = Counter(
            "adis_immune_memory_database_reads_total",
            "Immune memory reads from Supabase (concurrent misses share one).",
            registry=self.registry,
        )
        self.memory_learning = Counter(
            "adis_immune_memory_learning_total",
            "Threats evaluated by the learner, by outcome (learned, false_positive, "
            "retracted, unchanged, skipped).",
            ["outcome"],
            registry=self.registry,
        )
        self.memory_learning_skips = Counter(
            "adis_immune_memory_learning_skips_total",
            "Threats not learned yet, by reason (not_classified, responses_unfinished, "
            "not_settled, no_behavior_evidence).",
            ["reason"],
            registry=self.registry,
        )
        self.memory_best_action_changes = Counter(
            "adis_immune_memory_best_action_changes_total",
            "Learned encounters that changed a memory's best action.",
            registry=self.registry,
        )
        self.memory_learning_errors = Counter(
            "adis_immune_memory_learning_errors_total",
            "Threats the learner could not learn, by error type.",
            ["error"],
            registry=self.registry,
        )
        self.memory_recognitions = Counter(
            "adis_immune_memory_recognitions_total",
            "Memory contexts given to new rule decisions, by status (found, not_found, "
            "no_fingerprint, invalid) and recognition (recognized, no_memory, "
            "false_positive_history, insufficient_evidence, stale_memory, none).",
            ["status", "recognition"],
            registry=self.registry,
        )
        self.memory_policy_influence = Counter(
            "adis_immune_memory_policy_influence_total",
            "Rule decisions whose reason codes show immune memory, by reason code.",
            ["reason_code"],
            registry=self.registry,
        )
        self.memory_learning_seconds = Histogram(
            "adis_immune_memory_learning_seconds",
            "Duration of one learning cycle.",
            buckets=LATENCY_BUCKETS,
            registry=self.registry,
        )
