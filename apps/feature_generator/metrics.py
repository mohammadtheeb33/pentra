"""Prometheus metrics of the feature generator."""

from collections.abc import Mapping

from prometheus_client import CollectorRegistry, Counter, Gauge, Histogram

from packages.observability.metrics import LATENCY_BUCKETS


class FeatureGeneratorMetrics:
    """Everything the feature generator counts; one registry per service instance."""

    def __init__(self, registry: CollectorRegistry | None = None) -> None:
        self.registry = registry or CollectorRegistry()
        self.records = Counter(
            "adis_feature_generator_records_total",
            "Kafka records handled, including duplicates and rejections.",
            registry=self.registry,
        )
        self.vectors = Counter(
            "adis_feature_generator_vectors_total",
            "Feature vectors by outcome: stored, duplicate, conflict, dead_lettered.",
            ["outcome"],
            registry=self.registry,
        )
        self.events = Counter(
            "adis_feature_generator_events_total",
            "Input events that got no vector of their own, or arrived late, by outcome: "
            "unattributed (no host_id), unscoped (no network, refused), duplicate, invalid, late, "
            "reply and out_of_scope (entity-scoped networks: a reply record, no internal end).",
            ["outcome"],
            registry=self.registry,
        )
        self.history_loads = Counter(
            "adis_feature_generator_history_loads_total",
            "Host histories read from the database, by kind: warmup, backfill.",
            ["kind"],
            registry=self.registry,
        )
        self.partition_resets = Counter(
            "adis_feature_generator_partition_resets_total",
            "Input partitions whose state was discarded because another member consumed "
            "part of them.",
            registry=self.registry,
        )
        self.retries = Counter(
            "adis_feature_generator_retries_total",
            "Failed attempts that were retried, by kind (outage, other).",
            ["kind"],
            registry=self.registry,
        )
        self.pending_events = Gauge(
            "adis_feature_generator_pending_events",
            "Events waiting for the watermark before they are scored.",
            registry=self.registry,
        )
        self.hosts = Gauge(
            "adis_feature_generator_hosts",
            "Hosts with rolling state in memory.",
            registry=self.registry,
        )
        self.dropped_events = Counter(
            "adis_feature_generator_dropped_events",
            "Events whose details an overflowing (network, host) state did not hold.",
            registry=self.registry,
        )
        self.incomplete_vectors = Counter(
            "adis_feature_generator_incomplete_vectors",
            "Vectors whose windows may miss a dropped event (never used for models).",
            registry=self.registry,
        )
        self.overflowing_scopes = Gauge(
            "adis_feature_generator_overflowing_scopes",
            "(network, host) states currently overflowing: detection capability reduced.",
            registry=self.registry,
        )
        self.held_records = Gauge(
            "adis_feature_generator_held_records",
            "Events held by every rolling state of the process.",
            registry=self.registry,
        )
        self.window_entities = Gauge(
            "adis_feature_generator_window_entities",
            "Entities with a feature set 5.0 window state or buffered records.",
            registry=self.registry,
        )
        self.window_held_records = Gauge(
            "adis_feature_generator_window_held_records",
            "Records held by every entity window state (FEATURE_GENERATOR_WINDOW_MAX_RECORDS).",
            registry=self.registry,
        )
        self.memory_pressure = Counter(
            "adis_feature_generator_memory_pressure",
            "Times a network or the process reached its record limit, by response.",
            ["response"],
            registry=self.registry,
        )
        self.batch_duration = Histogram(
            "adis_feature_generator_batch_duration_seconds",
            "Time to handle one poll, scoring included.",
            buckets=LATENCY_BUCKETS,
            registry=self.registry,
        )
        self.consumer_lag = Gauge(
            "adis_feature_generator_consumer_lag",
            "Records not yet consumed, per input partition.",
            ["partition"],
            registry=self.registry,
        )

    def set_lag(self, lag: Mapping[str, int]) -> None:
        """Replace the lag gauges with the current per-partition values."""
        self.consumer_lag.clear()
        for partition, value in lag.items():
            self.consumer_lag.labels(partition).set(value)
