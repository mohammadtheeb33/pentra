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
            "unattributed (no host_id), duplicate, invalid, late.",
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
