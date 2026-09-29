"""Bounded-cardinality Prometheus metrics; each detector owns its registry."""

from typing import Literal

from prometheus_client import CollectorRegistry, Counter, Histogram

from packages.observability.metrics import LATENCY_BUCKETS


class DetectorMetrics:
    """Scores, rejections, retries and inference latency without telemetry labels."""

    def __init__(
        self,
        detector: Literal[
            "isolation_forest", "statistical", "autoencoder", "fusion"
        ] = "isolation_forest",
    ) -> None:
        self.registry = CollectorRegistry()
        prefix = "adis_detector" if detector == "isolation_forest" else f"adis_{detector}"
        self.inferences = Counter(
            f"{prefix}_inferences_total",
            "Inferences by outcome.",
            ["outcome"],
            registry=self.registry,
        )
        self.invalid = Counter(
            f"{prefix}_invalid_vectors_total", "Invalid input records.", registry=self.registry
        )
        self.retries = Counter(
            f"{prefix}_publish_retries_total", "Broker retries.", registry=self.registry
        )
        self.latency = Histogram(
            f"{prefix}_inference_duration_seconds",
            "Preprocessing and inference latency.",
            buckets=LATENCY_BUCKETS,
            registry=self.registry,
        )
        self.scores = Histogram(
            f"{prefix}_anomaly_score",
            "Normalized independent detector scores.",
            buckets=(0, 0.1, 0.25, 0.4, 0.5, 0.6, 0.75, 0.9, 1.0),
            registry=self.registry,
        )
        self.history_size = Histogram(
            f"{prefix}_history_size",
            "Baseline sample count.",
            buckets=(0, 2, 5, 10, 20, 50, 100, 288, 1000, 2048),
            registry=self.registry,
        )
        self.quarantined = Counter(
            f"{prefix}_quarantined_total",
            "Inputs dead-lettered because they can never be scored, by reason.",
            ["reason"],
            registry=self.registry,
        )
        self.history_retries = Counter(
            f"{prefix}_history_retries_total",
            "Unavailable authoritative baseline retries.",
            registry=self.registry,
        )
