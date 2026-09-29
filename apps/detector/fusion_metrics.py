"""Fusion observability with bounded detector/outcome labels only."""

from prometheus_client import Counter, Histogram

from apps.detector.metrics import DetectorMetrics
from packages.observability.metrics import LATENCY_BUCKETS


class FusionMetrics(DetectorMetrics):
    """One per-worker registry; identities belong in logs, never metric labels."""

    def __init__(self) -> None:
        super().__init__("fusion")
        self.anomalies = Counter(
            "adis_anomalies_total",
            "Completed final anomaly deliveries.",
            ["outcome"],
            registry=self.registry,
        )
        self.degraded = Counter(
            "adis_fusion_degraded_total", "Degraded fusion computations.", registry=self.registry
        )
        self.failures = Counter(
            "adis_fusion_detector_failures_total",
            "Detector unavailability or invalid result.",
            ["detector", "reason"],
            registry=self.registry,
        )
        self.model_latency = Histogram(
            "adis_model_inference_seconds",
            "Per-component inference latency.",
            ["detector"],
            buckets=LATENCY_BUCKETS,
            registry=self.registry,
        )
        self.delivery_latency = Histogram(
            "adis_detection_latency_seconds",
            "Feature handling through durable delivery acknowledgement.",
            buckets=LATENCY_BUCKETS,
            registry=self.registry,
        )
        self.database_retries = Counter(
            "adis_fusion_database_retries_total",
            "Durable storage/provenance retries.",
            registry=self.registry,
        )
        self.warmups = Counter(
            "adis_fusion_statistical_warmup_total",
            "Results fused while the statistical detector abstained during host warm-up.",
            registry=self.registry,
        )
        self.retry_exhausted = Counter(
            "adis_fusion_retry_exhausted_total",
            "Transient retry budgets exhausted (worker stopped, input left uncommitted).",
            ["dependency"],
            registry=self.registry,
        )
