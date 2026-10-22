"""Fusion observability with bounded detector/outcome labels only."""

from prometheus_client import Counter, Histogram

from apps.detector.metrics import DetectorMetrics
from packages.observability.metrics import LATENCY_BUCKETS

STAGE_BUCKETS = (
    0.001,
    0.0025,
    0.005,
    0.01,
    0.025,
    0.05,
    0.075,
    0.1,
    0.15,
    0.2,
    0.25,
    0.5,
    1.0,
    2.5,
    5.0,
)
"""Finer than the shared buckets around the 150 ms per-vector target (pentra.pdf §3)."""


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
            buckets=STAGE_BUCKETS,
            registry=self.registry,
        )
        self.stages = Histogram(
            "adis_fusion_stage_seconds",
            "Per-vector time of each fusion stage (find, detect, score_history, save, "
            "publish, mark_published), retries included.",
            ["stage"],
            buckets=STAGE_BUCKETS,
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
