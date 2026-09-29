"""Threat clustering: group similar final anomalies into possible common campaigns.

DBSCAN over the ``cluster-features-v1`` space (log-scaled windowed behavioral
features; no identifiers, calendar values, raw telemetry or payloads). Runs are
deterministic and content-addressed; each cluster carries metadata, a structured
explanation and quality measures. Clustering describes; it never triggers a response.
See docs/CLUSTERING.md.

The DBSCAN engine (scikit-learn) is imported explicitly from
``packages.clustering.engine``, so importing these contracts stays lightweight.
"""

from packages.clustering.contracts import (
    AnomalyPoint,
    Cluster,
    ClusterExplanation,
    ClusteringParameters,
    ClusteringRun,
    ExplanationCode,
    FeatureEffect,
)
from packages.clustering.representation import (
    CLUSTER_FEATURE_SET,
    CLUSTER_FEATURES,
    decode,
    encode,
)

__all__ = [
    "CLUSTER_FEATURES",
    "CLUSTER_FEATURE_SET",
    "AnomalyPoint",
    "Cluster",
    "ClusterExplanation",
    "ClusteringParameters",
    "ClusteringRun",
    "ExplanationCode",
    "FeatureEffect",
    "decode",
    "encode",
]
