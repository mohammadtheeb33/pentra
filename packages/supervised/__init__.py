"""Supervised known-threat classifier (gradient-boosted trees) with safe JSON artifacts.

The unsupervised detectors (Isolation Forest, Autoencoder, statistics) find what is
unusual; this package recognizes what is already known to be malicious, learned from
labelled examples. It is the "adaptive immunity" counterpart of the anomaly engine.
"""

from packages.supervised.calibration import OperatingPoint, Targets, select_operating_point
from packages.supervised.model import (
    SupervisedArtifactError,
    SupervisedMetadata,
    SupervisedModel,
    SupervisedParameters,
)
from packages.supervised.tabular import TabularSchema

__all__ = [
    "OperatingPoint",
    "SupervisedArtifactError",
    "SupervisedMetadata",
    "SupervisedModel",
    "SupervisedParameters",
    "TabularSchema",
    "Targets",
    "select_operating_point",
]
