"""The clustering feature space ``cluster-features-v1``: behavior, not identity or time.

Axes are the 12 windowed behavioral features of feature set 1.0, each transformed to
``log10(1 + value)``. Distances therefore count orders of magnitude, independently of
the data being clustered: an ``eps`` means the same thing in every run and no scaler
has to be fitted or stored. Excluded on purpose:

- calendar features (``hour_of_day``, ``day_of_week``): one campaign spans hours and
  days, and its timing is reported as cluster metadata instead;
- identifiers (host, event, source addresses, user names) and any raw telemetry or
  payload: similar behavior on different hosts should group together, and clustering
  must never process secrets. Only derived, non-negative numeric features enter.
"""

import math
from collections.abc import Mapping
from typing import Final

import numpy as np
import numpy.typing as npt

from packages.features.catalog import FEATURE_CATALOG

CLUSTER_FEATURE_SET: Final = "cluster-features-v1"
CLUSTER_FEATURES: Final[tuple[str, ...]] = tuple(
    spec.name for spec in FEATURE_CATALOG if spec.aggregation_window is not None
)
"""The 12 windowed behavioral features, in catalog order."""


def encode(values: Mapping[str, float]) -> npt.NDArray[np.float64]:
    """The point of ``values`` in the clustering space.

    Raises:
        ValueError: A feature is missing, unexpected, negative or not finite.
    """
    if set(values) != set(CLUSTER_FEATURES):
        raise ValueError("clustering needs exactly the 12 windowed behavioral features")
    point = np.empty(len(CLUSTER_FEATURES), dtype=np.float64)
    for index, name in enumerate(CLUSTER_FEATURES):
        value = values[name]
        if isinstance(value, bool) or not isinstance(value, int | float):
            raise ValueError("clustering features must be numbers")
        if not math.isfinite(value) or value < 0:
            raise ValueError("clustering features must be finite and non-negative")
        point[index] = math.log10(1.0 + float(value))
    return point


def decode(coordinate: float) -> float:
    """The feature value at ``coordinate`` of one axis (the inverse of the transform)."""
    return float(10.0**coordinate - 1.0)
