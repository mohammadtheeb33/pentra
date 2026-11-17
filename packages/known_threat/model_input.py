"""What the known-threat model reads: a vector's windowed features, never calendar ones.

Calendar features (hour, weekday) are excluded: lab injections and analyst-confirmed
attacks happen at particular times, and a model must not learn the clock instead of the
behavior. The columns are the feature set's novelty features, in catalog order.
"""

from collections.abc import Sequence

import numpy as np
from numpy.typing import NDArray

from packages.features import EventFeatureVector
from packages.fusion.novelty import novelty_features
from packages.supervised import TabularSchema


def schema_of(feature_set_version: str) -> TabularSchema:
    """The numeric-only schema of ``feature_set_version``."""
    return TabularSchema(numeric=novelty_features(feature_set_version))


def matrix(schema: TabularSchema, vectors: Sequence[EventFeatureVector]) -> NDArray[np.float32]:
    """The encoded rows of ``vectors`` (missing features become missing values).

    Raises:
        ValueError: A vector of another feature set than the schema's columns.
    """
    names = schema.numeric
    values = np.asarray(
        [[float(vector.features.get(name, np.nan)) for name in names] for vector in vectors],
        dtype=np.float64,
    ).reshape(len(vectors), len(names))
    for vector in vectors:
        if not set(names) <= set(vector.features):
            raise ValueError("the vector's feature set lacks the model's columns")
    return schema.encode(values)
