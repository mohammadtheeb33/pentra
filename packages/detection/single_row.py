"""Vectorized IsolationForest tree traversal for streaming single-row inference.

This read-only cache is rebuilt from validated trees; artifacts remain unchanged.
"""

import numpy as np
from numpy.typing import NDArray
from sklearn.ensemble import IsolationForest


def average_path_length(count: NDArray[np.int64]) -> NDArray[np.float64]:
    """Expected unsuccessful-search depth, including n=1 and n=2 leaves."""
    result = np.zeros(len(count), dtype=np.float64)
    result[count == 2] = 1.0
    large = count > 2
    n = count[large]
    result[large] = 2.0 * (np.log(n - 1.0) + np.euler_gamma) - 2.0 * (n - 1.0) / n
    return result


class SingleRowForest:
    """Flattened trees; each traversal step visits all trees concurrently."""

    def __init__(self, estimator: IsolationForest) -> None:
        starts, lefts, rights, features, thresholds, depths = [], [], [], [], [], []
        offset = 0
        self._width = int(estimator.n_features_in_)
        self._max_depth = max(t.tree_.max_depth for t in estimator.estimators_)
        for tree, selected in zip(
            estimator.estimators_, estimator.estimators_features_, strict=True
        ):
            nodes = tree.tree_
            starts.append(offset)
            identifiers = np.arange(nodes.node_count, dtype=np.int64) + offset
            leaf = nodes.children_left == -1
            lefts.append(np.where(leaf, identifiers, nodes.children_left + offset))
            rights.append(np.where(leaf, identifiers, nodes.children_right + offset))
            features.append(selected[np.maximum(nodes.feature, 0)])
            thresholds.append(nodes.threshold)
            depths.append(
                nodes.compute_node_depths() + average_path_length(nodes.n_node_samples) - 1.0
            )
            offset += nodes.node_count
        self._starts = np.asarray(starts, dtype=np.int64)
        self._left = np.concatenate(lefts)
        self._right = np.concatenate(rights)
        self._feature = np.concatenate(features)
        self._threshold = np.concatenate(thresholds)
        self._depth = np.concatenate(depths)
        self._denominator = len(starts) * float(
            average_path_length(np.asarray([estimator.max_samples_], dtype=np.int64))[0]
        )
        for array in (
            self._starts,
            self._left,
            self._right,
            self._feature,
            self._threshold,
            self._depth,
        ):
            array.flags.writeable = False

    def score(self, matrix: NDArray[np.float32]) -> NDArray[np.float64]:
        """Return sklearn's negative anomaly score for one finite preprocessed row."""
        if matrix.shape != (1, self._width) or not np.isfinite(matrix).all():
            raise ValueError("single-row forest requires one finite preprocessed row")
        positions = self._starts.copy()
        for _ in range(self._max_depth):
            positions = np.where(
                matrix[0, self._feature[positions]] <= self._threshold[positions],
                self._left[positions],
                self._right[positions],
            )
        # Match sklearn's accumulation in estimator order.
        depth = float(np.cumsum(self._depth[positions])[-1])
        exponent = depth / self._denominator if self._denominator else 1.0
        return np.asarray([-(2.0 ** (-exponent))], dtype=np.float64)
