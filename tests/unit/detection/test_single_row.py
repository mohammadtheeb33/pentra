"""Compare the streaming scorer against sklearn across tree structures and inputs."""

from concurrent.futures import ThreadPoolExecutor

import numpy as np
import pytest
from numpy.typing import NDArray
from sklearn.ensemble import IsolationForest

from packages.detection.single_row import SingleRowForest


@pytest.mark.parametrize("training_rows", [1, 2, 31, 300])
@pytest.mark.parametrize("max_features", [0.5, 1.0])
@pytest.mark.parametrize("bootstrap", [False, True])
def test_streaming_matches_reference(
    training_rows: int, max_features: float, bootstrap: bool
) -> None:
    rng = np.random.default_rng(19)
    fit = rng.normal(size=(training_rows, 7)).astype(np.float32)
    forest = IsolationForest(
        n_estimators=37,
        max_samples=min(training_rows, 128),
        max_features=max_features,
        bootstrap=bootstrap,
        random_state=12,
    ).fit(fit)
    fast = SingleRowForest(forest)
    probes = np.concatenate([fit, rng.normal(size=(90, 7)), np.full((1, 7), 1e10)]).astype(
        np.float32
    )
    expected = forest.score_samples(probes)
    actual = np.asarray([fast.score(row[None, :])[0] for row in probes])
    np.testing.assert_allclose(actual, expected, rtol=1e-14, atol=1e-15)
    # Shared runtime inference must not mutate traversal state across threads.
    with ThreadPoolExecutor(max_workers=4) as pool:
        parallel = list(pool.map(lambda row: fast.score(row[None, :])[0], probes))
    np.testing.assert_array_equal(actual, parallel)


def test_threshold_boundaries_and_constant_leaves() -> None:
    matrix = np.asarray([[0, 1], [0, 2], [0, 3], [0, 4]], dtype=np.float32)
    forest = IsolationForest(n_estimators=13, random_state=2).fit(matrix)
    fast = SingleRowForest(forest)
    for tree in forest.estimators_:
        for feature, threshold in zip(tree.tree_.feature, tree.tree_.threshold, strict=True):
            if feature < 0:
                continue
            for value in (
                np.float32(threshold),
                np.nextafter(np.float32(threshold), np.inf),
                np.nextafter(np.float32(threshold), -np.inf),
            ):
                row = matrix[:1].copy()
                row[0, feature] = value
                np.testing.assert_allclose(fast.score(row), forest.score_samples(row), atol=1e-15)


@pytest.mark.parametrize("matrix", [np.zeros((2, 3)), np.zeros((1, 2)), np.full((1, 3), np.nan)])
def test_invalid_matrix_is_refused(matrix: NDArray[np.float32]) -> None:
    forest = IsolationForest(n_estimators=2).fit(np.ones((3, 3), dtype=np.float32))
    with pytest.raises(ValueError, match="requires one finite"):
        SingleRowForest(forest).score(matrix)
