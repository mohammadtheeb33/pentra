"""Minimal Gymnasium-style spaces (``Discrete`` and ``Box``), without the dependency.

They follow Gymnasium 1.x semantics closely enough for agents written against that API:
``sample()`` draws from the space's own seeded generator, ``contains()`` checks shape,
dtype and bounds, and ``seed()`` makes sampling reproducible.
"""

from typing import Any

import numpy as np
import numpy.typing as npt


class Discrete:
    """The integers ``0 .. n-1``."""

    def __init__(self, n: int, *, seed: int | None = None) -> None:
        if isinstance(n, bool) or not isinstance(n, int) or n < 1:
            raise ValueError("a discrete space needs at least one element")
        self.n = n
        self.shape: tuple[int, ...] = ()
        self.dtype = np.dtype(np.int64)
        self._rng = np.random.default_rng(seed)

    def seed(self, seed: int | None = None) -> None:
        """Reset the sampling generator."""
        self._rng = np.random.default_rng(seed)

    def sample(self) -> int:
        """A uniformly random element."""
        return int(self._rng.integers(self.n))

    def contains(self, value: Any) -> bool:  # noqa: ANN401 - any candidate may be tested
        """Whether ``value`` is an element (booleans are not)."""
        if isinstance(value, bool):
            return False
        if isinstance(value, np.integer | int):
            return 0 <= int(value) < self.n
        return False

    def __repr__(self) -> str:
        return f"Discrete({self.n})"


class Box:
    """Real vectors of a fixed shape within ``[low, high]`` per component."""

    def __init__(
        self,
        low: float,
        high: float,
        shape: tuple[int, ...],
        dtype: type[np.floating[Any]] = np.float32,
        *,
        seed: int | None = None,
    ) -> None:
        if not low < high:
            raise ValueError("low must be below high")
        self.low = np.full(shape, low, dtype=dtype)
        self.high = np.full(shape, high, dtype=dtype)
        self.shape = shape
        self.dtype = np.dtype(dtype)
        self._rng = np.random.default_rng(seed)

    def seed(self, seed: int | None = None) -> None:
        """Reset the sampling generator."""
        self._rng = np.random.default_rng(seed)

    def sample(self) -> npt.NDArray[np.floating[Any]]:
        """A uniformly random element."""
        return self._rng.uniform(self.low, self.high).astype(self.dtype)

    def contains(self, value: Any) -> bool:  # noqa: ANN401 - any candidate may be tested
        """Whether ``value`` has the shape and dtype and lies within the bounds."""
        return (
            isinstance(value, np.ndarray)
            and value.shape == self.shape
            and value.dtype == self.dtype
            and bool(np.all(np.isfinite(value)))
            and bool(np.all(value >= self.low))
            and bool(np.all(value <= self.high))
        )

    def __repr__(self) -> str:
        low, high = float(self.low.flat[0]), float(self.high.flat[0])
        return f"Box({low}, {high}, {self.shape}, {self.dtype})"
