"""Experience replay: a fixed-capacity ring buffer of transitions."""

from typing import NamedTuple

import numpy as np
import numpy.typing as npt

from packages.dqn.contract import ACTION_COUNT, OBSERVATION_SIZE

FloatArray = npt.NDArray[np.float32]
IntArray = npt.NDArray[np.int64]


class Batch(NamedTuple):
    """A uniformly sampled minibatch."""

    observations: FloatArray
    actions: IntArray
    rewards: FloatArray
    next_observations: FloatArray
    terminals: FloatArray


class ReplayBuffer:
    """Stores the most recent ``capacity`` transitions and samples them uniformly.

    ``terminal`` is 1 only when the scenario ended (``terminated``): a truncated episode
    still bootstraps from its next observation.
    """

    def __init__(self, capacity: int) -> None:
        if isinstance(capacity, bool) or capacity < 1:
            raise ValueError("replay capacity must be a positive integer")
        self.capacity = capacity
        self.observations = np.zeros((capacity, OBSERVATION_SIZE), dtype=np.float32)
        self.actions = np.zeros(capacity, dtype=np.int64)
        self.rewards = np.zeros(capacity, dtype=np.float32)
        self.next_observations = np.zeros((capacity, OBSERVATION_SIZE), dtype=np.float32)
        self.terminals = np.zeros(capacity, dtype=np.float32)
        self.size = 0
        self.position = 0

    def __len__(self) -> int:
        return self.size

    def add(
        self,
        observation: FloatArray,
        action: int,
        reward: float,
        next_observation: FloatArray,
        terminated: bool,
    ) -> None:
        """Store one transition, overwriting the oldest once full.

        Raises:
            ValueError: A malformed observation, action or reward.
        """
        if (
            observation.shape != (OBSERVATION_SIZE,)
            or next_observation.shape != (OBSERVATION_SIZE,)
            or not np.isfinite(observation).all()
            or not np.isfinite(next_observation).all()
            or not 0 <= action < ACTION_COUNT
            or not np.isfinite(reward)
        ):
            raise ValueError("invalid transition")
        index = self.position
        self.observations[index] = observation
        self.actions[index] = action
        self.rewards[index] = reward
        self.next_observations[index] = next_observation
        self.terminals[index] = 1.0 if terminated else 0.0
        self.position = (index + 1) % self.capacity
        self.size = min(self.size + 1, self.capacity)

    def sample(self, batch_size: int, rng: np.random.Generator) -> Batch:
        """``batch_size`` stored transitions, drawn uniformly with replacement.

        Raises:
            ValueError: Fewer transitions stored than ``batch_size``.
        """
        if batch_size < 1 or batch_size > self.size:
            raise ValueError("not enough transitions to sample a batch")
        indices = rng.integers(0, self.size, size=batch_size)
        return Batch(
            self.observations[indices],
            self.actions[indices],
            self.rewards[indices],
            self.next_observations[indices],
            self.terminals[indices],
        )

    def arrays(self) -> dict[str, npt.NDArray[np.float32] | npt.NDArray[np.int64]]:
        """The stored arrays (for checkpoints)."""
        return {
            "observations": self.observations,
            "actions": self.actions,
            "rewards": self.rewards,
            "next_observations": self.next_observations,
            "terminals": self.terminals,
        }

    def restore(
        self,
        arrays: dict[str, npt.NDArray[np.float32] | npt.NDArray[np.int64]],
        *,
        size: int,
        position: int,
    ) -> None:
        """Replace the contents with checkpointed arrays.

        Raises:
            ValueError: Arrays, size or position that do not fit this buffer.
        """
        expected = self.arrays()
        if set(arrays) != set(expected) or not 0 <= size <= self.capacity:
            raise ValueError("replay checkpoint does not fit this buffer")
        if not 0 <= position < self.capacity or (size < self.capacity and position != size):
            raise ValueError("replay checkpoint position is inconsistent")
        for name, template in expected.items():
            value = arrays[name]
            if value.shape != template.shape or value.dtype != template.dtype:
                raise ValueError("replay checkpoint arrays have the wrong shape")
            if not np.isfinite(value).all():
                raise ValueError("replay checkpoint arrays are not finite")
        if not ((arrays["actions"] >= 0) & (arrays["actions"] < ACTION_COUNT)).all():
            raise ValueError("replay checkpoint holds invalid actions")
        for name, value in arrays.items():
            setattr(self, name, value.copy())
        self.size, self.position = size, position
