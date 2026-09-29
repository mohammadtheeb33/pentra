"""Identical scenarios for every compared policy.

A :class:`ScenarioSet` yields :class:`Scenario` objects: an offline environment and the
seed its episode is reset with. Every policy plays every scenario with the same seed,
so each faces the same scenario draw (host, attack, timing) and the same stream of
mitigation dice.

- **Simulated:** ``count`` scenarios seeded from a dedicated evaluation stream, disjoint
  from the DQN trainer's training, validation and test streams.
- **Historical:** every recorded episode exactly once, in ``episode_id`` order.
  Telemetry is replayed unchanged for every policy.

Episodes are closed-loop: the simulator reacts to each policy's actions, so trajectories
can diverge after the first differing decision. Comparing on identical scenarios
(common random numbers) still pairs the outcomes scenario by scenario.
"""

import hashlib
import json
from collections.abc import Iterator
from dataclasses import dataclass
from typing import Any, Final, Literal

import numpy as np

from ml.rl import (
    EnvironmentConfig,
    HistoricalScenarioSource,
    ResponseEnvironment,
    SimulatedScenarioSource,
    SimulationConfig,
)

EVALUATION_STREAM: Final = 100
"""Seed stream of evaluation scenarios (the DQN trainer uses streams 0-4)."""

MAX_SCENARIOS: Final = 100_000


@dataclass(frozen=True, slots=True)
class Scenario:
    """One scenario: where to play it and the seed to reset with."""

    scenario_id: str
    env: ResponseEnvironment
    seed: int


class ScenarioSet:
    """A reproducible, fingerprinted collection of scenarios."""

    def __init__(
        self,
        kind: Literal["simulated", "historical"],
        scenarios: tuple[Scenario, ...],
        description: dict[str, Any],
    ) -> None:
        if not scenarios:
            raise ValueError("a scenario set needs at least one scenario")
        self.kind = kind
        self._scenarios = scenarios
        self.description = description
        encoded = json.dumps(description, sort_keys=True, separators=(",", ":"), allow_nan=False)
        self.fingerprint = hashlib.sha256(encoded.encode()).hexdigest()

    def __iter__(self) -> Iterator[Scenario]:
        return iter(self._scenarios)

    def __len__(self) -> int:
        return len(self._scenarios)

    @property
    def reward_version(self) -> str:
        """The reward every scenario is scored with."""
        return self._scenarios[0].env.config.reward.version

    @classmethod
    def simulated(
        cls,
        *,
        count: int,
        seed: int,
        simulation: SimulationConfig | None = None,
        environment: EnvironmentConfig | None = None,
    ) -> "ScenarioSet":
        """``count`` simulated scenarios from the evaluation stream of ``seed``.

        Raises:
            ValueError: ``count`` or ``seed`` out of range.
        """
        if isinstance(count, bool) or not 1 <= count <= MAX_SCENARIOS:
            raise ValueError(f"count must be between 1 and {MAX_SCENARIOS}")
        if isinstance(seed, bool) or not 0 <= seed < 2**32:
            raise ValueError("seed must be a 32-bit non-negative integer")
        source = SimulatedScenarioSource(simulation or SimulationConfig())
        env = ResponseEnvironment(source, environment or EnvironmentConfig())
        scenarios = tuple(
            Scenario(f"simulated-{index:05d}", env, evaluation_seed(seed, index))
            for index in range(count)
        )
        return cls(
            "simulated",
            scenarios,
            {
                "kind": "simulated",
                "count": count,
                "seed": seed,
                "stream": EVALUATION_STREAM,
                "simulation": source.config.model_dump(mode="json"),
                "environment": env.config.model_dump(mode="json"),
            },
        )

    @classmethod
    def historical(
        cls,
        source: HistoricalScenarioSource,
        *,
        seed: int,
        environment: EnvironmentConfig | None = None,
    ) -> "ScenarioSet":
        """Every episode of ``source`` once; ``seed`` drives counterfactual mitigation dice.

        Raises:
            ValueError: More than :data:`MAX_SCENARIOS` episodes, or an invalid ``seed``.
        """
        if len(source.episodes) > MAX_SCENARIOS:
            raise ValueError(f"at most {MAX_SCENARIOS} historical episodes")
        if isinstance(seed, bool) or not 0 <= seed < 2**32:
            raise ValueError("seed must be a 32-bit non-negative integer")
        config = environment or EnvironmentConfig()
        digest = hashlib.sha256()
        scenarios = []
        for index, (episode_id, steps) in enumerate(source.episodes.items()):
            for step in steps:
                digest.update(step.model_dump_json().encode())
                digest.update(b"\n")
            single = HistoricalScenarioSource(
                list(steps), mitigation_efficacy=dict(source.mitigation_efficacy)
            )
            scenarios.append(
                Scenario(
                    f"historical-{episode_id}",
                    ResponseEnvironment(single, config),
                    evaluation_seed(seed, index),
                )
            )
        return cls(
            "historical",
            tuple(scenarios),
            {
                "kind": "historical",
                "episodes": len(source.episodes),
                "steps": sum(len(steps) for steps in source.episodes.values()),
                "records_sha256": digest.hexdigest(),
                "seed": seed,
                "stream": EVALUATION_STREAM,
                "mitigation_efficacy": dict(source.mitigation_efficacy),
                "environment": config.model_dump(mode="json"),
            },
        )


def evaluation_seed(seed: int, index: int) -> int:
    """The reset seed of evaluation scenario ``index``."""
    return int(np.random.SeedSequence([seed, EVALUATION_STREAM, index]).generate_state(1)[0])
