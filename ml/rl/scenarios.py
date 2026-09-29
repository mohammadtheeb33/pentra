"""Where episodes come from: a seeded simulator or labelled historical records. Nothing else.

A :class:`Situation` is what is true at one step: what a defender can observe, plus
the hidden ground truth used only for rewards and evaluation. Episodes are produced by
a :class:`ScenarioSource`, and only two kinds exist:

- ``simulated`` (:class:`SimulatedScenarioSource`): parametric attacks (brute force,
  port scan, exfiltration), benign bursts that look anomalous (false-positive traps)
  and quiet activity. The simulation is *reactive*: unmitigated attacks escalate, a
  successful containment stops the attack, and isolation silences the host.
- ``historical`` (:class:`HistoricalScenarioSource`): labelled records replayed as
  recorded. Replay is *not* reactive, because what an untaken action would have done
  cannot be observed. A replayed attack's mitigation is a counterfactual estimate from
  the configured efficacies, and the episode ends there, since the rest of the
  recording no longer follows from the agent's actions.

Neither source has, or can be given, any connection to real hosts or responses.
"""

import json
import math
from collections import defaultdict
from collections.abc import Sequence
from pathlib import Path
from typing import Annotated, Final, Literal, Protocol, Self

import numpy as np
from pydantic import BaseModel, ConfigDict, Field, StrictBool, StrictInt, model_validator

from ml.rl.actions import CONTAINMENT
from packages.config import AssetCriticalityLevel
from packages.response import CRITICALITY_LEVELS, Decision

ScenarioKind = Literal["simulated", "historical"]
SCENARIO_KINDS: Final[frozenset[str]] = frozenset({"simulated", "historical"})
AttackType = Literal["brute_force", "port_scan", "exfiltration"]

Probability = Annotated[float, Field(strict=True, ge=0, le=1, allow_inf_nan=False)]
Rate = Annotated[float, Field(strict=True, ge=0, le=1e9, allow_inf_nan=False)]
Label = Annotated[str, Field(pattern=r"^[a-z][a-z0-9_.-]{0,63}$")]

DEFAULT_EFFICACY: Final[dict[Decision, float]] = {
    "no_action": 0.0,
    "monitor": 0.0,
    "alert": 0.0,
    "rate_limit": 0.35,
    "deploy_honeypot": 0.5,
    "block": 0.8,
    "isolate": 0.97,
}
"""Assumed chance that each action stops an active attack in one step."""

DEFAULT_ATTACK_WEIGHTS: Final[dict[AttackType, float]] = {
    "brute_force": 1.0,
    "port_scan": 1.0,
    "exfiltration": 1.0,
}
DEFAULT_CRITICALITY_MIX: Final[dict[AssetCriticalityLevel, float]] = {
    "low": 0.3,
    "medium": 0.4,
    "high": 0.2,
    "critical": 0.1,
}

Signal = Annotated[float, Field(strict=True, ge=0, le=1e6, allow_inf_nan=False)]

DEFAULT_SEVERITY_WEIGHTS: Final[dict[AttackType, float]] = {
    "exfiltration": 1.0,
    "brute_force": 0.8,
    "port_scan": 0.6,
}
DEFAULT_ATTACK_SIGNALS: Final[dict[AttackType, tuple[float, float, float]]] = {
    "brute_force": (400.0, 0.0, 450.0),
    "port_scan": (0.0, 4000.0, 4000.0),
    "exfiltration": (0.0, 0.0, 150.0),  # few, large transfers
}

MAX_HISTORICAL_LINE: Final = 16_384
"""Longest accepted JSONL line, in characters (including the line break)."""


class Situation(BaseModel):
    """One step: observable telemetry plus hidden ground truth.

    Agents only ever see the encoded observable part; ``attack_active``,
    ``attack_type`` and ``severity`` exist for rewards and evaluation.
    """

    model_config = ConfigDict(frozen=True, extra="forbid")
    anomaly_score: Probability
    confidence: Probability
    known_threat: StrictBool
    asset_criticality: AssetCriticalityLevel
    failed_login_rate: Rate = Field(description="Failed logins per minute.")
    connection_rate: Rate = Field(description="Connections per minute.")
    event_rate: Rate = Field(description="Events per minute.")
    base_pressure: Probability = Field(0.0, description="Defender load not caused by the agent.")
    attack_active: StrictBool
    attack_type: Label
    severity: Probability

    @model_validator(mode="after")
    def _truth(self) -> Self:
        if self.attack_active != (self.severity > 0):
            raise ValueError("an attack is active exactly when its severity is positive")
        if not self.attack_active and self.attack_type not in {"none", "benign_burst"}:
            raise ValueError("benign steps are labelled none or benign_burst")
        if self.attack_active and self.attack_type in {"none", "benign_burst"}:
            raise ValueError("attack steps must name the attack type")
        return self


class EpisodeWorld(Protocol):
    """One episode being played; it owns its random generators."""

    def situation(self) -> Situation:
        """The current step."""
        ...

    def respond(self, action: Decision) -> bool:
        """Apply ``action`` to the simulated or replayed world; ``True`` if it stopped an attack."""
        ...

    def advance(self) -> bool:
        """Move to the next step; ``False`` when the episode is over."""
        ...


class ScenarioSource(Protocol):
    """A producer of episodes: simulated or historical, never live."""

    @property
    def kind(self) -> ScenarioKind:
        """``simulated`` or ``historical``."""
        ...

    def episode(self, rng: np.random.Generator) -> EpisodeWorld:
        """A new episode, drawn with ``rng``."""
        ...


# --------------------------------------------------------------------------- simulation


class SimulationConfig(BaseModel):
    """Every assumption of the simulator. Its dynamics are illustrative, not measured."""

    model_config = ConfigDict(frozen=True, extra="forbid")
    episode_length: Annotated[StrictInt, Field(ge=2, le=10_000)] = 30
    attack_probability: Probability = 0.5
    benign_burst_probability: Probability = 0.3
    attack_types: Annotated[
        dict[AttackType, Annotated[float, Field(strict=True, gt=0, le=1e6)]], Field(min_length=1)
    ] = Field(default_factory=lambda: dict(DEFAULT_ATTACK_WEIGHTS))
    known_threat_probability: Probability = Field(
        0.3, description="Share of attacks that immune memory recognizes (the rest are missed)."
    )
    known_threat_false_match_probability: Probability = Field(
        0.1,
        description="Share of benign bursts that immune memory wrongly recognizes as known.",
    )
    criticality_distribution: dict[
        AssetCriticalityLevel, Annotated[float, Field(strict=True, ge=0, le=1e6)]
    ] = Field(default_factory=lambda: dict(DEFAULT_CRITICALITY_MIX))
    initial_intensity: tuple[Probability, Probability] = (0.2, 0.6)
    escalation: Annotated[float, Field(strict=True, ge=1, le=3, allow_inf_nan=False)] = 1.15
    burst_length: tuple[
        Annotated[StrictInt, Field(ge=1, le=10_000)], Annotated[StrictInt, Field(ge=1, le=10_000)]
    ] = (3, 10)
    mitigation_efficacy: dict[Decision, Probability] = Field(
        default_factory=lambda: dict(DEFAULT_EFFICACY)
    )
    observation_noise: Annotated[float, Field(strict=True, ge=0, le=0.5, allow_inf_nan=False)] = (
        0.05
    )
    base_pressure: tuple[Probability, Probability] = (0.0, 0.3)
    start_window: Probability = Field(
        0.6, description="Attacks and bursts start within this leading share of the episode."
    )
    severity_weights: dict[AttackType, Probability] = Field(
        default_factory=lambda: dict(DEFAULT_SEVERITY_WEIGHTS),
        description="Severity of each attack type at full intensity.",
    )
    attack_signals: dict[AttackType, tuple[Signal, Signal, Signal]] = Field(
        default_factory=lambda: dict(DEFAULT_ATTACK_SIGNALS),
        description="Failed logins, connections and events per minute added at full intensity.",
    )

    @model_validator(mode="after")
    def _consistent(self) -> Self:
        if set(self.mitigation_efficacy) != set(DEFAULT_EFFICACY):
            raise ValueError("mitigation_efficacy must cover every action")
        if any(self.mitigation_efficacy[action] for action in ("no_action", "monitor", "alert")):
            raise ValueError("only containment can mitigate an attack")
        if set(self.criticality_distribution) != set(CRITICALITY_LEVELS) or not math.fsum(
            self.criticality_distribution.values()
        ):
            raise ValueError("criticality_distribution must cover every level with some mass")
        for low, high in (self.initial_intensity, self.base_pressure, self.burst_length):
            if low > high:
                raise ValueError("ranges must be (low, high)")
        for mapping in (self.severity_weights, self.attack_signals):
            if set(mapping) != set(self.attack_types):
                raise ValueError("severity weights and signals must cover every attack type")
        if any(weight <= 0 for weight in self.severity_weights.values()):
            raise ValueError("an attack must have a positive severity")
        return self


class _SimulatedWorld:
    """A reactive episode: one host, at most one attack or one benign burst."""

    def __init__(self, config: SimulationConfig, rng: np.random.Generator) -> None:
        self._config = config
        self._rng = rng
        self._outcomes = rng.spawn(1)[0]  # action outcomes never perturb the scenario draws
        levels = list(CRITICALITY_LEVELS)
        mass = np.array([config.criticality_distribution[level] for level in levels], float)
        self.criticality = levels[int(rng.choice(len(levels), p=mass / mass.sum()))]
        self.base_pressure = float(rng.uniform(*config.base_pressure))
        self.step = 0
        self.isolated = False
        self.attack: AttackType | None = None
        self.known = False
        self.intensity = 0.0
        self.active = False
        self.burst_left = 0
        self.bursting = False
        self.start = -1
        latest_start = max(1, int(config.episode_length * config.start_window))
        if rng.random() < config.attack_probability:
            names = sorted(config.attack_types)
            weights = np.array([config.attack_types[name] for name in names], float)
            self.attack = names[int(rng.choice(len(names), p=weights / weights.sum()))]
            self.known = bool(rng.random() < config.known_threat_probability)
            self.intensity = float(rng.uniform(*config.initial_intensity))
            self.start = int(rng.integers(0, latest_start))
        elif rng.random() < config.benign_burst_probability:
            self.start = int(rng.integers(0, latest_start))
            self.burst_left = int(rng.integers(config.burst_length[0], config.burst_length[1] + 1))
            # Immune memory can wrongly match anomalous-looking benign activity.
            self.known = bool(rng.random() < config.known_threat_false_match_probability)
        self._begin_if_due()
        self._current = self._observe()

    def _begin_if_due(self) -> None:
        if self.step != self.start or self.isolated:
            return
        if self.attack is not None:
            self.active = True
        elif self.burst_left:
            self.bursting = True

    def _jitter(self, value: float) -> float:
        noisy = value + self._rng.normal(0.0, self._config.observation_noise)
        return float(np.clip(noisy, 0.0, 1.0))

    def _observe(self) -> Situation:
        rng = self._rng
        failed = float(rng.uniform(0, 2))
        connections = float(rng.uniform(5, 30))
        events = float(rng.uniform(5, 20))
        score = self._jitter(0.1 + 0.1 * float(rng.random()))
        confidence = self._jitter(0.5 + 0.3 * float(rng.random()))
        severity, label = 0.0, "none"
        if self.active and self.attack is not None:
            level = self.intensity
            weight = self._config.severity_weights[self.attack]
            severity = min(1.0, max(1e-6, level * weight))
            label = self.attack
            extra_failed, extra_connections, extra_events = self._config.attack_signals[self.attack]
            failed += extra_failed * level
            connections += extra_connections * level
            events += extra_events * level
            score = self._jitter(0.3 + 0.65 * level)
            confidence = self._jitter(0.55 + 0.3 * level + (0.1 if self.known else 0.0))
        elif self.isolated:
            failed, connections, events = 0.0, 0.0, float(rng.uniform(0, 1))
            score = self._jitter(0.05)
        elif self.bursting:
            label = "benign_burst"
            connections *= float(rng.uniform(10, 50))
            events *= float(rng.uniform(10, 50))
            score = self._jitter(0.5 + 0.35 * float(rng.random()))  # looks anomalous, is not
            confidence = self._jitter(0.4 + 0.3 * float(rng.random()))
        return Situation(
            anomaly_score=score,
            confidence=confidence,
            known_threat=self.known and (self.active or self.bursting),
            asset_criticality=self.criticality,
            failed_login_rate=failed,
            connection_rate=connections,
            event_rate=events,
            base_pressure=self.base_pressure,
            attack_active=self.active,
            attack_type=label,
            severity=severity,
        )

    def situation(self) -> Situation:
        return self._current

    def respond(self, action: Decision) -> bool:
        stopped = False
        if (
            self.active
            and action in CONTAINMENT
            and self._outcomes.random() < self._config.mitigation_efficacy[action]
        ):
            self.active, self.intensity, stopped = False, 0.0, True
        if action == "isolate":
            self.isolated = True  # the host is cut off: its own activity stops
            self.bursting, self.burst_left = False, 0
        elif action == "block" and self.bursting:
            self.bursting, self.burst_left = False, 0  # the legitimate burst is blocked too
        return stopped

    def advance(self) -> bool:
        self.step += 1
        if self.step >= self._config.episode_length:
            return False
        if self.active:
            self.intensity = min(1.0, self.intensity * self._config.escalation)
        elif self.bursting:
            self.burst_left -= 1
            self.bursting = self.burst_left > 0
        self._begin_if_due()
        self._current = self._observe()
        return True


class SimulatedScenarioSource:
    """Seeded synthetic episodes; the only source whose dynamics react to actions."""

    def __init__(self, config: SimulationConfig | None = None) -> None:
        self.config = config if config is not None else SimulationConfig()

    @property
    def kind(self) -> ScenarioKind:
        """Always ``simulated``."""
        return "simulated"

    def episode(self, rng: np.random.Generator) -> EpisodeWorld:
        """A new simulated episode."""
        return _SimulatedWorld(self.config, rng)


# --------------------------------------------------------------------------- historical


class HistoricalStep(Situation):
    """One labelled step of a recorded episode (for example exported from ADIS)."""

    episode_id: Label
    step: Annotated[StrictInt, Field(ge=0, le=1_000_000)]


class _ReplayedWorld:
    """Replays recorded steps unchanged; a counterfactual mitigation ends the episode."""

    def __init__(
        self,
        steps: Sequence[HistoricalStep],
        efficacy: dict[Decision, float],
        outcomes: np.random.Generator,
    ) -> None:
        self._steps = steps
        self._efficacy = efficacy
        self._outcomes = outcomes
        self._index = 0
        self._stopped = False

    def situation(self) -> Situation:
        return Situation.model_validate(
            self._steps[self._index].model_dump(exclude={"episode_id", "step"})
        )

    def respond(self, action: Decision) -> bool:
        if not self._steps[self._index].attack_active or action not in CONTAINMENT:
            return False
        self._stopped = bool(self._outcomes.random() < self._efficacy[action])
        return self._stopped

    def advance(self) -> bool:
        self._index += 1
        return not self._stopped and self._index < len(self._steps)


class HistoricalScenarioSource:
    """Labelled records grouped into episodes; replay does not react to actions."""

    def __init__(
        self,
        steps: Sequence[HistoricalStep],
        *,
        mitigation_efficacy: dict[Decision, float] | None = None,
    ) -> None:
        self.mitigation_efficacy = SimulationConfig(
            mitigation_efficacy=(
                dict(mitigation_efficacy) if mitigation_efficacy else dict(DEFAULT_EFFICACY)
            )
        ).mitigation_efficacy
        grouped: dict[str, list[HistoricalStep]] = defaultdict(list)
        for step in steps:
            grouped[step.episode_id].append(HistoricalStep.model_validate(step.model_dump()))
        if not grouped:
            raise ValueError("historical replay needs at least one step")
        self.episodes: dict[str, tuple[HistoricalStep, ...]] = {}
        for episode_id in sorted(grouped):
            ordered = sorted(grouped[episode_id], key=lambda item: item.step)
            if [item.step for item in ordered] != list(range(len(ordered))):
                raise ValueError("each historical episode must number its steps 0, 1, 2, ...")
            self.episodes[episode_id] = tuple(ordered)

    @property
    def kind(self) -> ScenarioKind:
        """Always ``historical``."""
        return "historical"

    def episode(self, rng: np.random.Generator) -> EpisodeWorld:
        """A uniformly drawn recorded episode."""
        names = list(self.episodes)
        chosen = names[int(rng.integers(len(names)))]
        return _ReplayedWorld(self.episodes[chosen], self.mitigation_efficacy, rng.spawn(1)[0])


def load_historical_jsonl(path: Path, *, max_steps: int = 1_000_000) -> list[HistoricalStep]:
    """Read labelled steps, one JSON object per line; blank lines are ignored.

    Raises:
        ValueError: A line longer than :data:`MAX_HISTORICAL_LINE`, more than
            ``max_steps`` records, or a line that is not a valid :class:`HistoricalStep`.
    """
    steps: list[HistoricalStep] = []
    with path.open(encoding="utf-8") as handle:
        number = 0
        while line := handle.readline(MAX_HISTORICAL_LINE + 1):
            number += 1
            if len(line) > MAX_HISTORICAL_LINE:
                raise ValueError(f"line {number}: longer than {MAX_HISTORICAL_LINE} characters")
            if not line.strip():
                continue
            if len(steps) >= max_steps:
                raise ValueError(f"more than {max_steps} historical steps")
            try:
                steps.append(HistoricalStep.model_validate(json.loads(line)))
            except ValueError as error:  # JSONDecodeError and ValidationError included
                raise ValueError(f"line {number}: not a valid historical step") from error
    return steps
