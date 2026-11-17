"""Immutable policy snapshot and content-addressed behavioral revision."""

import hashlib
import json
import math
from typing import Annotated, Literal, Self

from pydantic import BaseModel, ConfigDict, Field, model_validator

from packages.config import FusionSettings
from packages.fusion.corroboration import CorroborationSettings
from packages.fusion.danger import DangerPolicy
from packages.fusion.levels import LevelPolicy
from packages.fusion.network import NetworkPolicy
from packages.fusion.novelty import NoveltyBaseline, NoveltyPolicy

DetectorName = Literal["isolation_forest", "autoencoder", "statistical"]
DETECTORS: tuple[DetectorName, ...] = ("isolation_forest", "autoencoder", "statistical")
Score = Annotated[float, Field(strict=True, ge=0, le=1, allow_inf_nan=False)]


FusionAlgorithm = Literal[
    "weighted-mean-v1",
    "weighted-mean-v2",
    "weighted-mean-v3",
    "weighted-mean-v4",
    "weighted-mean-v5",
    "weighted-mean-v6",
    "weighted-mean-v7",
]
"""``v1``: strict mode refuses any missing detector, including statistical warm-up.
``v2``: statistical warm-up is an expected abstention in every mode; strict mode refuses
only genuine detector failures. ``v3``: the ``v2`` score plus a detection level under
dynamic thresholds (:mod:`packages.fusion.levels`). ``v4`` (default): ``v3`` plus danger
escalation, final ``max(S, danger)`` (:mod:`packages.fusion.danger`). ``v5`` (opt-in):
``v4`` plus novelty against a clean baseline, final ``max(S, danger, novelty)``
(:mod:`packages.fusion.novelty`). ``v6`` (opt-in): per-network decisions with the
network's own detector bundle and modes (:mod:`packages.fusion.network`). ``v7`` (opt-in,
Step 2.21): the ``v6`` decision, then corroboration and accumulated risk of the entity
(:mod:`packages.fusion.corroboration`). Stored evidence of every earlier algorithm keeps its
own rules; ``v1``/``v2`` have no level."""

LEVELLED_ALGORITHMS: frozenset[FusionAlgorithm] = frozenset(
    {
        "weighted-mean-v3",
        "weighted-mean-v4",
        "weighted-mean-v5",
        "weighted-mean-v6",
        "weighted-mean-v7",
    }
)
"""Algorithms whose results carry a detection level and its evidence."""

DANGER_ALGORITHMS: frozenset[FusionAlgorithm] = frozenset(
    {"weighted-mean-v4", "weighted-mean-v5", "weighted-mean-v6", "weighted-mean-v7"}
)
"""Algorithms whose final score includes danger escalation."""

NOVELTY_ALGORITHMS: frozenset[FusionAlgorithm] = frozenset({"weighted-mean-v5"})
"""Algorithms whose policy pins one novelty baseline (``v6`` takes it from the bundle)."""

NETWORK_ALGORITHMS: frozenset[FusionAlgorithm] = frozenset({"weighted-mean-v6", "weighted-mean-v7"})
"""Algorithms that decide per network with its bundle and mode."""

CORROBORATION_ALGORITHMS: frozenset[FusionAlgorithm] = frozenset({"weighted-mean-v7"})
"""Algorithms whose published level is corroborated and raised by accumulated risk."""


class FusionPolicy(BaseModel):
    """All scoring/degradation/reason behavior participates in the fusion version."""

    model_config = ConfigDict(frozen=True, extra="forbid")
    algorithm: FusionAlgorithm = "weighted-mean-v3"
    revision: Annotated[str, Field(pattern=r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")]
    weights: dict[DetectorName, Score]
    mode: Literal["strict", "degraded"]
    high_score: Annotated[float, Field(strict=True, gt=0, le=1, allow_inf_nan=False)]
    levels: LevelPolicy | None = None
    danger: DangerPolicy | None = None
    novelty: NoveltyPolicy | None = None
    network: NetworkPolicy | None = None
    corroboration: CorroborationSettings | None = None

    @model_validator(mode="after")
    def _weights(self) -> Self:
        if set(self.weights) != set(DETECTORS) or not math.isclose(
            math.fsum(self.weights.values()), 1.0, rel_tol=0, abs_tol=1e-9
        ):
            raise ValueError("fusion requires three nonnegative weights summing to one")
        if (self.levels is not None) != self.levelled:
            raise ValueError("exactly the levelled algorithms carry a level policy")
        if (self.danger is not None) != (self.algorithm in DANGER_ALGORITHMS):
            raise ValueError("exactly the danger algorithms carry a danger policy")
        if self.danger is not None and self.levels is not None:
            base = self.levels.base
            if (self.danger.medium, self.danger.high, self.danger.critical) != (
                base.medium,
                base.high,
                base.critical,
            ):
                raise ValueError("danger scores must map onto the base level starts")
        if (self.novelty is not None) != (self.algorithm in NOVELTY_ALGORITHMS):
            raise ValueError("exactly the novelty algorithms carry a novelty policy")
        if (self.network is not None) != (self.algorithm in NETWORK_ALGORITHMS):
            raise ValueError("exactly the network algorithms carry a network policy")
        if (self.corroboration is not None) != (self.algorithm in CORROBORATION_ALGORITHMS):
            raise ValueError("exactly the corroboration algorithms carry a corroboration policy")
        if self.novelty is not None and self.levels is not None:
            base = self.levels.base
            if (self.novelty.medium, self.novelty.high, self.novelty.critical) != (
                base.medium,
                base.high,
                base.critical,
            ):
                raise ValueError("novelty scores must map onto the base level starts")
        return self

    @property
    def levelled(self) -> bool:
        """Whether results under this policy carry a detection level."""
        return self.algorithm in LEVELLED_ALGORITHMS

    @property
    def version(self) -> str:
        """Revision plus full SHA-256 of scoring semantics, independent of worker settings.

        A policy without levels hashes exactly as before levels existed, and one without
        danger rules or novelty as before they existed, so every stored version of an
        earlier algorithm still matches its policy.
        """
        excluded = {
            name
            for name, value in (
                ("levels", self.levels),
                ("danger", self.danger),
                ("novelty", self.novelty),
                ("network", self.network),
                ("corroboration", self.corroboration),
            )
            if value is None
        }
        dumped = self.model_dump(mode="json", exclude=excluded or None)
        digest = hashlib.sha256(
            json.dumps(dumped, sort_keys=True, separators=(",", ":")).encode()
        ).hexdigest()
        return f"{self.revision}:{digest}"

    @classmethod
    def from_settings(
        cls, settings: FusionSettings, *, novelty_baseline: NoveltyBaseline | None = None
    ) -> "FusionPolicy":
        """Copy central configuration into the persisted pure policy contract.

        ``weighted-mean-v5`` needs the loaded ``novelty_baseline`` (its thresholds and
        SHA-256 enter the policy); other algorithms must not receive one. A worker of
        entity windows (``FUSION_INPUT=windows``) takes the feature set 5.0 danger rules,
        so its policy, and its version, differ from the per-event worker's.
        """
        novel = settings.fusion_algorithm in NOVELTY_ALGORITHMS
        if novel != (novelty_baseline is not None):
            raise ValueError("exactly weighted-mean-v5 runs with a novelty baseline")
        novelty = (
            None
            if novelty_baseline is None
            else NoveltyPolicy.of(
                novelty_baseline,
                medium=settings.detection_level_medium,
                high=settings.detection_level_high,
                critical=settings.detection_level_critical,
            )
        )
        levelled = settings.fusion_algorithm in LEVELLED_ALGORITHMS
        levels = LevelPolicy.from_settings(settings) if levelled else None
        danger = (
            DangerPolicy(
                rules=settings.fusion_window_danger_rules
                if settings.fusion_input == "windows"
                else settings.fusion_danger_rules,
                medium=settings.detection_level_medium,
                high=settings.detection_level_high,
                critical=settings.detection_level_critical,
            )
            if settings.fusion_algorithm in DANGER_ALGORITHMS
            else None
        )
        network = (
            NetworkPolicy(
                critical_gate=settings.fusion_critical_gate,
                surge_max_level=settings.fusion_surge_max_level,
            )
            if settings.fusion_algorithm in NETWORK_ALGORITHMS
            else None
        )
        corroboration = (
            CorroborationSettings(
                k=settings.fusion_corroboration_k,
                n=settings.fusion_corroboration_n,
                half_life_hours=settings.fusion_risk_half_life_hours,
                class_cap=settings.fusion_risk_class_cap,
                risk_medium=settings.fusion_risk_medium,
                risk_high=settings.fusion_risk_high,
                risk_scale_max=settings.fusion_risk_scale_max,
                history_limit=settings.fusion_corroboration_history,
            )
            if settings.fusion_algorithm in CORROBORATION_ALGORITHMS
            else None
        )
        return cls(
            algorithm=settings.fusion_algorithm,
            revision=settings.fusion_policy_revision,
            weights={
                "isolation_forest": settings.fusion_if_weight,
                "autoencoder": settings.fusion_ae_weight,
                "statistical": settings.fusion_stat_weight,
            },
            mode=settings.fusion_mode,
            high_score=settings.fusion_high_score,
            levels=levels,
            danger=danger,
            novelty=novelty,
            network=network,
            corroboration=corroboration,
        )
