"""How much training contamination costs the detectors, and what each cleaning recovers.

A controlled experiment on visible, labelled data (never an independent dataset):

1. **Data.** The entity windows of one network (feature set 5.0) and their labels, from
   the level-3e window pass (:func:`ml.evaluation.level3e.pipeline.windows`), with that
   protocol's periods: TRAIN gives the training windows, CAL the validation windows,
   TEST the measurement.
2. **Contamination.** The clean base is TRAIN's complete windows labelled benign (0), at
   most ``fit_max``. For each rate ``r`` the TRAIN windows labelled malicious (1) are
   added until they are a share ``r`` of the training set (deterministic order). When
   too few exist, the reached rate is reported.
3. **Cleaning** (:data:`METHODS`), label-free like a deployment:
   ``none``; ``rules``, the window rules that raise a level exclude what they fire on
   (:func:`packages.detection_lifecycle.clean.window_safety_rules`); ``entity_cap``, no
   address holds more than ``entity_share`` of the set; ``self_clean``, fit, drop the
   ``trim_share`` most anomalous, fit again, ``rounds`` times; ``all``, the three in
   that order.
4. **Models.** The system's own Isolation Forest and Autoencoder trainers.
5. **Measures on TEST** (threshold-free, so every method is compared alike): ROC AUC of
   malicious against benign windows, overall and per family; recall at a 1 % false
   positive rate on TEST's benign windows; and of the final training set, the share
   still malicious (residual contamination) and the benign windows the cleaning cost.

The labels choose the base and the injected windows only; no cleaning method reads them.
"""

import hashlib
import math
import time
from collections import Counter
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import timedelta
from typing import Any, Final, Literal

import numpy as np
from sklearn.metrics import roc_auc_score

from ml.evaluation.level3e.pipeline import Decided, Windows, cohort
from ml.evaluation.level3e.protocol import LABEL_LOOKBACK, EntityFlows
from ml.training import autoencoder as ae_training
from ml.training import isolation_forest as if_training
from ml.training.split import SplitPlan
from packages.autoencoder.metadata import AEParameters, NormalDataPolicy
from packages.config import Environment, FusionSettings
from packages.detection.model import ForestParameters
from packages.detection_lifecycle.clean import window_safety_rules
from packages.features.window_record import EntityWindowVector
from packages.fusion.danger import DangerPolicy, assess

type Method = Literal["none", "rules", "entity_cap", "self_clean", "all"]
type Family = Literal["isolation_forest", "autoencoder"]
METHODS: Final[tuple[Method, ...]] = ("none", "rules", "entity_cap", "self_clean", "all")
FAMILIES: Final[tuple[Family, ...]] = ("isolation_forest", "autoencoder")
FPR: Final = 0.01
MODEL_VERSION: Final = "contamination"


@dataclass(frozen=True, slots=True)
class Settings:
    """The experiment's numbers (recorded in its report)."""

    rates: tuple[float, ...] = (0.0, 0.01, 0.05, 0.2, 0.5)
    fit_max: int = 20_000
    entity_share: float = 0.02
    trim_share: float = 0.02
    rounds: int = 2
    cohort_max: int = 100
    min_family_windows: int = 30
    """Families with fewer TEST windows get no AUC of their own."""


@dataclass(slots=True)
class Pools:
    """The windows the experiment draws from."""

    benign: list[EntityWindowVector]
    malicious: list[EntityWindowVector]
    validation: list[EntityWindowVector]
    test: list[tuple[EntityWindowVector, int, str]]
    """TEST windows labelled 0 or 1, with the family of a malicious one."""
    report: dict[str, Any] = field(default_factory=dict)


def _order(vector: EntityWindowVector) -> str:
    return hashlib.sha256(str(vector.id).encode()).hexdigest()


def family_of(flows: EntityFlows, item: Decided) -> str:
    """The most frequent family among the address's malicious flows labelling ``item``."""
    end = item.vector.window_end.timestamp()
    since = end - LABEL_LOOKBACK.total_seconds()
    chosen = Counter(
        str(family)
        for at, label, family in zip(flows.times, flows.labels, flows.families, strict=True)
        if label == 1 and since < at <= end
    )
    return chosen.most_common(1)[0][0] if chosen else "unknown"


def pools(kept: Windows, settings: Settings) -> Pools:
    """TRAIN's benign and malicious windows, CAL's validation windows and TEST's labelled ones.

    Raises:
        ValueError: The network has no periods (a ``PERIOD_TOO_SMALL`` refusal).
    """
    if kept.periods is None:
        raise ValueError("the network has no periods")
    complete = [item for item in kept.decisions if item.complete]
    benign = sorted(
        (item.vector for item in complete if item.phase == "train" and item.label == 0),
        key=_order,
    )[: settings.fit_max]
    malicious = sorted(
        (item.vector for item in complete if item.phase == "train" and item.label == 1),
        key=_order,
    )
    validation = [item.vector for item in complete if item.phase == "cal"]
    test = [
        (
            item.vector,
            item.label,
            family_of(kept.flows[item.vector.host_id], item) if item.label == 1 else "benign",
        )
        for item in complete
        if item.phase == "test" and item.label in (0, 1)
    ]
    report = {
        "train_benign": len(benign),
        "train_malicious_available": len(malicious),
        "validation": len(validation),
        "test_benign": sum(label == 0 for _, label, _ in test),
        "test_malicious": sum(label == 1 for _, label, _ in test),
        "test_families": dict(Counter(family for _, label, family in test if label == 1)),
    }
    return Pools(benign, malicious, validation, test, report)


def contaminate(
    benign: Sequence[EntityWindowVector], malicious: Sequence[EntityWindowVector], rate: float
) -> tuple[list[EntityWindowVector], int]:
    """``benign`` plus malicious windows to a share ``rate`` (fewer when too few exist)."""
    wanted = 0 if rate <= 0 else math.ceil(rate / (1 - rate) * len(benign))
    added = list(malicious[:wanted])
    return [*benign, *added], len(added)


def by_rules(rows: Sequence[EntityWindowVector], danger: DangerPolicy) -> list[EntityWindowVector]:
    """The windows no level-raising window rule fires on."""
    return [row for row in rows if not assess(danger, row.features).signals]


def by_entity_cap(rows: Sequence[EntityWindowVector], share: float) -> list[EntityWindowVector]:
    """At most ``share`` of the set (at least one window) per address, in a fixed order."""
    limit = max(1, math.floor(share * len(rows)))
    kept: list[EntityWindowVector] = []
    counts: Counter[str] = Counter()
    for row in sorted(rows, key=_order):
        if counts[row.host_id] < limit:
            counts[row.host_id] += 1
            kept.append(row)
    return kept


Scorer = Callable[[Sequence[EntityWindowVector]], list[float]]


@dataclass(slots=True)
class Trainer:
    """Fits one family with the system's trainer; returns a scorer of windows."""

    family: Family
    validation: list[EntityWindowVector]
    test: list[EntityWindowVector]
    settings: Settings

    def fit(self, rows: Sequence[EntityWindowVector]) -> Scorer:
        """Train on ``rows`` (TRAIN); CAL validates, TEST is the trainer's own test split."""
        train = sorted(rows, key=lambda row: (row.window_end, str(row.id)))
        first = train[0].window_end
        last = max(row.known_at for row in train)
        start_validation = min(row.window_end for row in self.validation)
        start_test = min(row.window_end for row in self.test)
        embargo = max(
            300.0,
            min(
                (start_validation - last).total_seconds(),
                (start_test - max(row.known_at for row in self.validation)).total_seconds(),
            )
            - 1,
        )
        plan = SplitPlan(
            since=first,
            train_until=last + timedelta(seconds=1),
            validation_until=max(row.known_at for row in self.validation) + timedelta(seconds=1),
            test_until=max(row.known_at for row in self.test) + timedelta(seconds=1),
            embargo_seconds=embargo,
            require_calendar_coverage=False,
        )
        records = [*train, *self.validation, *self.test]
        if self.family == "isolation_forest":
            forest = if_training.train(
                records, plan=plan, model_version=MODEL_VERSION, parameters=ForestParameters()
            ).model
            return lambda batch: [score.anomaly_score for score in forest.score_many(batch)]
        model = ae_training.train(
            records,
            plan=plan,
            model_version=MODEL_VERSION,
            normal_policy=NormalDataPolicy(
                mode="reviewed_normal",
                reason="contamination experiment",
                host_ids=cohort(train, self.settings.cohort_max),
            ),
            parameters=AEParameters(),
        ).model
        return lambda batch: [score.anomaly_score for score in model.score_many(batch)]


def self_clean(
    rows: Sequence[EntityWindowVector], trainer: Trainer, settings: Settings
) -> tuple[list[EntityWindowVector], Scorer]:
    """Fit, drop the ``trim_share`` highest scored, ``rounds`` times; the last fit's scorer."""
    current = list(rows)
    scorer = trainer.fit(current)
    for _ in range(settings.rounds):
        scores = scorer(current)
        keep = len(current) - math.floor(settings.trim_share * len(current))
        ranked = sorted(range(len(current)), key=lambda index: scores[index])
        current = [current[index] for index in sorted(ranked[:keep])]
        scorer = trainer.fit(current)
    return current, scorer


def measure(
    scores: Sequence[float], test: Sequence[tuple[Any, int, str]], minimum: int
) -> dict[str, Any]:
    """ROC AUC overall and per family, and recall at a 1 % false positive rate."""
    labels = np.asarray([label for _, label, _ in test])
    values = np.asarray(scores, dtype=np.float64)
    benign = values[labels == 0]
    if len(benign) == 0 or not (labels == 1).any():
        return {"auc": None, "recall_at_1pct_fpr": None, "families": {}}
    threshold = float(np.quantile(benign, 1 - FPR))
    malicious = values[labels == 1]
    families: dict[str, Any] = {}
    names = [family for _, label, family in test]
    for family in sorted({name for name, label in zip(names, labels, strict=True) if label == 1}):
        chosen = np.asarray([name == family for name in names]) & (labels == 1)
        if chosen.sum() < minimum:
            families[family] = {"windows": int(chosen.sum()), "auc": None}
            continue
        mask = chosen | (labels == 0)
        families[family] = {
            "windows": int(chosen.sum()),
            "auc": float(roc_auc_score(labels[mask], values[mask])),
            "recall_at_1pct_fpr": float((values[chosen] > threshold).mean()),
        }
    return {
        "auc": float(roc_auc_score(labels, values)),
        "recall_at_1pct_fpr": float((malicious > threshold).mean()),
        "families": families,
    }


def clean(
    method: Method, rows: Sequence[EntityWindowVector], trainer: Trainer, settings: Settings
) -> tuple[list[EntityWindowVector], Scorer]:
    """The training set after ``method`` and the scorer fitted on it."""
    danger = window_safety_rules(
        FusionSettings.model_validate(
            {
                "app_env": Environment.TEST,
                "fusion_algorithm": "weighted-mean-v7",
                "fusion_input": "windows",
            }
        )
    )
    current = list(rows)
    if method in ("rules", "all"):
        current = by_rules(current, danger)
    if method in ("entity_cap", "all"):
        current = by_entity_cap(current, settings.entity_share)
    if method in ("self_clean", "all"):
        return self_clean(current, trainer, settings)
    return current, trainer.fit(current)


def run(
    data: Pools,
    settings: Settings,
    *,
    families: Sequence[Family] = FAMILIES,
    methods: Sequence[Method] = METHODS,
    progress: Callable[[Mapping[str, Any]], None] = lambda row: None,
) -> dict[str, Any]:
    """Every rate x method x family (see the module documentation)."""
    if not data.benign or not data.validation or not data.test:
        raise ValueError("TRAIN benign, CAL and TEST windows are all needed")
    malicious_ids = {row.id for row in data.malicious}
    test_vectors = [vector for vector, _, _ in data.test]
    rows: list[dict[str, Any]] = []
    for rate in settings.rates:
        mixed, added = contaminate(data.benign, data.malicious, rate)
        for family in families:
            trainer = Trainer(family, data.validation, test_vectors, settings)
            for method in methods:
                started = time.perf_counter()
                kept, scorer = clean(method, mixed, trainer, settings)
                left = sum(row.id in malicious_ids for row in kept)
                row = {
                    "rate": rate,
                    "reached_rate": added / len(mixed) if mixed else 0.0,
                    "family": family,
                    "method": method,
                    "fit_windows": len(kept),
                    "residual_malicious": left,
                    "residual_rate": left / len(kept) if kept else None,
                    "benign_removed": len(data.benign) - (len(kept) - left),
                    **measure(scorer(test_vectors), data.test, settings.min_family_windows),
                    "seconds": round(time.perf_counter() - started, 1),
                }
                rows.append(row)
                progress(row)
    return {"pools": data.report, "settings": _settings(settings), "results": rows}


def _settings(settings: Settings) -> dict[str, Any]:
    return {name: getattr(settings, name) for name in settings.__dataclass_fields__}
