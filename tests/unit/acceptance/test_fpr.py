"""The weighted FPR estimate on a population of known truth (plan 2.16-c, review item 20)."""

import random

import numpy as np
import pytest

from ml.evaluation.acceptance.fpr import Unit, draw, estimate, raw_fpr, weighted_fpr

QUIET_PROBABILITY = 0.01


def population(seed: int) -> tuple[list[Unit], float]:
    """30 days x 24 hours of 300 windows each; 1% alerted, of which 60% benign."""
    rng = random.Random(seed)
    units: list[Unit] = []
    for day in range(30):
        for hour in range(24):
            for index in range(300):
                alerted = rng.random() < 0.01
                benign = rng.random() < (0.6 if alerted else 0.999)
                units.append(
                    Unit(
                        unit_id=f"{day}/{hour}/{index}",
                        stratum=f"{'alerted' if alerted else 'quiet'}/{hour}",
                        block=str(day),
                        alerted=alerted,
                        probability=1.0 if alerted else QUIET_PROBABILITY,
                        verdict="benign" if benign else "malicious",
                    )
                )
    clean = [unit for unit in units if unit.verdict == "benign"]
    truth = sum(unit.alerted for unit in clean) / len(clean)
    return units, truth


def sample(units: list[Unit], seed: str) -> list[Unit]:
    by_stratum: dict[str, list[str]] = {}
    lookup = {unit.unit_id: unit for unit in units}
    for unit in units:
        by_stratum.setdefault(unit.stratum, []).append(unit.unit_id)
    chosen = draw(
        by_stratum,
        {
            stratum: 1.0 if stratum.startswith("alerted") else QUIET_PROBABILITY
            for stratum in by_stratum
        },
        seed=seed,
    )
    return [lookup[unit] for units_ in chosen.values() for unit in units_]


def test_the_draw_is_reproducible_and_near_its_probability() -> None:
    population_ = {"s": [str(index) for index in range(100_000)]}
    first = draw(population_, {"s": 0.01}, seed="annex-e")
    assert first == draw(population_, {"s": 0.01}, seed="annex-e")
    assert 850 < len(first["s"]) < 1_150


def test_the_weighted_estimate_is_unbiased_and_the_raw_count_is_not() -> None:
    units, truth = population(1)
    weighted, raw = [], []
    for seed in range(40):
        drawn = sample(units, f"seed-{seed}")
        weighted.append(weighted_fpr(drawn, undetermined="benign"))
        raw.append(raw_fpr(drawn))
    assert np.mean(weighted) == pytest.approx(truth, rel=0.08)
    assert np.mean(raw) > 5 * truth  # the alerted units are overweighted 100-fold


def test_the_interval_covers_the_truth_about_95_percent_of_the_time() -> None:
    units, truth = population(2)
    covered = 0
    runs = 60
    for seed in range(runs):
        result = estimate(sample(units, f"cover-{seed}"), resamples=300, seed=seed)
        low, high = result.benign_interval
        covered += low <= truth <= high
    assert 0.85 <= covered / runs <= 1.0


def test_undetermined_reviews_give_two_bounds() -> None:
    units = [
        Unit("a", "alerted", "1", True, 1.0, "undetermined"),
        Unit("b", "alerted", "1", True, 1.0, "benign"),
        Unit("c", "quiet", "1", False, 0.5, "benign"),
    ]
    assert weighted_fpr(units, undetermined="benign") > weighted_fpr(
        units, undetermined="malicious"
    )
