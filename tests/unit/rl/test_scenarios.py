"""Scenario sources: validated situations, a reactive simulator and a non-reactive replay."""

import json
import math
from pathlib import Path
from typing import Any, Final

import numpy as np
import pytest
from pydantic import ValidationError

from ml.rl import HistoricalScenarioSource, SimulationConfig, Situation, load_historical_jsonl
from ml.rl.scenarios import MAX_HISTORICAL_LINE, EpisodeWorld
from packages.response import Decision
from tests.unit.rl.support import (
    ATTACK,
    BENIGN,
    always_attacking,
    certain,
    recorded,
    replay,
    simulation,
    situation,
)


def play(world: EpisodeWorld, actions: list[Decision]) -> list[Situation]:
    """The situations seen while taking ``actions`` (the last one repeats to the end)."""
    seen = [world.situation()]
    index = 0
    while True:
        world.respond(actions[min(index, len(actions) - 1)])
        index += 1
        if not world.advance():
            return seen
        seen.append(world.situation())


# ----------------------------------------------------------------------------- situations


def test_situation_ground_truth_must_be_consistent() -> None:
    assert situation().attack_active is False
    assert Situation(**ATTACK).severity == 0.5

    with pytest.raises(ValidationError, match="exactly when its severity is positive"):
        situation(attack_active=True, attack_type="brute_force")
    with pytest.raises(ValidationError, match="exactly when its severity is positive"):
        situation(severity=0.2)
    with pytest.raises(ValidationError, match="labelled none or benign_burst"):
        situation(attack_type="brute_force")
    with pytest.raises(ValidationError, match="name the attack type"):
        Situation(**{**ATTACK, "attack_type": "benign_burst"})


INVALID_FIELDS: Final[dict[str, Any]] = {
    "anomaly_score": 1.5,
    "confidence": -0.1,
    "known_threat": "yes",
    "asset_criticality": "extreme",
    "failed_login_rate": -1.0,
    "connection_rate": math.inf,
    "event_rate": math.nan,
    "base_pressure": 2.0,
    "attack_type": "Brute Force",
    "severity": True,
}


@pytest.mark.parametrize("field", sorted(INVALID_FIELDS))
def test_situation_rejects_invalid_values(field: str) -> None:
    with pytest.raises(ValidationError):
        situation(**{field: INVALID_FIELDS[field]})


def test_situation_rejects_unknown_fields() -> None:
    with pytest.raises(ValidationError, match="Extra inputs"):
        situation(host_ip="10.0.0.1")


# ---------------------------------------------------------------------- simulation config


INVALID_SIMULATIONS: Final[dict[str, tuple[dict[str, Any], str]]] = {
    "efficacy missing": ({"mitigation_efficacy": {"block": 1.0}}, "cover every action"),
    "alert mitigates": ({"mitigation_efficacy": certain(alert=0.5)}, "only containment"),
    "efficacy above one": ({"mitigation_efficacy": certain(block=1.5)}, "less than or equal"),
    "criticality missing": (
        {"criticality_distribution": {"low": 1.0, "medium": 1.0, "high": 1.0}},
        "every level",
    ),
    "criticality without mass": (
        {"criticality_distribution": {"low": 0.0, "medium": 0.0, "high": 0.0, "critical": 0.0}},
        "some mass",
    ),
    "reversed intensity": ({"initial_intensity": (0.6, 0.2)}, r"\(low, high\)"),
    "reversed pressure": ({"base_pressure": (0.3, 0.1)}, r"\(low, high\)"),
    "reversed burst": ({"burst_length": (5, 2)}, r"\(low, high\)"),
    "no attack types": ({"attack_types": {}}, "at least 1"),
    "unknown attack type": ({"attack_types": {"ransomware": 1.0}}, "brute_force"),
    "short episode": ({"episode_length": 1}, "greater than or equal to 2"),
    "boolean probability": ({"attack_probability": True}, "valid number"),
    "unknown field": ({"target_host": "10.0.0.1"}, "Extra inputs"),
    "signals missing a type": (
        {"attack_signals": {"brute_force": (1.0, 1.0, 1.0)}},
        "cover every attack type",
    ),
    "zero severity": (
        {"severity_weights": {"brute_force": 0.0, "port_scan": 0.5, "exfiltration": 0.5}},
        "positive severity",
    ),
}


@pytest.mark.parametrize("case", sorted(INVALID_SIMULATIONS))
def test_invalid_simulation_config_is_refused(case: str) -> None:
    fields, message = INVALID_SIMULATIONS[case]

    with pytest.raises(ValidationError, match=message):
        SimulationConfig(**fields)


# ------------------------------------------------------------------------------ simulator


def test_simulation_is_reproducible_from_its_seed() -> None:
    source = simulation()
    actions: list[Decision] = ["monitor", "alert", "rate_limit", "no_action"]

    first = play(source.episode(np.random.default_rng(4)), actions)
    second = play(source.episode(np.random.default_rng(4)), actions)
    other = play(source.episode(np.random.default_rng(5)), actions)

    assert first == second
    assert first != other


def test_simulation_is_labelled_consistently() -> None:
    source = simulation()
    labels: set[str] = set()
    for seed in range(60):
        for step in play(source.episode(np.random.default_rng(seed)), ["no_action"]):
            labels.add(step.attack_type)
            assert step.attack_active == (step.attack_type not in {"none", "benign_burst"})
            # Immune memory matches attacks, and wrongly some benign bursts; never quiet steps.
            assert step.known_threat <= (step.attack_type != "none")

    assert labels == {"none", "benign_burst", "brute_force", "port_scan", "exfiltration"}


def test_known_threat_is_not_a_label_proxy() -> None:
    """ADIS-P3-006: memory recognition misses attacks and wrongly matches benign bursts."""
    source = simulation()
    counts = {"attack": [0, 0], "benign": [0, 0]}  # [known, not known]
    for seed in range(400):
        for step in play(source.episode(np.random.default_rng(seed)), ["no_action"]):
            if step.attack_type == "none":
                continue
            kind = "attack" if step.attack_active else "benign"
            counts[kind][0 if step.known_threat else 1] += 1

    assert counts["attack"][0] > 0
    assert counts["attack"][1] > 0  # missed attacks
    assert counts["benign"][0] > 0  # false matches on benign bursts


def test_false_matches_follow_the_configuration() -> None:
    never = simulation(
        attack_probability=0.0,
        benign_burst_probability=1.0,
        known_threat_false_match_probability=0.0,
    )
    always = simulation(
        attack_probability=0.0,
        benign_burst_probability=1.0,
        known_threat_false_match_probability=1.0,
    )

    for seed in range(20):
        quiet = play(never.episode(np.random.default_rng(seed)), ["no_action"])
        matched = play(always.episode(np.random.default_rng(seed)), ["no_action"])
        assert not any(step.known_threat for step in quiet)
        assert all(step.known_threat == (step.attack_type == "benign_burst") for step in matched)


def test_attack_signals_follow_the_configuration() -> None:
    loud = always_attacking(
        attack_types={"exfiltration": 1.0},
        attack_signals={"exfiltration": (0.0, 0.0, 5000.0)},
        severity_weights={"exfiltration": 0.5},
    )
    step = loud.episode(np.random.default_rng(1)).situation()

    assert step.event_rate > 5000 * 0.2  # intensity is at least 0.2
    assert step.severity <= 0.5


def test_unanswered_attack_escalates_until_the_episode_ends() -> None:
    world = always_attacking(episode_length=12).episode(np.random.default_rng(1))

    steps = play(world, ["alert"])

    assert len(steps) == 12
    assert all(step.attack_active for step in steps)
    severities = [step.severity for step in steps]
    assert severities == sorted(severities)
    assert severities[-1] > severities[0]


def test_successful_containment_stops_the_attack_for_good() -> None:
    world = always_attacking(mitigation_efficacy=certain(rate_limit=1.0)).episode(
        np.random.default_rng(2)
    )

    assert world.situation().attack_active
    assert world.respond("rate_limit") is True
    steps = play(world, ["no_action"])

    assert not any(step.attack_active for step in steps[1:])
    assert all(step.severity == 0 for step in steps[1:])


def test_failed_containment_leaves_the_attack_running() -> None:
    world = always_attacking(mitigation_efficacy=certain(block=0.0)).episode(
        np.random.default_rng(3)
    )

    assert world.respond("block") is False
    assert world.advance()
    assert world.situation().attack_active


@pytest.mark.parametrize("action", ["no_action", "monitor", "alert"])
def test_only_containment_stops_an_attack(action: Decision) -> None:
    world = always_attacking().episode(np.random.default_rng(3))

    assert all(step.attack_active for step in play(world, [action]))


def test_isolation_silences_the_host() -> None:
    world = always_attacking(mitigation_efficacy=certain(isolate=1.0)).episode(
        np.random.default_rng(6)
    )

    assert world.respond("isolate") is True
    steps = play(world, ["no_action"])[1:]

    assert all(step.failed_login_rate == step.connection_rate == 0 for step in steps)
    assert all(step.event_rate <= 1 for step in steps)
    assert not any(step.attack_active for step in steps)


def test_isolating_before_an_attack_prevents_it() -> None:
    source = simulation(attack_probability=1.0, start_window=1.0, episode_length=20)
    checked = 0
    for seed in range(20):
        world = source.episode(np.random.default_rng(seed))
        if world.situation().attack_active:
            continue
        checked += 1
        assert not any(step.attack_active for step in play(world, ["isolate"]))
        unisolated = source.episode(np.random.default_rng(seed))
        assert any(step.attack_active for step in play(unisolated, ["no_action"]))

    assert checked >= 10


def test_benign_bursts_look_anomalous_but_are_not_attacks() -> None:
    source = simulation(attack_probability=0.0, benign_burst_probability=1.0, start_window=0.0)
    world = source.episode(np.random.default_rng(8))

    steps = play(world, ["no_action"])
    bursts = [step for step in steps if step.attack_type == "benign_burst"]

    assert bursts
    assert not any(step.attack_active for step in steps)
    assert min(step.anomaly_score for step in bursts) > max(
        step.anomaly_score for step in steps if step.attack_type == "none"
    )


def test_blocking_a_benign_burst_ends_it() -> None:
    source = simulation(
        attack_probability=0.0,
        benign_burst_probability=1.0,
        start_window=0.0,
        burst_length=(8, 8),
    )
    world = source.episode(np.random.default_rng(9))

    assert world.situation().attack_type == "benign_burst"
    assert world.respond("block") is False
    assert world.advance()
    assert world.situation().attack_type == "none"


def test_action_outcomes_do_not_change_the_scenario_draws() -> None:
    """The mitigation dice come from a separate generator.

    A containment that always fails still rolls the dice; the telemetry that follows
    must be exactly what the same episode shows when nobody rolls them.
    """
    source = always_attacking(mitigation_efficacy=certain(rate_limit=0.0), observation_noise=0.05)
    for seed in range(5):
        tried = play(source.episode(np.random.default_rng(seed)), ["rate_limit"])
        watched = play(source.episode(np.random.default_rng(seed)), ["alert"])

        assert tried == watched
        assert all(step.attack_active for step in tried)


def test_simulated_criticality_follows_the_distribution() -> None:
    source = simulation(
        criticality_distribution={"low": 0.0, "medium": 0.0, "high": 0.0, "critical": 1.0}
    )

    assert {
        source.episode(np.random.default_rng(seed)).situation().asset_criticality
        for seed in range(20)
    } == {"critical"}


# ------------------------------------------------------------------------ historical data


def test_replay_returns_the_recording_whatever_the_actions() -> None:
    steps = [BENIGN, ATTACK, {**ATTACK, "severity": 0.8}, BENIGN]
    source = replay(*steps, efficacy=certain(block=0.0))

    options: list[list[Decision]] = [["no_action"], ["block"], ["isolate", "alert"]]
    for actions in options:
        seen = play(source.episode(np.random.default_rng(0)), actions)
        assert seen == [Situation(**step) for step in steps]


def test_counterfactual_mitigation_ends_the_replay() -> None:
    source = replay(BENIGN, ATTACK, ATTACK, BENIGN, efficacy=certain(block=1.0))
    world = source.episode(np.random.default_rng(0))

    assert world.respond("block") is False  # benign step: nothing to stop
    assert world.advance()
    assert world.respond("block") is True
    assert not world.advance()


def test_replay_groups_and_orders_episodes() -> None:
    steps = [
        *recorded(ATTACK, BENIGN, episode_id="b"),
        *reversed(recorded(BENIGN, ATTACK, BENIGN, episode_id="a")),
    ]
    source = HistoricalScenarioSource(steps)

    assert list(source.episodes) == ["a", "b"]
    assert [step.step for step in source.episodes["a"]] == [0, 1, 2]
    assert source.kind == "historical"
    drawn = {
        len(play(source.episode(np.random.default_rng(seed)), ["monitor"])) for seed in range(20)
    }
    assert drawn == {2, 3}


def test_replay_needs_complete_episodes() -> None:
    with pytest.raises(ValueError, match="at least one step"):
        HistoricalScenarioSource([])
    gap = recorded(BENIGN, BENIGN, BENIGN)
    with pytest.raises(ValueError, match=r"0, 1, 2"):
        HistoricalScenarioSource([gap[0], gap[2]])
    with pytest.raises(ValueError, match=r"0, 1, 2"):
        HistoricalScenarioSource([gap[0], gap[0]])


def test_replay_validates_its_efficacy() -> None:
    with pytest.raises(ValidationError, match="only containment"):
        replay(BENIGN, efficacy=certain(monitor=0.2))


def test_jsonl_loader(tmp_path: Path) -> None:
    lines = [json.dumps(step.model_dump()) for step in recorded(BENIGN, ATTACK)]
    path = tmp_path / "episodes.jsonl"
    path.write_text(f"{lines[0]}\n\n{lines[1]}\n", encoding="utf-8")

    steps = load_historical_jsonl(path)

    assert [step.attack_active for step in steps] == [False, True]
    assert HistoricalScenarioSource(steps).episodes["ep"] == tuple(steps)


@pytest.mark.parametrize(
    ("content", "message"),
    [
        ("{not json}\n", "line 1: not a valid historical step"),
        ("[1, 2]\n", "line 1: not a valid historical step"),
        (json.dumps({**BENIGN, "episode_id": "ep"}) + "\n", "line 1"),
        ("\n" + json.dumps({**BENIGN, "episode_id": "ep", "step": -1}) + "\n", "line 2"),
        (json.dumps({**BENIGN, "episode_id": "ep", "step": 0, "x": 1}) + "\n", "line 1"),
        ("x" * (MAX_HISTORICAL_LINE + 5) + "\n", f"longer than {MAX_HISTORICAL_LINE}"),
    ],
)
def test_jsonl_loader_rejects_bad_lines(tmp_path: Path, content: str, message: str) -> None:
    path = tmp_path / "bad.jsonl"
    path.write_text(content, encoding="utf-8")

    with pytest.raises(ValueError, match=message):
        load_historical_jsonl(path)


def test_jsonl_loader_limits_the_number_of_steps(tmp_path: Path) -> None:
    lines = [json.dumps(step.model_dump()) for step in recorded(BENIGN, BENIGN, BENIGN)]
    path = tmp_path / "many.jsonl"
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")

    assert len(load_historical_jsonl(path, max_steps=3)) == 3
    with pytest.raises(ValueError, match="more than 2"):
        load_historical_jsonl(path, max_steps=2)
