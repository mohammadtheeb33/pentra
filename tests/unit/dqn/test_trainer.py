"""DQN training: mechanics, seed control, checkpoints, learning and tracked metrics."""

from dataclasses import replace
from pathlib import Path
from typing import Any, Literal

import numpy as np
import pytest
import torch
from torch.nn import functional

from ml.rl import (
    FixedAgent,
    HistoricalScenarioSource,
    HistoricalStep,
    ResponseEnvironment,
    SimulatedScenarioSource,
)
from ml.training.dqn.checkpoint import TrainingCheckpoint
from ml.training.dqn.registered import registry_metrics
from ml.training.dqn.trainer import (
    TEST_STREAM,
    VALIDATION_STREAM,
    DQNTrainer,
    DQNTrainingError,
    DQNTrainingResult,
    NetworkAgent,
    PolicyAgent,
    bootstrap_targets,
    describe_source,
    evaluate_agent,
)
from packages.dqn.artifacts import deserialize_policy, serialize_policy
from packages.dqn.errors import DQNArtifactError
from packages.dqn.metadata import DQNParameters
from packages.dqn.network import QNetwork
from packages.model_registry.domain import checked_json
from tests.unit.dqn.support import TINY, constant_network, environment


def train(parameters: DQNParameters = TINY, **options: Any) -> DQNTrainingResult:  # noqa: ANN401
    result = DQNTrainer(
        environment(), parameters, model_name="dqn", model_version="v1", **options
    ).train()
    assert result is not None
    return result


@pytest.fixture(scope="module")
def tiny() -> DQNTrainingResult:
    return train()


# ------------------------------------------------------------------------------ mechanics


def test_result_ships_a_recommendation_only_policy(tiny: DQNTrainingResult) -> None:
    metadata = tiny.policy.metadata

    assert metadata.execution == "recommendation_only"
    assert metadata.parameters == TINY
    assert metadata.training.scenario_kind == "simulated"
    assert metadata.training.episodes == TINY.episodes
    assert tiny.policy.recommend(np.zeros(16, dtype=np.float32)).execution == "recommendation_only"


def test_every_episode_is_tracked(tiny: DQNTrainingResult) -> None:
    history = tiny.history

    assert [item.episode for item in history] == list(range(1, TINY.episodes + 1))
    assert sum(item.steps for item in history) == tiny.summary.steps
    for item in history:
        assert sum(item.action_counts.values()) == item.steps
        assert item.false_positive_penalty <= 0
        assert item.unsafe_action_penalty <= 0
        assert (item.unsafe_action_penalty < 0) == (item.unsafe_actions > 0)
    epsilons = [item.epsilon for item in history]
    assert epsilons == sorted(epsilons, reverse=True)


def test_average_reward_uses_the_configured_window(tiny: DQNTrainingResult) -> None:
    rewards = [item.reward for item in tiny.history]
    window = TINY.average_window

    for index, item in enumerate(tiny.history):
        recent = rewards[max(0, index - window + 1) : index + 1]
        assert item.average_reward == pytest.approx(sum(recent) / len(recent))


def test_updates_follow_warmup_and_train_every() -> None:
    parameters = TINY.model_copy(update={"train_every": 3, "warmup_steps": 50})
    result = train(parameters)
    steps = result.summary.steps

    assert result.summary.updates == len([step for step in range(50, steps + 1) if step % 3 == 0])
    assert result.summary.target_syncs == result.summary.updates // parameters.target_sync_interval


def test_no_learning_before_warmup() -> None:
    parameters = TINY.model_copy(
        update={"episodes": 2, "warmup_steps": 400, "evaluation_interval": 2}
    )
    result = train(parameters)
    untrained = QNetwork(parameters).state_dict()

    assert result.summary.updates == result.summary.target_syncs == 0
    assert all(item.mean_loss is None for item in result.history)
    shipped = deserialize_policy(serialize_policy(result.policy), expected_version="v1")
    assert shipped.weights_sha256 == result.policy.weights_sha256
    assert np.array_equal(
        result.policy.q_values(np.zeros((1, 16))),
        QNetwork(parameters)(torch.zeros(1, 16)).detach().double().numpy(),
    )
    assert untrained.keys() == QNetwork(parameters).state_dict().keys()


def test_target_network_is_synchronized() -> None:
    parameters = TINY.model_copy(update={"target_sync_interval": 1})
    trainer = DQNTrainer(environment(), parameters, model_name="dqn", model_version="v1")
    result = trainer.train()
    assert result is not None
    online, target = trainer._online.state_dict(), trainer._target.state_dict()

    assert result.summary.target_syncs == result.summary.updates > 0
    assert all(torch.equal(online[name], target[name]) for name in online)


def test_target_network_lags_between_synchronizations() -> None:
    parameters = TINY.model_copy(update={"target_sync_interval": 10_000})
    trainer = DQNTrainer(environment(), parameters, model_name="dqn", model_version="v1")
    trainer.train()
    online, target = trainer._online.state_dict(), trainer._target.state_dict()
    initial = QNetwork(parameters).state_dict()

    assert all(torch.equal(target[name], initial[name]) for name in target)
    assert not all(torch.equal(online[name], target[name]) for name in online)


def test_plain_dqn_targets_also_train() -> None:
    result = train(TINY.model_copy(update={"double_dqn": False}))

    assert result.summary.updates > 0
    assert all(item.mean_loss is None or item.mean_loss >= 0 for item in result.history)


def test_the_best_validated_weights_are_shipped(tiny: DQNTrainingResult) -> None:
    selected = [point for point in tiny.evaluations if point.selected]
    best = max(tiny.evaluations, key=lambda point: point.summary.mean_reward)

    assert [point.episode for point in tiny.evaluations] == [3, 6]
    assert selected[-1].episode == tiny.summary.best_episode == best.episode
    assert tiny.summary.best_evaluation_reward == best.summary.mean_reward


def test_held_out_comparison(tiny: DQNTrainingResult) -> None:
    assert set(tiny.test) == {"dqn", "baseline", "random"}
    assert all(summary.episodes == TINY.test_episodes for summary in tiny.test.values())
    assert tiny.baseline_policy_version.startswith("v1:")


def test_registry_metrics_are_bounded_json(tiny: DQNTrainingResult) -> None:
    metrics = registry_metrics(tiny)

    assert checked_json(metrics) == metrics
    assert metrics["execution"] == "recommendation_only"
    assert set(metrics) >= {"summary", "training", "learning_curve", "validation", "test"}


def test_registry_metrics_stay_bounded_for_long_runs(tiny: DQNTrainingResult) -> None:
    """A long run with a validation after every episode still fits."""
    episode, point = tiny.history[0], tiny.evaluations[0]
    long_run = replace(
        tiny,
        history=tuple(episode.model_copy(update={"episode": n}) for n in range(1, 50_001)),
        evaluations=tuple(point.model_copy(update={"episode": n}) for n in range(1, 5_001)),
    )

    metrics: dict[str, Any] = registry_metrics(long_run)

    assert len(metrics["learning_curve"]) <= 200
    assert metrics["learning_curve"][-1]["episode"] == 50_000
    assert len(metrics["validation"]) == 100
    assert checked_json(metrics) == metrics  # under the registry's 256 KiB bound


# ---------------------------------------------------------------------------- seed control


def test_same_seed_same_training(tiny: DQNTrainingResult) -> None:
    again = train()

    assert again.policy.weights_sha256 == tiny.policy.weights_sha256
    assert again.history == tiny.history
    assert again.test == tiny.test


def test_other_seed_other_training(tiny: DQNTrainingResult) -> None:
    other = train(TINY.model_copy(update={"seed": 12}))

    assert other.policy.weights_sha256 != tiny.policy.weights_sha256
    assert [item.seed for item in other.history] != [item.seed for item in tiny.history]


# ------------------------------------------------------------------------------ checkpoints


def test_resumed_training_equals_uninterrupted_training(
    tiny: DQNTrainingResult, tmp_path: Path
) -> None:
    first = DQNTrainer(
        environment(),
        TINY,
        model_name="dqn",
        model_version="v1",
        checkpoint=TrainingCheckpoint(tmp_path, resume=False),
        checkpoint_every=2,
    )
    assert first.train(stop_after=4) is None
    resumed = DQNTrainer(
        environment(),
        TINY,
        model_name="dqn",
        model_version="v1",
        checkpoint=TrainingCheckpoint(tmp_path, resume=True),
    )

    assert resumed.episodes_completed == 4
    result = resumed.train()
    assert result is not None
    assert result.policy.weights_sha256 == tiny.policy.weights_sha256
    assert result.history == tiny.history
    assert result.evaluations == tiny.evaluations


def test_resuming_a_finished_run_reproduces_its_artifact(tmp_path: Path) -> None:
    def trainer(resume: bool) -> DQNTrainer:
        return DQNTrainer(
            environment(),
            TINY,
            model_name="dqn",
            model_version="v1",
            checkpoint=TrainingCheckpoint(tmp_path, resume=resume),
        )

    finished = trainer(False).train()
    again = trainer(True).train()
    assert finished is not None
    assert again is not None

    assert serialize_policy(again.policy) == serialize_policy(finished.policy)


def test_a_new_run_never_replaces_a_checkpoint(tmp_path: Path) -> None:
    (tmp_path / "checkpoint.pt").write_bytes(b"previous run")

    with pytest.raises(DQNArtifactError, match="already exists"):
        TrainingCheckpoint(tmp_path, resume=False)
    with pytest.raises(DQNArtifactError, match="no checkpoint"):
        TrainingCheckpoint(tmp_path / "empty", resume=True)


@pytest.mark.parametrize(
    ("parameters", "version"),
    [(TINY.model_copy(update={"gamma": 0.5}), "v1"), (TINY, "v2")],
    ids=["other parameters", "other version"],
)
def test_a_checkpoint_resumes_only_its_own_run(
    tmp_path: Path, parameters: DQNParameters, version: str
) -> None:
    DQNTrainer(
        environment(),
        TINY,
        model_name="dqn",
        model_version="v1",
        checkpoint=TrainingCheckpoint(tmp_path, resume=False),
        checkpoint_every=1,
    ).train(stop_after=1)

    with pytest.raises(DQNArtifactError, match="does not match"):
        DQNTrainer(
            environment(),
            parameters,
            model_name="dqn",
            model_version=version,
            checkpoint=TrainingCheckpoint(tmp_path, resume=True),
        )


def test_a_checkpoint_of_another_environment_is_refused(tmp_path: Path) -> None:
    DQNTrainer(
        environment(),
        TINY,
        model_name="dqn",
        model_version="v1",
        checkpoint=TrainingCheckpoint(tmp_path, resume=False),
        checkpoint_every=1,
    ).train(stop_after=1)

    with pytest.raises(DQNArtifactError, match="does not match"):
        DQNTrainer(
            environment(attack_probability=0.9),
            TINY,
            model_name="dqn",
            model_version="v1",
            checkpoint=TrainingCheckpoint(tmp_path, resume=True),
        )


@pytest.mark.parametrize("content", [b"", b"garbage", b"PK\x03\x04broken"])
def test_corrupt_checkpoints_are_refused(tmp_path: Path, content: bytes) -> None:
    (tmp_path / "checkpoint.pt").write_bytes(content)

    with pytest.raises(DQNArtifactError):
        DQNTrainer(
            environment(),
            TINY,
            model_name="dqn",
            model_version="v1",
            checkpoint=TrainingCheckpoint(tmp_path, resume=True),
        )


def test_a_foreign_torch_file_is_not_a_checkpoint(tmp_path: Path) -> None:
    torch.save({"weights": torch.zeros(2)}, tmp_path / "checkpoint.pt")

    with pytest.raises(DQNArtifactError, match="not a DQN"):
        TrainingCheckpoint(tmp_path, resume=True).load(max_bytes=1_000_000)


# ---------------------------------------------------------------------------------- learning


@pytest.fixture(scope="module")
def learned() -> DQNTrainingResult:
    parameters = DQNParameters(
        episodes=80,
        hidden_dims=(32,),
        warmup_steps=200,
        epsilon_decay_steps=1_600,
        target_sync_interval=200,
        evaluation_interval=20,
        evaluation_episodes=10,
        test_episodes=60,
        seed=7,
    )
    return train(parameters)


def test_training_improves_on_the_untrained_network(learned: DQNTrainingResult) -> None:
    """A learning sanity check in the simulator (seeded, so deterministic)."""
    parameters = learned.policy.metadata.parameters
    env = environment()
    untrained = evaluate_agent(
        env,
        NetworkAgent(QNetwork(parameters), torch.device("cpu")),
        seed=parameters.seed,
        stream=TEST_STREAM,
        episodes=parameters.test_episodes,
    )
    isolating = evaluate_agent(
        env, FixedAgent("isolate"), seed=parameters.seed, stream=TEST_STREAM, episodes=60
    )

    assert learned.test["dqn"].mean_reward > untrained.mean_reward + 50
    assert learned.test["dqn"].mean_reward > learned.test["random"].mean_reward + 50
    assert learned.test["dqn"].mean_reward > isolating.mean_reward + 100
    assert learned.test["dqn"].mean_unsafe_action_penalty > isolating.mean_unsafe_action_penalty


# ---------------------------------------------------------------------------- refusals


def test_only_the_offline_environment_is_accepted() -> None:
    class LiveEnvironment:
        source = SimulatedScenarioSource()

    with pytest.raises(DQNTrainingError, match="offline ResponseEnvironment"):
        DQNTrainer(LiveEnvironment(), TINY, model_name="dqn", model_version="v1")  # type: ignore[arg-type]


def test_unknown_scenario_sources_are_refused() -> None:
    class Custom:
        kind: Literal["simulated", "historical"] = "simulated"

        def episode(self, rng: np.random.Generator) -> Any:  # noqa: ANN401
            raise AssertionError("never used")

    with pytest.raises(DQNTrainingError, match="simulator or a historical replay"):
        DQNTrainer(ResponseEnvironment(Custom()), TINY, model_name="dqn", model_version="v1")


@pytest.mark.parametrize(
    ("name", "version", "every"),
    [("../x", "v1", 0), ("dqn", "v 1", 0), ("dqn", "", 0), ("dqn", "v1", -1)],
)
def test_invalid_run_options_are_refused(name: str, version: str, every: int) -> None:
    with pytest.raises(DQNTrainingError):
        DQNTrainer(
            environment(), TINY, model_name=name, model_version=version, checkpoint_every=every
        )


def test_divergence_stops_training(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        functional,
        "smooth_l1_loss",
        lambda *args, **kwargs: torch.tensor(float("nan"), requires_grad=True),
    )

    with pytest.raises(DQNTrainingError, match="diverged"):
        train()


def test_historical_sources_are_fingerprinted() -> None:
    fields: dict[str, Any] = {
        "anomaly_score": 0.9,
        "confidence": 0.8,
        "known_threat": False,
        "asset_criticality": "medium",
        "failed_login_rate": 100.0,
        "connection_rate": 10.0,
        "event_rate": 50.0,
        "attack_active": True,
        "attack_type": "brute_force",
        "severity": 0.5,
    }
    steps = [HistoricalStep(**fields, episode_id="a", step=0)]
    changed = [HistoricalStep(**{**fields, "severity": 0.6}, episode_id="a", step=0)]

    first = describe_source(HistoricalScenarioSource(steps))
    second = describe_source(HistoricalScenarioSource(changed))

    assert first["kind"] == "historical"
    assert (first["episodes"], first["steps"]) == (1, 1)
    assert first["records_sha256"] != second["records_sha256"]


def test_training_on_historical_replay() -> None:
    fields: dict[str, Any] = {
        "anomaly_score": 0.2,
        "confidence": 0.7,
        "known_threat": False,
        "asset_criticality": "low",
        "failed_login_rate": 1.0,
        "connection_rate": 10.0,
        "event_rate": 5.0,
        "attack_active": False,
        "attack_type": "none",
        "severity": 0.0,
    }
    steps = [
        HistoricalStep(**fields, episode_id=f"e{e}", step=s) for e in range(3) for s in range(10)
    ]
    env = ResponseEnvironment(HistoricalScenarioSource(steps))
    parameters = TINY.model_copy(update={"warmup_steps": 16, "batch_size": 8})

    result = DQNTrainer(env, parameters, model_name="dqn", model_version="v1").train()

    assert result is not None
    assert result.policy.metadata.training.scenario_kind == "historical"
    assert result.summary.steps == TINY.episodes * 10


# ------------------------------------------------------------------ targets and streams


def test_terminal_transitions_do_not_bootstrap() -> None:
    online = constant_network([0.0, 1.0, 2.0, 3.0, 4.0, 5.0, 6.0])
    target = constant_network([10.0, 20.0, 30.0, 40.0, 50.0, 60.0, 70.0])
    following = torch.zeros(2, 16)

    targets = bootstrap_targets(
        torch.tensor([1.0, 1.0]),
        torch.tensor([1.0, 0.0]),
        following,
        online=online,
        target=target,
        gamma=0.5,
        double=False,
    )

    assert targets.tolist() == pytest.approx([1.0, 1.0 + 0.5 * 70.0])


def test_double_dqn_evaluates_the_online_choice_with_the_target() -> None:
    online = constant_network([0.0, 9.0, 0.0, 0.0, 0.0, 0.0, 0.0])  # picks monitor
    target = constant_network([1.0, 2.0, 3.0, 4.0, 5.0, 6.0, 7.0])  # would pick honeypot
    arguments = (torch.tensor([0.0]), torch.tensor([0.0]), torch.zeros(1, 16))

    double = bootstrap_targets(*arguments, online=online, target=target, gamma=1.0, double=True)
    plain = bootstrap_targets(*arguments, online=online, target=target, gamma=1.0, double=False)

    assert double.tolist() == [2.0]
    assert plain.tolist() == [7.0]


def test_early_episodes_explore(tiny: DQNTrainingResult) -> None:
    first = tiny.history[0]

    assert first.epsilon > 0.8
    assert sum(count > 0 for count in first.action_counts.values()) >= 5


def test_validation_and_test_use_their_own_streams() -> None:
    trainer = DQNTrainer(environment(), TINY, model_name="dqn", model_version="v1")
    result = trainer.train()
    assert result is not None
    env = environment()

    last = evaluate_agent(
        env,
        NetworkAgent(trainer._online, torch.device("cpu")),
        seed=TINY.seed,
        stream=VALIDATION_STREAM,
        episodes=TINY.evaluation_episodes,
    )
    shipped = evaluate_agent(
        env,
        PolicyAgent(result.policy),
        seed=TINY.seed,
        stream=TEST_STREAM,
        episodes=TINY.test_episodes,
    )
    selected = evaluate_agent(
        env,
        PolicyAgent(result.policy),
        seed=TINY.seed,
        stream=VALIDATION_STREAM,
        episodes=TINY.evaluation_episodes,
    )

    assert result.evaluations[-1].summary == last
    assert result.test["dqn"] == shipped
    best = max(result.evaluations, key=lambda point: point.summary.mean_reward)
    assert selected == best.summary  # the shipped weights are the best validated ones


def test_double_and_plain_dqn_train_differently() -> None:
    double = train()
    plain = train(TINY.model_copy(update={"double_dqn": False}))

    assert double.policy.weights_sha256 != plain.policy.weights_sha256
